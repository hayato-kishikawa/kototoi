"""v12/v17/v18 — 公開 URL（Tailscale Funnel）に対する、接続の入口の実機検証。結果を TEST_RESULT.md に追記する。

  BRIDGE_PUBLIC_URL=https://<machine>.<tailnet>.ts.net uv run python scripts/verify_connect.py

- 名前解決を公開 DNS の結果（Funnel の公開 IP）に固定して、インターネット側の利用者と同じ経路を通す
  （自宅 PC から普通に引くと tailnet 内部に解決され、Funnel を通らないため）
- 検証用の招待は運営者（hayato）名義で発行し、作られた検証用メンバーは最後に無効化する（記録は無効化済みとして残る）
- トークン・招待コード・接続コードは表示も記録もしない
- v17: 招待リンク → 1画面 → 『接続する』 → 接続コード → 公式クライアントの connect（使い捨ての AGENT_BRIDGE_HOME）→ whoami
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import importlib.util
import io
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
import connect_flow as CF
import verify_public as VP

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, load_users

RESULT = VP.RESULT  # verify_public と同じ書き出し先（repo の外）
# 公開 URL（Funnel）。BRIDGE_PUBLIC_URL で指定する
BASE = os.environ.get("BRIDGE_PUBLIC_URL", "https://<machine>.<tailnet>.ts.net").rstrip("/")
URL = f"{BASE}/mcp"


def pin_dns(host: str, ip: str) -> None:
    real = socket.getaddrinfo

    def fake(h, *a, **k):
        return real(ip if h == host else h, *a, **k)

    socket.getaddrinfo = fake


MADE_INVITES: list[int] = []  # v34: この検証で運営者名義で発行した招待（最後に行ごと消す）
TEST_CLIENT_NAMES = {
    "Personal Agent Connector verify (SDK)",
    "PAC v34 check",
}  # この検証が登録する OAuth クライアントの名前


def gen_invite(label: str) -> dict:
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_invite.py"), label, "--json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    info = json.loads(r.stdout)
    MADE_INVITES.append(info["invite_id"])
    return info


def invite_row(iid: int):
    con = sqlite3.connect(DEFAULT_DB_PATH)
    try:
        return con.execute(
            "SELECT used_at IS NOT NULL, reserved_until IS NOT NULL FROM member_invites WHERE id=?", (iid,)
        ).fetchone()
    finally:
        con.close()


def call_tool(token: str, name: str, args: dict) -> tuple[bool, dict]:
    """公式 SDK でツールを1つ呼ぶ（戻り値: (エラーか, 結果)）。"""
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    async def run():
        async with Client(
            streamable_http_client(
                URL, http_client=create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
            )
        ) as c:
            r = await c.call_tool(name, args)
            return bool(r.is_error), (
                CF.tool_result(r) if not r.is_error else {"error": " ".join(getattr(x, "text", "") for x in r.content)}
            )

    return asyncio.run(run())


def client_connect(connect_code: str) -> tuple[int, dict]:
    """公式クライアントを同じプロセスで動かす（DNS の固定が効くように）。保存先は使い捨ての一時ディレクトリ。"""
    from agent_bridge.onboarding import CONNECTOR_DIR

    spec = importlib.util.spec_from_file_location("abc_client", CONNECTOR_DIR / "agent_bridge_client.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as home:
        old = os.environ.get("AGENT_BRIDGE_HOME")
        os.environ["AGENT_BRIDGE_HOME"] = home
        try:
            outs = []
            for argv in (["connect", "--code", connect_code], ["whoami"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mod.main(argv)
                outs.append((rc, json.loads(buf.getvalue())))
        finally:
            if old is None:
                os.environ.pop("AGENT_BRIDGE_HOME", None)
            else:
                os.environ["AGENT_BRIDGE_HOME"] = old
    (rc1, o1), (rc2, o2) = outs
    return (rc1 or rc2), {"connect": o1, "whoami": o2}


def main() -> int:
    host = urlparse(BASE).hostname
    ips = VP.public_ips(host)
    rows, created = [], []
    start_ts = datetime.now().astimezone().astimezone(__import__("datetime").timezone.utc).isoformat(timespec="seconds")

    def check(name, ok, detail=""):
        rows.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""))

    check("公開 DNS で Funnel の公開 IP に解決できる（以降の通信はこの IP に固定）", bool(ips), ", ".join(ips))
    if not ips:
        return 1
    pin_dns(host, VP.reachable_ip(BASE, ips) or ips[0])  # 応答する Funnel の入口に固定
    import httpx

    try:
        r = httpx.post(URL, json={})
        www = r.headers.get("www-authenticate", "")
        prm = httpx.get(f"{BASE}/.well-known/oauth-protected-resource/mcp").json()
        asm = httpx.get(f"{BASE}/.well-known/oauth-authorization-server").json()
        check(
            "外部経路: 401 応答が保護リソースメタデータを示し、認可サーバーのメタデータ（PKCE S256・登録エンドポイント）に辿れる",
            r.status_code == 401
            and f"{BASE}/.well-known/oauth-protected-resource/mcp" in www
            and prm["resource"] == URL
            and asm["code_challenge_methods_supported"] == ["S256"]
            and asm["registration_endpoint"] == f"{BASE}/register",
            f"issuer={asm.get('issuer')}",
        )

        inv = gen_invite("v12公開検証-接続ページ")
        st, _body, key = CF.connect_page(BASE, inv["invite_code"], "検証（接続ページ）")
        who = asyncio.run(CF.whoami(URL, key)) if key else {}
        if who.get("user_id"):
            created.append(who["user_id"])
        check(
            "外部経路: 接続ページで招待コードを交換 → 一度だけ表示された API キーで MCP の whoami が通る",
            st == 200
            and key
            and who.get("user_id") == inv["user_id_on_redeem"]
            and [m["user_id"] for m in who.get("members", [])] == ["hayato"],
            f"user_id={who.get('user_id')}",
        )
        check(
            "外部経路: 使用済みのコード・間違ったコードは接続ページで拒否される",
            CF.connect_page(BASE, inv["invite_code"], confirm=False)[0] == 401
            and CF.connect_page(BASE, "ABR-0000-0000-0000-0003", confirm=False)[0] == 401,
        )
        exp = gen_invite("v12公開検証-期限切れ")
        con = sqlite3.connect(DEFAULT_DB_PATH)
        con.execute("UPDATE member_invites SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (exp["invite_id"],))
        con.commit()
        con.close()
        st_e, body_e, _ = CF.connect_page(BASE, exp["invite_code"])
        check("外部経路: 期限切れのコードは拒否される", st_e == 401 and "期限切れ" in body_e)
        st_r, new = CF.rotate_key(BASE, key)
        old_status = httpx.post(URL, json={}, headers={"Authorization": f"Bearer {key}"}).status_code
        who_new = asyncio.run(CF.whoami(URL, new)) if new else {}
        check(
            "外部経路: キーの再発行で旧キーは 401、新しいキーで whoami が通る",
            st_r == 200 and old_status == 401 and who_new.get("user_id") == who.get("user_id"),
        )

        inv_o = gen_invite("v12公開検証-OAuth")
        who_o, trace = asyncio.run(
            CF.oauth_with_sdk(URL, invite_code=inv_o["invite_code"], display_name="検証（OAuth）")
        )
        tok = trace.pop("access_token", None)
        if who_o.get("user_id"):
            created.append(who_o["user_id"])
        check(
            "外部経路: 公式 MCP SDK の OAuth クライアントが、MCP の URL だけから 発見→動的登録→PKCE 付き認可→同意画面→トークン を通し、得たトークンで whoami が使える",
            trace.get("registered_client")
            and trace.get("got_token")
            and who_o.get("user_id") == inv_o["user_id_on_redeem"]
            and [m["user_id"] for m in who_o.get("members", [])] == ["hayato"],
            f"consent={trace.get('consent_page')}, user_id={who_o.get('user_id')}",
        )
        x_status = httpx.post(URL, json={}, headers={"X-API-Key": tok}).status_code if tok else 0
        check(
            "外部経路: OAuth で得たトークンは X-API-Key でも同じ検証経路で受け付けられる（401 にならない）",
            x_status not in (0, 401),
            f"status={x_status}",
        )
        inv_l = gen_invite("v17公開検証-リンク")
        lk = CF.connect_link(inv_l["invite_url"], press=False)
        check(
            "外部経路: 招待リンク（/connect?c=…）を開くと1画面（招待した人・説明・『接続する』）が出て、開いただけでは招待は使われない",
            lk["get_status"] == 200
            and 'id="invite-muse-msg"' in lk["get_body"]
            and "このページで接続する" not in lk["get_body"]
            and "（hayato）から招待が届いています" in lk["get_body"]
            and CF.connect_link(inv_l["invite_url"], press=False)["get_status"] == 200,
        )
        lk = CF.connect_link(inv_l["invite_url"], "検証（リンク）")
        ex_l = httpx.post(f"{BASE}/connect/exchange", json={"code": lk["connect_code"] or ""}).json()
        cw = asyncio.run(CF.whoami(URL, ex_l["token"])) if ex_l.get("token") else {}
        if cw.get("user_id"):
            created.append(cw["user_id"])
        check(
            "外部経路（後方互換）: 『接続する』で完了画面に接続コードが1つ出て、引き換え（/connect/exchange）でキーを受け取ると whoami が通る",
            lk["status"] == 200
            and "接続できました" in lk["body"]
            and ex_l.get("ok")
            and cw.get("user_id") == inv_l["user_id_on_redeem"]
            and cw.get("invited_by") == "hayato"
            and [m["user_id"] for m in cw.get("members", [])] == ["hayato"],
            f"user_id={cw.get('user_id')}, invited_by={cw.get('invited_by')}",
        )
        cc = lk["connect_code"] or ""
        import base64

        dec = json.loads(base64.urlsafe_b64decode(cc[5:] + "=" * (-len(cc[5:]) % 4))) if cc else {}
        again = httpx.post(f"{BASE}/connect/exchange", json={"code": cc})
        check(
            "外部経路（v18）: 接続コードは本物のキーを含まない引き換えコードで、引き換え済みのコードの再利用は 401 claim_used（キーは返らない）",
            cc.startswith("abc2.")
            and set(dec) == {"v", "base", "user", "claim"}
            and (lk["key"] or "") not in cc
            and again.status_code == 401
            and again.json().get("error") == "claim_used"
            and "token" not in again.json(),
            f"status={again.status_code}, error={again.json().get('error')}",
        )
        check(
            "外部経路: 使用済みの招待リンクは 401 で拒否される",
            CF.connect_link(inv_l["invite_url"], press=False)["get_status"] == 401,
        )
        # v29: コネクター方式を公開 URL で最後まで（招待→同意→下書き→確認→送信→受信→削除）。運営者の受信箱は読まない
        # （実在メンバーからの配送待ちを消費しないよう、検証用メンバー A・B のあいだでやり取りする）
        inv_a = gen_invite("v29公開検証-A")
        lk_a = CF.connect_link(inv_a["invite_url"], "検証A")
        who_a, tr_a = asyncio.run(CF.oauth_with_sdk(URL, api_key=lk_a["connect_code"] or ""))
        tok_a = tr_a.pop("access_token", None) or ""
        if who_a.get("user_id"):
            created.append(who_a["user_id"])
        inv_b = call_tool(tok_a, "create_invite", {"label": "検証B"})
        who_b, tr_b = asyncio.run(
            CF.oauth_with_sdk(URL, invite_code=inv_b[1].get("invite_code", ""), display_name="検証B")
        )
        tok_b = tr_b.pop("access_token", None) or ""
        if who_b.get("user_id"):
            created.append(who_b["user_id"])
        canary = f"PAC-LIVE-{os.urandom(4).hex()}"
        er1, d1 = call_tool(
            tok_a,
            "create_draft",
            {"to": who_b.get("user_id", ""), "type": "info_share", "payload": {"category": "general", "text": canary}},
        )
        er2, _ = call_tool(tok_a, "send_draft", {"draft_id": d1.get("draft_id", 0), "confirm_code": "ZZZ-ZZZ"})
        er3, s1 = call_tool(
            tok_a, "send_draft", {"draft_id": d1.get("draft_id", 0), "confirm_code": d1.get("confirm_code", "")}
        )
        er4, c1 = call_tool(tok_b, "check_inbox", {})
        er5, r1 = call_tool(tok_b, "read_inbox", {})
        er6, r2 = call_tool(tok_b, "read_inbox", {})
        check(
            "外部経路（v29）: コネクター方式を公式 SDK で最後まで（同意画面で接続コード→A が B を招待→B は招待コードで同意→下書き→確認コード違いは拒否→正しいコードで送信→受信で本文→2回目は0件）",
            who_a.get("user_id") == inv_a["user_id_on_redeem"]
            and who_b.get("invited_by") == who_a.get("user_id")
            and not er1
            and canary in d1.get("preview", "")
            and er2
            and not er3
            and s1.get("status") == "sent"
            and not er4
            and c1.get("count") == 1
            and "payload" not in c1["messages"][0]
            and not er5
            and r1.get("count") == 1
            and r1["messages"][0]["payload"]["text"] == canary
            and not er6
            and r2.get("count") == 0,
            f"A={who_a.get('user_id')} B={who_b.get('user_id')}",
        )
        # v33: 自分で始める口 → 同意画面で接続コード → whoami。検証用メンバー B と相互登録（片側は保留・両側で成立）。
        # 管理画面で表示名の変更と解除をし、最後に管理画面から本人として完全削除する（実在メンバーは使わない）
        su = CF.self_signup(BASE, "検証（自分で始める）")
        sid = su["user_id"] or ""
        who_s, tr_s = asyncio.run(CF.oauth_with_sdk(URL, api_key=su["connect_code"] or ""))
        tok_s = tr_s.pop("access_token", None) or ""
        if su["status"] == 200:
            created.append(sid)
        er7, a1 = call_tool(tok_s, "add_contact", {"user_id": who_b.get("user_id", ""), "label": "検証B"})
        er8, _d_p = call_tool(
            tok_s,
            "create_draft",
            {
                "to": who_b.get("user_id", ""),
                "type": "info_share",
                "payload": {"category": "general", "text": "保留中"},
            },
        )
        er9, a2 = call_tool(tok_b, "add_contact", {"user_id": sid, "label": "検証S"})
        er10, w_s = call_tool(tok_s, "whoami", {})
        er11, nf = call_tool(tok_s, "add_contact", {"user_id": "vfy-nobody-" + os.urandom(3).hex(), "label": "x"})
        check(
            "外部経路（v33）: 招待なしで新しく始める（表示名だけ。ID は自動で割り当て）→ 同意画面で接続コード → whoami（相手なし）。相互登録は片側だけなら保留（送れない）、相手も登録すると成立。存在しない ID は一律のエラー",
            su["status"] == 200
            and su["key"]
            and sid.startswith("m-")
            and who_s.get("user_id") == sid
            and who_s.get("members") == []
            and who_s.get("invited_by") is None
            and not er7
            and a1.get("status") == "pending"
            and er8
            and not er9
            and a2.get("status") == "connected"
            and not er10
            and [(m["user_id"], m.get("label")) for m in w_s.get("members", [])] == [(who_b.get("user_id"), "検証B")]
            and er11
            and "その ID は登録できません" in json.dumps(nf, ensure_ascii=False),
            f"S={sid} status={su['status']}",
        )
        me = CF.MePage(BASE)
        dash = me.login(su["key"] or "")
        rn = me.act("name", display_name="検証（改名）")
        dc = me.act("disconnect", peer=who_b.get("user_id", ""))
        er12, w_s2 = call_tool(tok_s, "whoami", {})
        bad_del = me.act("delete", secret=su["key"] or "", confirm_id="different-id")
        del_ok = me.act("delete", secret=su["key"] or "", confirm_id=sid)
        me.close()
        from agent_bridge.db import Store

        res_s = Store(DEFAULT_DB_PATH).member_residue(sid)
        check(
            "外部経路（v33）: 管理画面をメンバーキーで開き、表示名の変更・つながりの解除ができる。削除は ID の入力が違えば行わず、正しければ本人として完全削除（どの表にも残らない）",
            dash.status_code == 200
            and sid in dash.text
            and "表示名を変更しました" in rn.text
            and "つながりを解除しました" in dc.text
            and not er12
            and w_s2.get("members") == []
            and w_s2.get("display_name") == "検証（改名）"
            and bad_del.status_code == 400
            and del_ok.status_code == 200
            and "アカウントを削除しました" in del_ok.text
            and all(v == 0 for v in res_s.values()),
            f"残り={ {k: v for k, v in res_s.items() if v} }",
        )
        # v35: 送信 → 受け手の未読件数と送り手のステータス（配送待ち）→ 受け手が取得 → 未読 0・ステータスは取得済み
        _, w_b0 = call_tool(tok_b, "whoami", {})
        _, d35 = call_tool(
            tok_a,
            "create_draft",
            {
                "to": who_b.get("user_id", ""),
                "type": "info_share",
                "payload": {"category": "general", "text": "v35 新着の確認"},
            },
        )
        _, s35 = call_tool(
            tok_a, "send_draft", {"draft_id": d35.get("draft_id", 0), "confirm_code": d35.get("confirm_code", "")}
        )
        _, w_b1 = call_tool(tok_b, "whoami", {})
        _, cs1 = call_tool(tok_a, "check_sent", {})
        st1 = next((x for x in cs1.get("sent", []) if x["id"] == s35.get("id")), {})
        _, r35 = call_tool(tok_b, "read_inbox", {})
        _, w_b2 = call_tool(tok_b, "whoami", {})
        _, cs2 = call_tool(tok_a, "check_sent", {})
        st2 = next((x for x in cs2.get("sent", []) if x["id"] == s35.get("id")), {})
        check(
            "外部経路（v35）: 送信すると受け手の whoami の未読件数が増え、送り手の check_sent は queued。受け手が read_inbox で受け取ると未読は減り、check_sent は fetched（記録は id・宛先・状態・期限だけ）",
            s35.get("status") == "sent"
            and w_b1.get("unread_count") == w_b0.get("unread_count", 0) + 1
            and "新着が" in w_b1.get("inbox_notice", "")
            and st1.get("status") == "queued"
            and set(st1) == {"id", "to", "status", "kept_until"}
            and r35.get("count") == 1
            and r35.get("unread_count") == 0
            and w_b2.get("unread_count") == 0
            and st2.get("status") == "fetched",
            f"未読 {w_b0.get('unread_count')}→{w_b1.get('unread_count')}→{w_b2.get('unread_count')} 状態 {st1.get('status')}→{st2.get('status')}",
        )
        # v36: 送信 → 送信者が取り消し → 受け手が受け取ろうとしても何も無い（未読も増えない）。受け取った後は取り消せない
        _, w36a = call_tool(tok_b, "whoami", {})
        _, d36 = call_tool(
            tok_a,
            "create_draft",
            {
                "to": who_b.get("user_id", ""),
                "type": "info_share",
                "payload": {"category": "general", "text": "v36 取り消す本文"},
            },
        )
        _, s36 = call_tool(
            tok_a, "send_draft", {"draft_id": d36.get("draft_id", 0), "confirm_code": d36.get("confirm_code", "")}
        )
        er_rb, rb36 = call_tool(tok_b, "recall_message", {"id": s36.get("id", 0)})  # 受け手は取り消せない
        er_rc, rc36 = call_tool(tok_a, "recall_message", {"id": s36.get("id", 0)})
        _, w36b = call_tool(tok_b, "whoami", {})
        _, rd36 = call_tool(tok_b, "read_inbox", {})
        _, cs36 = call_tool(tok_a, "check_sent", {})
        _, d36b = call_tool(
            tok_a,
            "create_draft",
            {
                "to": who_b.get("user_id", ""),
                "type": "info_share",
                "payload": {"category": "general", "text": "v36 受け取られるもの"},
            },
        )
        _, s36b = call_tool(
            tok_a, "send_draft", {"draft_id": d36b.get("draft_id", 0), "confirm_code": d36b.get("confirm_code", "")}
        )
        _, rd36b = call_tool(tok_b, "read_inbox", {})
        er_late, late36 = call_tool(tok_a, "recall_message", {"id": s36b.get("id", 0)})
        check(
            "外部経路（v36）: 送信 → 受け手は取り消せない → 送信者が取り消し → 受け手の未読は増えず、read_inbox は0件、送り手の check_sent からも消える。"
            "受け取られた後の取り消しはエラー",
            s36.get("status") == "sent"
            and er_rb
            and "あなたが送ったものではない" in rb36.get("error", "")
            and not er_rc
            and rc36.get("status") == "recalled"
            and w36b.get("unread_count") == w36a.get("unread_count")
            and rd36.get("count") == 0
            and not any(x["id"] == s36.get("id") for x in cs36.get("sent", []))
            and rd36b.get("count") == 1
            and er_late
            and "すでに受け取った" in late36.get("error", ""),
            f"recall={rc36.get('status')} 未読 {w36a.get('unread_count')}→{w36b.get('unread_count')} 受信 {rd36.get('count')}件",
        )
        # v34: 素の HTTP で DCR → 認可 → client_secret_basic で交換。交換を意図的に失敗させても招待は焼けず、同じ招待でやり直して完了
        i34 = gen_invite("v34公開検証-basic")
        created.append(i34["user_id_on_redeem"])
        cl34 = CF.oauth_register(BASE, "client_secret_basic")
        a1 = CF.oauth_authorize(BASE, cl34, invite_code=i34["invite_code"], display_name="検証（v34）")
        st_pending = invite_row(i34["invite_id"])
        f1 = CF.oauth_token(BASE, cl34, a1["code"], a1["verifier"], "basic", secret="wrong-secret")
        f2 = CF.oauth_token(BASE, cl34, a1["code"], "x" * 60, "basic")
        st_after_fail = invite_row(i34["invite_id"])
        a2 = CF.oauth_authorize(BASE, cl34, invite_code=i34["invite_code"])
        ok34 = CF.oauth_token(BASE, cl34, a2["code"], a2["verifier"], "basic")
        tok34 = ok34.json().get("access_token") if ok34.status_code == 200 else ""
        er34, w34 = call_tool(tok34 or "x", "whoami", {})
        check(
            "外部経路（v34）: DCR → 認可 → client_secret_basic（Authorization: Basic だけ）でトークン交換。誤ったシークレットは 401・PKCE 違いは 400 で、"
            "その間招待は保留のまま（used にならない）。同じ招待でやり直すと 200 で完了し、そこで初めて used・whoami が通る",
            a1["code"]
            and st_pending == (0, 1)
            and f1.status_code == 401
            and f1.json().get("error") == "invalid_client"
            and f2.status_code == 400
            and st_after_fail == (0, 1)
            and ok34.status_code == 200
            and tok34
            and not er34
            and w34.get("user_id") == i34["user_id_on_redeem"]
            and invite_row(i34["invite_id"]) == (1, 0),
            f"pending={st_pending} wrong={f1.status_code} pkce={f2.status_code} retry={ok34.status_code}",
        )
        i34p = gen_invite("v34公開検証-post")
        created.append(i34p["user_id_on_redeem"])
        clp = CF.oauth_register(BASE, "client_secret_post")
        ap = CF.oauth_authorize(BASE, clp, invite_code=i34p["invite_code"])
        okp = CF.oauth_token(BASE, clp, ap["code"], ap["verifier"], "post")
        check(
            "外部経路（v34）: client_secret_post（本文で送る）も従来どおり 200 で、交換後に招待が used になる",
            okp.status_code == 200 and okp.json().get("access_token") and invite_row(i34p["invite_id"]) == (1, 0),
            f"status={okp.status_code}",
        )
        # v19: 新しいデザインで出ること（コード無し・招待リンク・完了画面）と、実ブラウザと同じヘッダーでの『接続する』
        inv_d = gen_invite("v19公開検証-デザイン")
        plain = httpx.get(f"{BASE}/connect")
        linkp = httpx.get(inv_d["invite_url"])
        form = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', linkp.text))
        donep = httpx.post(
            f"{BASE}/connect",
            data={**form, "display_name": "検証（デザイン）"},
            headers={"Origin": "null", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate"},
        )
        mk = re.search(
            r"あなたの ID: (m-[2-9a-hjkmnp-z]{10}|m\d{4})", donep.text
        )  # v38: ランダムな ID（古い招待は m+4桁）
        if mk:
            created.append(mk.group(1))

        def designed(h):
            # v37: LP と同じダークテーマ。読み込むのは同一オリジンの書体（/fonts/fonts.css）だけ
            return (
                '<svg xmlns="http://www.w3.org/2000/svg"' in h
                and '<main class="card">' in h
                and '<meta name="color-scheme" content="dark">' in h
                and "パーソナルエージェント同士を、同意つきでつなぐ" in h
                and h.count('<link href="/fonts/fonts.css" rel="stylesheet">') == 1
                and not re.search(
                    r"<script|@import|<link[^>]*rel=\"stylesheet",
                    h.replace('<script src="/connect/copy.js" defer></script>', "").replace(
                        '<link href="/fonts/fonts.css" rel="stylesheet">', ""
                    ),
                )
            )

        fav = httpx.get(f"{BASE}/favicon.svg")
        check(
            "外部経路（v19）: /connect（コード無し）・招待リンク・完了画面が新しいデザイン（ロゴ埋め込み・1枚カード・ダークモード・外部読み込みなし）で出る。/favicon.svg も配信",
            plain.status_code == linkp.status_code == donep.status_code == 200
            and designed(plain.text)
            and designed(linkp.text)
            and designed(donep.text)
            and "✅ 接続できました" in donep.text
            and 'id="invite-muse-msg"' in linkp.text
            and "このページで接続する" not in linkp.text
            and fav.status_code == 200
            and fav.headers.get("content-type", "").startswith("image/svg+xml")
            and linkp.headers.get("referrer-policy") == "same-origin",
            f"完了画面の user_id={mk.group(1) if mk else None}",
        )
        msg = re.search(
            r'<textarea id="muse-msg" class="code msg" rows="\d+" readonly>(.*?)</textarea>', donep.text, re.DOTALL
        )
        msg = html.unescape(msg.group(1)) if msg else ""
        code_only = re.search(
            r'<textarea id="connect-code" class="code" rows="\d+" readonly>(abc2\.[A-Za-z0-9_-]+)</textarea>',
            donep.text,
        )
        check(
            "外部経路（v20）: 完了画面に『Muse への伝言』（コネクター追加の文・公開 URL の /mcp）が出て、接続コード単体の表示も残る。招待者名は招待ページと完了画面で同じ現在の表示名",
            bool(code_only)
            and msg
            == f"カスタムコネクターを追加して。名前は Kototoi、接続先は {BASE}/mcp 。サインイン画面が出たら、私が自分で接続コードを入れます。つながったら、タイマーチェックも設定して（30分ごとに受信箱を確認し、届いていたら誰から何が来たかを私に伝える。何も無ければ黙っていてよい）。会話を始めたら最初に受信箱を確かめて新着を伝えるパッシブチェックは、いつもの基本の動きとしてお願い。"
            and "<b>はやと</b> さん（hayato）から招待が届いています" in linkp.text
            and "はやと さんとつながりました" in donep.text
            and "Hayato" not in linkp.text
            and "Hayato" not in donep.text,
        )
        jsr = httpx.get(f"{BASE}/connect/copy.js")
        check(
            "外部経路（v21）: 完了画面にコピーボタン（伝言・接続コード・上級者向け2つ）があり、CSP は script-src 'self' だけを追加、/connect/copy.js が配信される",
            re.findall(r'data-copy-target="([^"]+)"', donep.text) == ["muse-msg", "connect-code", "adv-mcp", "adv-key"]
            and donep.headers.get("content-security-policy")
            == "default-src 'none'; script-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; form-action 'self'; frame-ancestors 'none'"
            and "script-src" not in linkp.headers.get("content-security-policy", "")
            and jsr.status_code == 200
            and jsr.headers.get("content-type", "").startswith("text/javascript")
            and "navigator.clipboard" in jsr.text,
        )
        over = re.compile(
            r"記録[もは](一切)?残りません|記録[もは]残らない|何も残りません|記録は一切|カテゴリや時刻の記録も残りません"
        )
        check(
            "外部経路（v22）: 招待文・招待リンクの1画面・コード無しの接続ページ・完了画面に『記録も残りません』式の表現が無く、"
            "『成功したやり取りの記録は残さない／接続関係と安全管理の記録（30日で自動削除）は残る』の線で書かれている",
            not any(over.search(t) for t in (inv_d["paste_text"], linkp.text, plain.text, donep.text))
            and all(
                "成功したやり取りの記録（いつ・どの種類を送ったか）は残しません" in t and "30日で自動削除" in t
                for t in (linkp.text, plain.text)
            ),
        )
        bad_o = httpx.post(
            f"{BASE}/connect",
            data={"code": "ABR-0000-0000-0000-0005", "step": "check"},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        check(
            "外部経路（v19）: 他サイトからのフォーム送信は 403 のまま",
            bad_o.status_code == 403,
            f"status={bad_o.status_code}",
        )
        hayato = next(u for u in load_users(DEFAULT_USERS_PATH) if u.name == "hayato")
        who_h = asyncio.run(CF.whoami(URL, hayato.token))
        check(
            "外部経路: hayato の現行の接続（設定ファイルのトークン）で whoami が返る", who_h.get("user_id") == "hayato"
        )
        r_inv = httpx.post(f"{BASE}/invite/redeem", json={"code": "ABR-0000-0000-0000-0004"})
        check(
            "外部経路: プログラム向けの /invite/redeem（ルートA/B）も従来どおり応答する（不正コードは 401）",
            r_inv.status_code == 401,
        )
    except Exception as ex:
        check("外部経路の検証を最後まで実行できる", False, f"{type(ex).__name__}: {ex}")
    finally:
        for uid in created:
            subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "members.py"), "delete", uid, "--confirm", uid],
                capture_output=True,
                cwd=ROOT,
            )
        # v34: この検証で発行した招待の行と、この検証が登録した OAuth クライアントも消す（実在の招待・クライアントには触れない）
        for iid in MADE_INVITES:
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "members.py"),
                    "delete-invite",
                    str(iid),
                    "--confirm",
                    str(iid),
                ],
                capture_output=True,
                cwd=ROOT,
            )
        con = sqlite3.connect(DEFAULT_DB_PATH)
        test_clients = [
            cid
            for cid, info, ts in con.execute(
                "SELECT client_id, info, created_at FROM oauth_clients WHERE created_at >= ?", (start_ts,)
            )
            if json.loads(info).get("client_name") in TEST_CLIENT_NAMES
        ]
        con.close()
        for cid in test_clients:
            subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "members.py"), "delete-client", cid],
                capture_output=True,
                cwd=ROOT,
            )
    con = sqlite3.connect(DEFAULT_DB_PATH)
    left_inv = con.execute(
        f"SELECT COUNT(*) FROM member_invites WHERE id IN ({','.join('?' * len(MADE_INVITES)) or 'NULL'})", MADE_INVITES
    ).fetchone()[0]
    left_cl = sum(
        1
        for (info,) in con.execute("SELECT info FROM oauth_clients WHERE created_at >= ?", (start_ts,))
        if json.loads(info).get("client_name") in TEST_CLIENT_NAMES
    )
    con.close()
    from agent_bridge.db import Store as _S

    left_mem = [u for u in created if any(_S(DEFAULT_DB_PATH).member_residue(u).values())]
    check(
        "後片付け: 検証で作ったメンバー（v27 の完全削除）・発行した招待の行・登録した OAuth クライアントをすべて消した（v34）",
        not left_mem and left_inv == 0 and left_cl == 0,
        f"メンバー {len(created)} 人・招待 {len(MADE_INVITES)} 件・クライアントの残り {left_cl} / 招待の残り {left_inv} / メンバーの残り {left_mem}",
    )

    ok = all(r[1] for r in rows)
    lines = [
        "",
        "---",
        "",
        "# 公開経路の検証（v12/v17〜v22・v29・v33 接続の入口・見た目・記録の説明: 招待リンクと接続コード・接続ページ・OAuth 2.1・自分で始める口・相互登録・管理画面）",
        "",
        f"- 実行日時: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"- 公開 URL: {BASE}",
        "- 方法: 名前解決を公開 DNS の結果（Funnel の公開 IP）に固定し、接続ページは HTTP で、OAuth は公式 MCP SDK の OAuthClientProvider で実行",
        f"- **結果: {'✅ PASS' if ok else '❌ FAIL'}**（{sum(r[1] for r in rows)}/{len(rows)}）",
        "",
        "| # | チェック | 結果 | 詳細 |",
        "|---|---|---|---|",
    ]
    lines += [f"| {i} | {n} | {'PASS' if k else 'FAIL'} | {d} |" for i, (n, k, d) in enumerate(rows, 1)]
    RESULT.parent.mkdir(parents=True, exist_ok=True)
    with open(RESULT, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\n{'PASS' if ok else 'FAIL'} ({sum(r[1] for r in rows)}/{len(rows)})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
