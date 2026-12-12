"""公開 URL（Tailscale Funnel）経由の外部検証。結果を TEST_RESULT.md に追記する。

  uv run python scripts/verify_public.py
  uv run python scripts/verify_public.py --url https://<machine>.<tailnet>.ts.net

自宅 PC から公開 URL を普通に引くと MagicDNS で tailnet 内部（100.x）に解決され、Funnel を通らない。
そこで公開 DNS（1.1.1.1 / 8.8.8.8）で名前解決した Funnel の公開 IP に、SNI とホスト名を付けて直接接続する。
これで「インターネット側から来た利用者と同じ経路」を検証できる。トークンは表示・記録しない。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parent.parent
from agent_bridge.config import DEFAULT_USERS_PATH, load_users

# 検証結果の書き出し先（開発ログは repo の外に置く。環境変数 BRIDGE_RESULT_PATH で変更可）
RESULT = Path(os.environ.get("BRIDGE_RESULT_PATH", Path.home() / "agent-bridge-results" / "TEST_RESULT.md"))


def public_ips(host: str) -> list[str]:
    for resolver in ("1.1.1.1", "8.8.8.8"):
        try:
            out = subprocess.run(
                ["dig", f"@{resolver}", "+short", "A", host], capture_output=True, text=True, timeout=10
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        ips = [l.strip() for l in out.splitlines() if l.strip() and l.strip()[0].isdigit()]
        if ips:
            return ips
    return []


def reachable_ip(base: str, ips: list[str]) -> str | None:
    """Funnel の公開 IP のうち、TLS でいちばん速く応答するものを返す
    （入口の一部が一時的に応答しない・ハンドシェイクに数秒かかることがあるため）。"""
    import time

    best = None
    for ip in ips:
        try:
            t0 = time.monotonic()
            Via(base, ip).req("GET", "/healthz")
            dt = time.monotonic() - t0
        except httpx.HTTPError:
            continue
        if best is None or dt < best[1]:
            best = (ip, dt)
    return best[0] if best else None


class Via:
    """公開 IP へ SNI/Host 付きで接続する httpx ラッパー。"""

    def __init__(self, base: str, ip: str):
        u = urlparse(base)
        self.host, self.ip = u.hostname, ip
        self.client = httpx.Client(timeout=20)

    def req(self, method: str, path: str, **kw) -> httpx.Response:
        headers = {"Host": self.host, **kw.pop("headers", {})}
        return self.client.request(
            method, f"https://{self.ip}{path}", headers=headers, extensions={"sni_hostname": self.host}, **kw
        )


def mcp_whoami(v: Via, token: str) -> dict:
    h = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }

    def rpc(body, sid=None):
        hh = dict(h)
        if sid:
            hh["Mcp-Session-Id"] = sid
        r = v.req("POST", "/mcp", headers=hh, content=json.dumps(body))
        msg = None
        if "event-stream" in r.headers.get("content-type", ""):
            for line in r.text.splitlines():
                if line.startswith("data:"):
                    m = json.loads(line[5:])
                    if m.get("id") == body.get("id"):
                        msg = m
        elif r.text.strip():
            msg = r.json()
        return r, msg

    r, _init = rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "verify_public", "version": "1"},
            },
        }
    )
    sid = r.headers.get("mcp-session-id")
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    r, res = rpc(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}}, sid
    )
    if sid:
        hh = dict(h, **{"Mcp-Session-Id": sid})
        v.req("DELETE", "/mcp", headers=hh)
    result = (res or {}).get("result", {})
    if result.get("structuredContent"):
        return result["structuredContent"]
    # structuredContent が無い場合は text コンテンツの JSON を読む
    text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
    try:
        return json.loads(text) if text.strip() else {}
    except ValueError:
        return {}


def mcp_calls(v: Via, token: str, calls: list[tuple[str, dict]]) -> list[tuple[bool, dict]]:
    """1つの MCP セッションで複数のツールを順に呼ぶ（外部経路）。戻り値は (is_error, 結果) のリスト。"""
    h = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }
    sid = None
    out = []

    def rpc(body):
        hh = dict(h, **({"Mcp-Session-Id": sid} if sid else {}))
        r = v.req("POST", "/mcp", headers=hh, content=json.dumps(body))
        msg = None
        for line in r.text.splitlines():
            if line.startswith("data:"):
                m = json.loads(line[5:])
                if m.get("id") == body.get("id"):
                    msg = m
        if msg is None and r.text.strip().startswith("{"):
            msg = r.json()
        return r, msg

    r, _ = rpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "verify_public", "version": "1"},
            },
        }
    )
    sid = r.headers.get("mcp-session-id")
    rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
    for i, (name, args) in enumerate(calls, start=2):
        _, msg = rpc({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}})
        res = (msg or {}).get("result", {})
        data = res.get("structuredContent")
        if data is None:
            text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            try:
                data = json.loads(text) if text.strip() else {}
            except ValueError:
                data = {"text": text}
        out.append((bool(res.get("isError")), data))
    if sid:
        v.req("DELETE", "/mcp", headers=dict(h, **{"Mcp-Session-Id": sid}))
    return out


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default=os.environ.get("BRIDGE_PUBLIC_URL", "https://<machine>.<tailnet>.ts.net"))
    p.add_argument("--no-write", action="store_true")
    p.add_argument(
        "--policy-roundtrip",
        action="store_true",
        help="hayato の既定の travel を一時的に切り替えて反映を確かめ、元に戻す（v8 の実機確認用）",
    )
    a = p.parse_args()
    base = a.url.rstrip("/")
    host = urlparse(base).hostname
    rows: list[tuple[str, bool, str]] = []

    def check(name, ok, detail=""):
        rows.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""))

    ips = public_ips(host)
    check(
        "公開 DNS で Funnel の公開 IP に解決できる", bool(ips), ", ".join(ips) or "解決できず（Funnel 未公開の可能性）"
    )
    if ips:
        v = Via(base, reachable_ip(base, ips) or ips[0])
        try:
            r = v.req("GET", "/healthz")
            check(
                "外部経路で HTTPS 接続でき、証明書が有効（/healthz 200）",
                r.status_code == 200,
                f"status={r.status_code}",
            )
            r = v.req("GET", "/")
            csp = r.headers.get("content-security-policy", "")
            check(
                "外部経路（v25）: ルート / で公式ページが出て、接続先 URL が公開 URL の /mcp になっている（CSP はスクリプトをハッシュで許可・フォントは自前配信で外部参照ゼロ）",
                r.status_code == 200
                and r.headers.get("content-type", "").startswith("text/html")
                and f'<code style="user-select: all">{base}/mcp</code>' in r.text
                and f"var url = '{base}/mcp';" in r.text
                and "{{MCP_URL}}" not in r.text
                and "京都旅行" in r.text
                and "人間が、" in r.text
                and "大阪" not in r.text
                and "実装済み" not in r.text
                and "script-src 'sha256-" in csp
                and "font-src 'self'" in csp
                and "style-src 'self' 'unsafe-inline'" in csp
                and "script-src 'unsafe-inline'" not in csp
                and "googleapis" not in csp
                and "gstatic" not in csp
                and "googleapis" not in r.text
                and "gstatic" not in r.text
                and v.req("GET", "/fonts/fonts.css").status_code == 200,
                f"status={r.status_code}, {len(r.content)} bytes",
            )
            r = v.req("GET", "/en")
            check(
                "外部経路（v32/v33）: 英語版 /en が出る（lang=en・接続先は公開 URL の /mcp・日本語版へのスイッチャー・2つの入口。リクエストへの導線なし）",
                r.status_code == 200
                and '<html lang="en">' in r.text
                and f"var url = '{base}/mcp';" in r.text
                and '<a href="/?lang=ja" lang="ja" hreflang="ja"' in r.text
                and 'href="/connect/start"' in r.text
                and 'href="/en/request"' not in r.text
                and "googleapis" not in r.text,
                f"status={r.status_code}",
            )
            # v91: / はブラウザの言語で出し分ける（?lang= が優先、次に Accept-Language の第一言語）
            al_en = {"Accept-Language": "en-US,en;q=0.9"}
            r_al = v.req("GET", "/", headers=al_en)
            r_q = v.req("GET", "/?lang=ja", headers=al_en)
            check(
                "外部経路（v91）: / は Accept-Language: en で英語版（canonical は /en・Vary: Accept-Language）、?lang=ja の明示が優先して日本語版",
                r_al.status_code == 200
                and '<html lang="en">' in r_al.text
                and f'<link rel="canonical" href="{base}/en">' in r_al.text
                and "accept-language" in r_al.headers.get("vary", "").lower()
                and r_q.status_code == 200
                and '<html lang="ja">' in r_q.text
                and f'<link rel="canonical" href="{base}/">' in r_q.text,
                f"status={r_al.status_code}/{r_q.status_code}",
            )
            r, r_en = v.req("GET", "/request"), v.req("GET", "/en/request")
            land = v.req("GET", "/").text
            check(
                "外部経路（v33／v56）: 公式ページの入口は『自分で始める』だけ（招待はリンクから）で招待制の一文と /request への導線は無く、/request・/en/request は受付終了の案内（フォームなし・スクリプトなし）",
                "招待が届いている人は、その招待リンクを開いてください" in land
                and "はじめ方は2つ" not in land
                and 'href="/connect"' not in land
                and 'href="/connect/start"' in land
                and "招待制" not in land
                and 'href="/request"' not in land
                and r.status_code == 200
                and "<script" not in r.text
                and "<form" not in r.text
                and "受付を<br>終了しました" in r.text
                and r_en.status_code == 200
                and "<form" not in r_en.text
                and "are closed" in r_en.text
                and "script-src" not in r.headers.get("content-security-policy", ""),
                f"status={r.status_code}/{r_en.status_code}",
            )
            r_st, r_me = v.req("GET", "/connect/start"), v.req("GET", "/me")
            check(
                "外部経路（v33）: 自分で始める口 /connect/start（ID・表示名のフォーム、メールアドレスの欄なし）と管理画面 /me（キーの入力欄）が出る（開くだけで何も作らない）",
                r_st.status_code == 200
                and 'name="user_id"' in r_st.text
                and 'type="email"' not in r_st.text
                and "<script" not in r_st.text
                and r_me.status_code == 200
                and 'name="secret"' in r_me.text
                and "set-cookie" not in r_me.headers,
                f"status={r_st.status_code}/{r_me.status_code}",
            )
            r = v.req("POST", "/mcp", json={})
            check("外部経路: トークンなしの /mcp は 401", r.status_code == 401, f"status={r.status_code}")
            r = v.req(
                "POST", "/mcp", json={}, headers={"Authorization": "Bearer abr_invalid_xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}
            )
            check("外部経路: 不正トークンの /mcp は 401", r.status_code == 401, f"status={r.status_code}")
            token = next(u.token for u in load_users(DEFAULT_USERS_PATH) if u.name == "hayato")
            who = mcp_whoami(v, token)
            check(
                "外部経路: hayato のトークンで whoami が hayato を返す",
                who.get("user_id") == "hayato",
                f"user_id={who.get('user_id')}, members={[m['user_id'] for m in who.get('members', [])]}, "
                f"not_connected={[m['user_id'] for m in who.get('not_connected', [])]}",
            )
            r = v.req("GET", "/connector/connector.yaml")
            check(
                "外部経路: Muse 用コネクタ記述が公開 URL 入りで取得できる",
                r.status_code == 200 and f"{base}/mcp" in r.text,
                f"status={r.status_code}",
            )
            r = v.req("GET", "/connector/PROTOCOL.md")
            check(
                "外部経路: プロトコル仕様書（PROTOCOL.md）が公開 URL 入りで取得できる",
                r.status_code == 200
                and f"{base}/invite/redeem" in r.text
                and "ab-e2e-1" in r.text
                and "test-vectors" in r.text,
                f"status={r.status_code}, {len(r.content)} bytes",
            )
            r = v.req("POST", "/invite/redeem", json={"code": "ABR-0000-0000-0000-0000"})
            check("外部経路: 不正な招待コードは 401", r.status_code == 401, f"status={r.status_code}")
            if a.policy_roundtrip:
                ((e0, pol0),) = mcp_calls(v, token, [("get_policy", {})])
                orig = pol0["default"]["travel"]["rule"]
                flip = "deny" if orig != "deny" else "approve"
                (e1, set1), (e2, pol1) = mcp_calls(
                    v, token, [("set_policy", {"category": "travel", "rule": flip}), ("get_policy", {})]
                )
                check(
                    f"外部経路: hayato が set_policy で既定の travel を {orig}→{flip} に変更すると、get_policy に即時反映される",
                    not e0
                    and not e1
                    and not e2
                    and set1.get("status") == "updated"
                    and pol1["default"]["travel"]["rule"] == flip
                    and pol1["default"]["travel"]["source"] == "default",
                    f"set={set1.get('status')}, get_policy={pol1.get('default', {}).get('travel')}",
                )
                (e3, _set2), (e4, pol2) = mcp_calls(
                    v, token, [("set_policy", {"category": "travel", "rule": orig}), ("get_policy", {})]
                )
                check(
                    f"外部経路: 元の値（{orig}）に戻し、反映を確認",
                    not e3 and not e4 and pol2["default"]["travel"]["rule"] == orig,
                    f"get_policy={pol2.get('default', {}).get('travel')}",
                )
        except httpx.HTTPError as e:
            check("外部経路で接続できる", False, f"{type(e).__name__}: {e}")

    ok = bool(rows) and all(r[1] for r in rows)
    if not a.no_write:
        lines = [
            "",
            "---",
            "",
            "# 公開経路の検証（Tailscale Funnel）",
            "",
            f"- 実行日時: {datetime.now().astimezone().isoformat(timespec='seconds')}",
            f"- 公開 URL: {base}",
            "- 方法: 公開 DNS（1.1.1.1/8.8.8.8）で解決した Funnel の公開 IP に SNI 付きで接続（tailnet 内部経路を使わない）",
            f"- **結果: {'✅ PASS' if ok else '❌ FAIL'}**（{sum(r[1] for r in rows)}/{len(rows)}）",
            "",
            "| # | チェック | 結果 | 詳細 |",
            "|---|---|---|---|",
        ]
        lines += [f"| {i} | {n} | {'PASS' if k else 'FAIL'} | {d} |" for i, (n, k, d) in enumerate(rows, 1)]
        with open(RESULT, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    print(f"\n{'PASS' if ok else 'FAIL'} ({sum(r[1] for r in rows)}/{len(rows)})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
