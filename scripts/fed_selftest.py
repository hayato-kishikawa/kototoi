"""v60: フェデレーション最小実験のセルフテスト（localhost に2台のサーバーを立てて、サーバー間の配送を確かめる）。

サーバーA（fed-a.test）とサーバーB（fed-b.test）を別々の DB・別々の保存用暗号鍵で起動し、共有シークレットと許可リストで
相互に登録する。テスト席だけを作り（scripts/federation.py create-test-member）、MCP の公式 SDK で各席のエージェントとして操作する。
さらに、連邦機能を無効にしたサーバーD で既存どおりの動作（連邦のツール・入口・テーブルが無い）を確かめる。

  uv run python scripts/fed_selftest.py     → 結果を標準出力と ~/agent-bridge-results/FED_TEST_RESULT.md（repo の外。BRIDGE_FED_RESULT_PATH で変更可）に書く
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import httpx
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

ROOT = Path(__file__).resolve().parent.parent
from agent_bridge import connector_mode as cm
from agent_bridge import federation as fedm

RESULT_PATH = Path(
    os.environ.get("BRIDGE_FED_RESULT_PATH", Path.home() / "agent-bridge-results" / "FED_TEST_RESULT.md")
)
CANARY = "FEDCANARY-" + secrets.token_hex(6)
SECRET = secrets.token_urlsafe(40)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Rec:
    def __init__(self):
        self.rows: list[tuple[bool, str, str]] = []

    def check(self, name: str, cond, detail: str = "") -> None:
        self.rows.append((bool(cond), name, detail))
        print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail else ""), flush=True)
        if not cond:
            raise AssertionError(name)


class Server:
    def __init__(
        self, name: str, tmp: Path, domain: str | None, peers: str | None, port: int | None = None, extra_env=None
    ):
        self.name, self.domain = name, domain
        self.port = port or free_port()
        self.root = tmp / name
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "data").mkdir(parents=True, exist_ok=True)
        self.db = self.root / "data" / "bridge.db"
        self.log = self.root / "server.log"
        self.env = {
            **os.environ,
            "PYTHONUNBUFFERED": "1",
            "BRIDGE_ROOT": str(self.root),
            "BRIDGE_DATA_KEY": cm.new_data_key(),
        }
        for k in (
            "BRIDGE_FEDERATION",
            "BRIDGE_FED_SECRET",
            "BRIDGE_FED_PEERS",
            "BRIDGE_FED_DOMAIN",
            "BRIDGE_NEGOTIATION",
            "BRIDGE_SIGNUP_CODE",
        ):
            self.env.pop(k, None)
        if domain:
            self.env.update(
                {
                    "BRIDGE_FEDERATION": "1",
                    "BRIDGE_FED_SECRET": SECRET,
                    "BRIDGE_FED_PEERS": peers or "",
                    "BRIDGE_FED_DOMAIN": domain,
                    "BRIDGE_FED_RETRY_BASE": "1",
                }
            )
        self.env.update(extra_env or {})
        self.proc = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        self.logf = open(self.log, "a")
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "agent_bridge.server",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--db",
                str(self.db),
                "--users",
                str(self.root / "config" / "users.json"),
                "--policies",
                str(self.root / "config" / "policies.json"),
                "--public-url",
                self.url,
            ],
            cwd=ROOT,
            stdout=self.logf,
            stderr=subprocess.STDOUT,
            env=self.env,
        )
        for _ in range(150):
            try:
                if httpx.get(self.url + "/healthz", timeout=0.5).status_code == 200:
                    return self
            except httpx.HTTPError:
                pass
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name} exited: " + self.log.read_text(errors="replace")[-2000:])
            time.sleep(0.1)
        raise RuntimeError(f"{self.name} did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if getattr(self, "logf", None) and not self.logf.closed:
            self.logf.close()

    def admin(self, *args) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "federation.py"),
                "--db",
                str(self.db),
                "--public-url",
                self.url,
                *args,
            ],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def status(self) -> dict:
        r = self.admin("status")
        return json.loads(r.stdout)

    def seat(self, user: str, handle: str, display: str) -> str:
        token = "fedtest_" + secrets.token_urlsafe(32)
        r = self.admin(
            "create-test-member",
            user,
            "--display",
            display,
            "--token-sha256",
            hashlib.sha256(token.encode()).hexdigest(),
            "--handle",
            handle,
        )
        assert r.returncode == 0, r.stderr
        return token


def mcp(url: str, token: str) -> Client:
    return Client(
        streamable_http_client(
            url + "/mcp", http_client=create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
        )
    )


async def call(url: str, token: str, tool: str, **args):
    async with mcp(url, token) as c:
        return await c.call_tool(tool, args)


def ok(res) -> dict:
    if res.is_error:
        raise RuntimeError("tool error: " + " ".join(getattr(c, "text", "") for c in res.content))
    sc = res.structured_content
    if sc:
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(res.content[0].text)


def err(res) -> str:
    return " ".join(getattr(c, "text", "") for c in res.content) if res.is_error else ""


def signed_post(target: Server, path: str, body: dict, origin: str, secret: str = SECRET) -> httpx.Response:
    raw = json.dumps(body, ensure_ascii=False).encode()
    ts = str(int(time.time()))
    sig = fedm.sign(secret.encode(), "POST", path, origin, target.domain, ts, raw)
    return httpx.post(
        target.url + path,
        content=raw,
        headers={"content-type": "application/json", fedm.H_ORIGIN: origin, fedm.H_TS: ts, fedm.H_SIG: sig},
        timeout=10,
    )


def wait_until(fn, timeout: float = 20.0, step: float = 0.3):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(step)
    return last


def sent_state(url, token, mid):
    items = ok(asyncio.run(call(url, token, "check_sent")))["sent"]
    return next((i for i in items if i["id"] == mid), None)


def audit(server: Server) -> list[dict]:
    r = server.admin("audit", "--limit", "500")
    return [json.loads(line) for line in r.stdout.splitlines() if line.strip()]


def scan(paths: list[Path], needle: str) -> list[str]:
    hits = []
    for p in paths:
        if p.exists() and needle.encode() in p.read_bytes():
            hits.append(p.name)
    return hits


def run(tmp: Path, rec: Rec) -> None:
    pa, pb = free_port(), free_port()
    A = Server("A", tmp, "fed-a.test", f"fed-b.test=http://127.0.0.1:{pb}", pa, {"BRIDGE_NEGOTIATION": "1"})
    B = Server("B", tmp, "fed-b.test", f"fed-a.test=http://127.0.0.1:{pa}", pb)
    D = Server("D", tmp, None, None)
    servers = [A, B, D]
    try:
        for s in servers:
            s.start()
        # ---------------------------------------------------------------- 無効時（サーバーD）
        r = D.admin("status")
        rec.check("無効時: 運営者コマンドは disabled を返す", "disabled" in r.stdout)
        D_user_tok = "fedtest_" + secrets.token_urlsafe(32)
        con = sqlite3.connect(D.db)
        con.execute(
            "INSERT INTO users(name, display_name, role, token_sha256, created_at) VALUES (?,?,?,?,?)",
            ("fedtest-dora", "ドーラ", "member", "self-only:x", "2026-12-09T00:00:00+00:00"),
        )
        con.execute(
            "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
            ("fedtest-dora", hashlib.sha256(D_user_tok.encode()).hexdigest(), "test", "2026-12-09T00:00:00+00:00"),
        )
        con.commit()
        tables = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        con.close()
        rec.check(
            "無効時: 連邦のテーブルを作らない",
            not any(t.startswith("fed_") for t in tables),
            str(sorted(t for t in tables if "fed" in t)),
        )

        async def tool_names(url, tok):
            async with mcp(url, tok) as c:
                return {t.name for t in (await c.list_tools()).tools}

        dnames = asyncio.run(tool_names(D.url, D_user_tok))
        rec.check(
            "無効時: 連邦のツールを出さない", not any(n.startswith("fed_") for n in dnames), f"{len(dnames)} tools"
        )
        rp = httpx.post(D.url + "/federation/v1/ping", content=b"{}", timeout=5)
        rec.check("無効時: /federation/ は入口が無い（従来どおり 401）", rp.status_code == 401, str(rp.status_code))
        rd = asyncio.run(
            call(
                D.url,
                D_user_tok,
                "create_draft",
                to="bob@fed-b.test",
                type="info_share",
                payload={"category": "general", "text": "x"},
            )
        )
        rec.check("無効時: 住所宛ての下書きは従来どおり宛先エラー", rd.is_error and "宛先" in err(rd), err(rd)[:80])
        who = ok(asyncio.run(call(D.url, D_user_tok, "whoami")))
        rec.check("無効時: whoami に federation 欄が無い", "federation" not in who)

        # ---------------------------------------------------------------- テスト席
        alice = A.seat("fedtest-alice", "alice", "アリス")
        alex = A.seat("fedtest-alex", "alex", "アレックス")  # A の同一サーバー内の回帰確認用
        bob = B.seat("fedtest-bob", "bob", "ボブ")
        carol = B.seat("fedtest-carol", "carol", "キャロル")
        anames = asyncio.run(tool_names(A.url, alice))
        rec.check(
            "有効時: 連邦のツール4件が出る",
            {"fed_set_address", "fed_create_invite", "fed_accept_invite", "fed_list_contacts"} <= anames,
        )
        wa = ok(asyncio.run(call(A.url, alice, "whoami")))
        rec.check(
            "有効時: whoami に住所", wa["federation"]["address"] == "alice@fed-a.test", wa["federation"]["address"]
        )
        r = asyncio.run(call(A.url, alice, "fed_set_address", handle="alice2"))
        rec.check("ハンドルは本人が変更できない", r.is_error and "変更できません" in err(r))
        r = asyncio.run(call(B.url, carol, "fed_set_address", handle="Bad Handle!"))
        rec.check("ハンドルの規則外は拒否", r.is_error)

        # ---------------------------------------------------------------- ペア成立（連邦招待）
        r = asyncio.run(
            call(
                B.url,
                carol,
                "create_draft",
                to="alice@fed-a.test",
                type="info_share",
                payload={"category": "general", "text": "hi"},
            )
        )
        rec.check("住所を知っているだけでは送れない（ペアなし）", r.is_error and "連邦ペア" in err(r), err(r)[:80])
        inv = ok(asyncio.run(call(A.url, alice, "fed_create_invite", label="ボブさん")))
        rec.check(
            "連邦招待コードの発行",
            inv["invite_code"].startswith("pacfi_") and inv["your_address"] == "alice@fed-a.test",
        )
        r = asyncio.run(
            call(
                B.url,
                bob,
                "fed_accept_invite",
                address="alice@fed-a.test",
                invite_code="pacfi_wrong",
                label="アリスさん",
            )
        )
        rec.check("違う招待コードではペアにならない", r.is_error and "ペアを作れません" in err(r), err(r)[:80])
        r = asyncio.run(
            call(B.url, bob, "fed_accept_invite", address="alice@fed-c.test", invite_code=inv["invite_code"], label="x")
        )
        rec.check("許可リスト外のドメインとはペアにならない（送信側で拒否）", r.is_error and "許可リスト" in err(r))
        pr = ok(
            asyncio.run(
                call(
                    B.url,
                    bob,
                    "fed_accept_invite",
                    address="alice@fed-a.test",
                    invite_code=inv["invite_code"],
                    label="アリスさん",
                )
            )
        )
        rec.check(
            "ペア成立（B 側）",
            pr["status"] == "paired" and pr["display_name"] == "アリス",
            json.dumps(pr, ensure_ascii=False),
        )
        ca = ok(asyncio.run(call(A.url, alice, "fed_list_contacts")))["contacts"]
        rec.check(
            "ペア成立（A 側）",
            [c["address"] for c in ca] == ["bob@fed-b.test"]
            and ca[0]["display_name"] == "ボブ"
            and ca[0]["label"] == "ボブさん",
        )
        r = asyncio.run(
            call(
                B.url, carol, "fed_accept_invite", address="alice@fed-a.test", invite_code=inv["invite_code"], label="x"
            )
        )
        rec.check("使用済みの招待コードは使えない", r.is_error)

        # ---------------------------------------------------------------- A → B
        text1 = f"{CANARY} A→B 連邦テスト"
        d = ok(
            asyncio.run(
                call(
                    A.url,
                    alice,
                    "create_draft",
                    to="bob@fed-b.test",
                    type="info_share",
                    payload={"category": "general", "text": text1},
                )
            )
        )
        rec.check(
            "連邦の下書き（ID は連邦の番号帯・確認コードあり）",
            d["draft_id"] >= fedm.DRAFT_ID_BASE and d["federated"] and d["confirm_code"],
        )
        st = A.status()
        rec.check("下書きの段階では配送しない", st["drafts"] == 1 and sum(st["outbox"].values()) == 0)
        r = asyncio.run(call(A.url, alice, "send_draft", draft_id=d["draft_id"], confirm_code="AAA-AAA"))
        rec.check("確認コードが違えば送らない", r.is_error and "確認コードが違います" in err(r))
        r = asyncio.run(
            call(
                A.url,
                alice,
                "create_draft",
                to="bob@fed-b.test",
                type="info_share",
                payload={"category": "money", "text": "x"},
            )
        )
        rec.check("開示ポリシー（既定で禁止のカテゴリ）は連邦でも拒否", r.is_error and "開示ポリシー" in err(r))
        s1 = ok(asyncio.run(call(A.url, alice, "send_draft", draft_id=d["draft_id"], confirm_code=d["confirm_code"])))
        mid1 = s1["id"]
        rec.check("確認コードで送信（連邦）", s1["status"] == "sent" and s1["federated"] and mid1 >= fedm.DRAFT_ID_BASE)
        stt = wait_until(lambda: (x := sent_state(A.url, alice, mid1)) and x["status"] == "delivered" and x)
        rec.check(
            "A→B 配送完了（送信側 delivered）",
            stt and stt["status"] == "delivered",
            json.dumps(stt, ensure_ascii=False),
        )
        rec.check("送信側は受領後に暗号文を削除", A.status()["outbox_bodies_held"] == 0)
        ib = ok(asyncio.run(call(B.url, bob, "check_inbox")))
        rec.check(
            "B の受信箱にメタデータ（本文は返さない）",
            ib["count"] == 1 and ib["messages"][0]["from"] == "alice@fed-a.test" and "payload" not in ib["messages"][0],
        )
        rec.check("受信側は受け取り前は暗号文を保持", B.status()["inbox_messages_held"] == 1)
        rb = ok(asyncio.run(call(B.url, bob, "read_inbox")))
        rec.check(
            "B が本文を受け取る（内容一致）",
            rb["count"] == 1
            and rb["messages"][0]["payload"]["text"] == text1
            and rb["messages"][0]["from"] == "alice@fed-a.test",
            rb["messages"][0]["preview"][:60],
        )
        rec.check("受信側は受け取りと同時に暗号文を削除", B.status()["inbox_messages_held"] == 0)
        rec.check("2回目の受け取りでは返らない", ok(asyncio.run(call(B.url, bob, "read_inbox")))["count"] == 0)
        r = asyncio.run(call(A.url, alice, "recall_message", id=mid1))
        rec.check("連邦ペアへの送信は取り消せない", r.is_error and "取り消せません" in err(r))
        r = asyncio.run(call(B.url, bob, "recall_message", id=mid1))
        rec.check("他人の連邦メッセージ ID の取り消しは拒否", r.is_error)
        ea = [e for e in audit(A) if e["event"] == "fed_delivered"]
        eb = [e for e in audit(B) if e["event"] == "fed_received"]
        rec.check(
            "監査（送信側 fed_delivered・受信側 fed_received）が同じ配送 ID",
            ea and eb and json.loads(ea[-1]["detail"])["delivery_id"] == json.loads(eb[-1]["detail"])["delivery_id"],
        )

        # ---------------------------------------------------------------- B → A
        text2 = f"{CANARY} B→A 返信"
        d2 = ok(
            asyncio.run(
                call(
                    B.url,
                    bob,
                    "create_draft",
                    to="alice@fed-a.test",
                    type="info_share",
                    payload={"category": "general", "text": text2},
                )
            )
        )
        s2 = ok(asyncio.run(call(B.url, bob, "send_draft", draft_id=d2["draft_id"], confirm_code=d2["confirm_code"])))
        stt = wait_until(lambda: (x := sent_state(B.url, bob, s2["id"])) and x["status"] == "delivered" and x)
        rec.check("B→A 配送完了（送信側 delivered）", bool(stt))
        wa = ok(asyncio.run(call(A.url, alice, "whoami")))
        rec.check("A の未読件数に連邦分が入る", wa["unread_count"] == 1)
        ra = ok(asyncio.run(call(A.url, alice, "read_inbox")))
        rec.check(
            "A が本文を受け取る（内容一致）",
            ra["messages"][0]["payload"]["text"] == text2 and ra["messages"][0]["from"] == "bob@fed-b.test",
        )

        # ---------------------------------------------------------------- サーバー間の認証・許可リスト・冪等
        rc = signed_post(A, "/federation/v1/ping", {"v": 1}, origin="fed-c.test")
        rec.check(
            "許可リスト外のサーバーからの要求は拒否（403）",
            rc.status_code == 403 and rc.json()["error"] == "not_allowed",
        )
        rw = signed_post(A, "/federation/v1/ping", {"v": 1}, origin="fed-b.test", secret="wrong-" + SECRET)
        rec.check("シークレットが違う要求は拒否（401）", rw.status_code == 401)
        rn = httpx.post(A.url + "/federation/v1/deliver", content=b"{}", timeout=5)
        rec.check("署名なしの配送は拒否", rn.status_code == 403)
        rp = signed_post(A, "/federation/v1/ping", {"v": 1}, origin="fed-b.test")
        rec.check("正しい署名の ping は通る", rp.status_code == 200 and rp.json()["domain"] == "fed-a.test")
        did = str(uuid.uuid4())
        body = {
            "v": 1,
            "delivery_id": did,
            "from": "bob@fed-b.test",
            "to": "alice@fed-a.test",
            "type": "info_share",
            "category": "general",
            "in_reply_to": None,
            "body": fedm.seal_transit(
                SECRET.encode(),
                {"category": "general", "text": "dup"},
                did,
                "bob@fed-b.test",
                "alice@fed-a.test",
                "info_share",
                "general",
            ),
        }
        r1 = signed_post(A, "/federation/v1/deliver", body, origin="fed-b.test")
        r2 = signed_post(A, "/federation/v1/deliver", body, origin="fed-b.test")
        rec.check(
            "同じ配送 ID の再送は1通として扱う（冪等）",
            r1.json()["status"] == "accepted"
            and r2.json()["status"] == "duplicate"
            and ok(asyncio.run(call(A.url, alice, "check_inbox")))["count"] == 1,
        )
        ok(asyncio.run(call(A.url, alice, "read_inbox")))
        spoof = {**body, "delivery_id": str(uuid.uuid4()), "from": "bob@fed-c.test"}
        rs = signed_post(A, "/federation/v1/deliver", spoof, origin="fed-b.test")
        rec.check("送信元ドメインの詐称は拒否", rs.status_code == 403 and rs.json()["error"] == "domain_mismatch")
        tampered = {**body, "delivery_id": str(uuid.uuid4())}
        rt = signed_post(A, "/federation/v1/deliver", tampered, origin="fed-b.test")
        rec.check("配送区間の暗号文が配送 ID と結び付いている（付け替えは拒否）", rt.status_code == 422)
        notpaired = {**body, "delivery_id": str(uuid.uuid4()), "from": "carol@fed-b.test"}
        rnp = signed_post(A, "/federation/v1/deliver", notpaired, origin="fed-b.test")
        rec.check("ペアでない相手からの配送は拒否", rnp.status_code == 403 and rnp.json()["error"] == "not_paired")

        # ---------------------------------------------------------------- 失敗系1: 相手サーバー停止時の再送
        B.stop()
        text3 = f"{CANARY} 停止中に送る"
        d3 = ok(
            asyncio.run(
                call(
                    A.url,
                    alice,
                    "create_draft",
                    to="bob@fed-b.test",
                    type="info_share",
                    payload={"category": "general", "text": text3},
                )
            )
        )
        s3 = ok(asyncio.run(call(A.url, alice, "send_draft", draft_id=d3["draft_id"], confirm_code=d3["confirm_code"])))
        st3 = wait_until(lambda: (x := sent_state(A.url, alice, s3["id"])) and x["attempts"] >= 2 and x, timeout=15)
        rec.check(
            "停止中は queued のまま再送を続ける",
            st3 and st3["status"] == "queued" and st3.get("error") == "unreachable",
            json.dumps(st3, ensure_ascii=False),
        )
        rec.check("再送待ちの間は送信側が暗号文を保持", A.status()["outbox_bodies_held"] == 1)
        B.start()
        st3 = wait_until(
            lambda: (x := sent_state(A.url, alice, s3["id"])) and x["status"] == "delivered" and x, timeout=30
        )
        rec.check("再起動後に再送で配送完了", bool(st3), json.dumps(st3, ensure_ascii=False))
        rb = ok(asyncio.run(call(B.url, bob, "read_inbox")))
        rec.check("停止中に送ったものが1通だけ届く", rb["count"] == 1 and rb["messages"][0]["payload"]["text"] == text3)
        rec.check("再送の監査（fed_delivery_retry）", any(e["event"] == "fed_delivery_retry" for e in audit(A)))

        # ---------------------------------------------------------------- 失敗系2: 宛先不明 → 不達通知
        r = B.admin("remove-address", "fedtest-bob")
        rec.check("（準備）B で bob の住所を外す", "removed" in r.stdout)
        d4 = ok(
            asyncio.run(
                call(
                    A.url,
                    alice,
                    "create_draft",
                    to="bob@fed-b.test",
                    type="info_share",
                    payload={"category": "general", "text": f"{CANARY} 宛先不明"},
                )
            )
        )
        s4 = ok(asyncio.run(call(A.url, alice, "send_draft", draft_id=d4["draft_id"], confirm_code=d4["confirm_code"])))
        st4 = wait_until(lambda: (x := sent_state(A.url, alice, s4["id"])) and x["status"] == "failed" and x)
        rec.check(
            "宛先不明は再送せず failed",
            st4 and st4["error"] == "unknown_recipient" and st4["attempts"] == 1,
            json.dumps(st4, ensure_ascii=False),
        )
        rec.check("不達でも送信側の暗号文は削除", A.status()["outbox_bodies_held"] == 0)
        nb = ok(asyncio.run(call(A.url, alice, "check_inbox")))
        rec.check("送信者の受信箱に不達通知", nb["count"] == 1 and nb["messages"][0].get("notice"))
        nr = ok(asyncio.run(call(A.url, alice, "read_inbox")))
        rec.check(
            "不達通知の内容（どのメッセージが・なぜ）",
            nr["messages"][0]["type"] == "delivery_failed"
            and nr["messages"][0]["payload"]["message_id"] == s4["id"]
            and "届きませんでした" in nr["messages"][0]["preview"],
            nr["messages"][0]["preview"],
        )
        B.admin("set-address", "fedtest-bob", "bob")

        # ---------------------------------------------------------------- 失敗系3: 再送の打ち切り（unreachable）→ 不達通知（単体）
        from agent_bridge.db import Store

        os.environ["BRIDGE_DATA_KEY"] = A.env["BRIDGE_DATA_KEY"]
        st = Store(tmp / "unit.db")
        con = st._conn
        con.execute(
            "INSERT INTO users(name, display_name, role, token_sha256, created_at) VALUES ('fedtest-u','U','member','x','t')"
        )
        f = fedm.Federation(
            st,
            None,
            fedm.FedConfig(
                domain="fed-u.test",
                peers={"fed-z.test": f"http://127.0.0.1:{free_port()}"},
                secret=SECRET.encode(),
                retry_base=0.5,
            ),
        )
        f.set_address("fedtest-u", "unit", "test")
        with st._lock:
            con.execute(
                "INSERT INTO fed_outbox(delivery_id, sender, recipient, msg_type, category, body_box, state, attempts, next_attempt_at, expires_on) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    did2 := str(uuid.uuid4()),
                    "fedtest-u",
                    "zed@fed-z.test",
                    "info_share",
                    "general",
                    cm.seal(
                        {"category": "general", "text": "u"},
                        "fedqueue",
                        "fedtest-u",
                        "zed@fed-z.test",
                        "info_share",
                        did2,
                    ),
                    "queued",
                    fedm.MAX_ATTEMPTS - 2,
                    "2000-01-01T00:00:00+00:00",
                    "2099-01-01",
                ),
            )
        f.deliver_due()
        mid_u = f.sent_status("fedtest-u")[0]
        rec.check(
            "上限前の失敗は再送待ちに戻る", mid_u["status"] == "queued" and mid_u["attempts"] == fedm.MAX_ATTEMPTS - 1
        )
        with st._lock:
            con.execute("UPDATE fed_outbox SET next_attempt_at='2000-01-01T00:00:00+00:00'")
        f.deliver_due()
        mid_u = f.sent_status("fedtest-u")[0]
        rec.check(
            "試行回数の上限で打ち切り（failed / unreachable）",
            mid_u["status"] == "failed" and mid_u["error"] == "unreachable",
        )
        rec.check(
            "打ち切りでも不達通知が入る",
            f.unread("fedtest-u") == 1 and f.take_inbox("fedtest-u")[0]["payload"]["reason"] == "unreachable",
        )
        st._conn.close()

        # ---------------------------------------------------------------- 交渉は連邦ペアでは始められない
        def autonomy(*args):
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "autonomy.py"), "--db", str(A.db), *args],
                cwd=ROOT,
                env=A.env,
                capture_output=True,
                text=True,
                timeout=60,
            )

        # v93: 交渉のメンバー許可リストは廃止（autonomy.py enable は exit 2）。連邦ペアを交渉から外しているのは
        # 「接続（同じサーバーの connections）している相手とだけ」の条件で、自律設定を mandate にしても変わらない
        ra1 = autonomy("enable", "fedtest-alice")
        rec.check(
            "v93: autonomy.py の enable は廃止（許可リストは無い）",
            ra1.returncode == 2 and "v93 で廃止" in ra1.stderr,
            ra1.stderr.strip()[:60],
        )
        sp = asyncio.run(call(A.url, alice, "set_autonomy_policy", autonomy="mandate", disclosure="L2"))
        r = asyncio.run(call(A.url, alice, "create_mandate", to="bob@fed-b.test", template="work"))
        rec.check(
            "連邦ペアでは自律調整（交渉）のマンデートを作れない（既定の自律設定を mandate にしても、接続していない相手として拒否）",
            not sp.is_error and r.is_error and "接続していません" in err(r),
            err(r)[:80],
        )
        asyncio.run(call(A.url, alice, "set_autonomy_policy", autonomy="inherit"))

        # ---------------------------------------------------------------- 同一サーバー内（連邦有効のサーバーA）の回帰確認
        ok(asyncio.run(call(A.url, alice, "add_contact", user_id="fedtest-alex", label="アレックス")))
        c2 = ok(asyncio.run(call(A.url, alex, "add_contact", user_id="fedtest-alice", label="アリス")))
        rec.check("同一サーバー内: 相互登録でペア成立", c2["status"] == "connected")
        dl = ok(
            asyncio.run(
                call(
                    A.url,
                    alice,
                    "create_draft",
                    to="fedtest-alex",
                    type="info_share",
                    payload={"category": "general", "text": f"{CANARY} local"},
                )
            )
        )
        rec.check(
            "同一サーバー内: 下書き ID は従来の番号帯", dl["draft_id"] < fedm.DRAFT_ID_BASE and "federated" not in dl
        )
        sl = ok(asyncio.run(call(A.url, alice, "send_draft", draft_id=dl["draft_id"], confirm_code=dl["confirm_code"])))
        rc_ = ok(asyncio.run(call(A.url, alice, "recall_message", id=sl["id"])))
        rec.check("同一サーバー内: 受け取り前の取り消しは従来どおりできる", rc_["status"] == "recalled")
        dl = ok(
            asyncio.run(
                call(
                    A.url,
                    alice,
                    "create_draft",
                    to="fedtest-alex",
                    type="info_share",
                    payload={"category": "general", "text": f"{CANARY} local2"},
                )
            )
        )
        sl = ok(asyncio.run(call(A.url, alice, "send_draft", draft_id=dl["draft_id"], confirm_code=dl["confirm_code"])))
        rl = ok(asyncio.run(call(A.url, alex, "read_inbox")))
        rec.check(
            "同一サーバー内: 送受信（fetched）",
            rl["count"] == 1
            and rl["messages"][0]["payload"]["text"].endswith("local2")
            and sent_state(A.url, alice, sl["id"])["status"] == "fetched",
        )

        # ---------------------------------------------------------------- 本文がどこにも残っていないこと
        for s in servers:
            s.stop()
        files = []
        for s in (A, B):
            files += [s.db, Path(str(s.db) + "-wal"), Path(str(s.db) + "-shm"), s.log]
        hits = scan(files, CANARY)
        rec.check("両サーバーの DB（本体・WAL・SHM）とログにカナリア平文が無い", not hits, ",".join(hits) or "none")
        secret_hits = scan(files, SECRET)
        rec.check("共有シークレットが DB・ログに無い", not secret_hits, ",".join(secret_hits) or "none")
    finally:
        for s in servers:
            s.stop()


def main() -> int:
    rec = Rec()
    error = None
    with tempfile.TemporaryDirectory(prefix="fedtest-") as td:
        try:
            run(Path(td), rec)
        except Exception as ex:
            error = f"{type(ex).__name__}: {ex}"
            print("ERROR", error)
            for name in ("A", "B", "D"):
                lp = Path(td) / name / "server.log"
                if lp.exists():
                    print(f"--- {name} log tail ---\n" + lp.read_text(errors="replace")[-1500:])
    passed = sum(1 for r in rec.rows if r[0])
    ok_all = error is None and passed == len(rec.rows)
    RESULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    lines = (
        [
            f"# v60 フェデレーション セルフテスト: {'PASS' if ok_all else 'FAIL'} {passed}/{len(rec.rows)}",
            f"- 実行: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
        ]
        + ([f"- エラー: {error}"] if error else [])
        + [""]
    )
    lines += [f"- {'PASS' if r[0] else 'FAIL'} {r[1]}" + (f" — {r[2]}" if r[2] else "") for r in rec.rows]
    RESULT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{'PASS' if ok_all else 'FAIL'} {passed}/{len(rec.rows)}  → {RESULT_PATH}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
