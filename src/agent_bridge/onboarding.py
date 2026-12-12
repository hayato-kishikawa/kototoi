"""v3 — 招待コード方式のオンボーディング。

人間が扱うのは「招待コード（Claude に渡す）」と「承認ページのリンク（自分のブラウザで開く）」の2つだけ。
生のトークン・URL の組み立て・コマンド入力は全てエージェント側（配布スキル）が行う。

- 招待コード (kind=agent):  `ABR-XXXX-XXXX-XXXX-XXXX`（Crockford Base32, 80bit）。人が読み書きしやすい形
  → POST /invite/redeem で 1回だけ、新しいエージェント用トークン＋接続情報に交換できる
- 承認ページ登録リンク (kind=owner_link): `{public_url}/owner/link/<abl_…>`
  → 本人がブラウザで開き「登録する」を押すと、そのブラウザが持ち主の承認画面にログインした状態になる。
    エージェントには渡さない（渡すとエージェントが自分で承認できてしまうため）

どちらもワンタイム・期限つき（初期値7日）。DB にはハッシュのみ保存する。
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from .branding import NAME
from .config import hash_token, new_token
from .db import Store
from .netutil import request_ip
from .spec import SPEC_HEADER, SPEC_VERSION

# v16: エージェント向けの配布物はパッケージの中（src/agent_bridge/connector/）。/connector/ で配信する URL は不変
CONNECTOR_DIR = Path(__file__).resolve().parent / "connector"
CONNECTOR_FILES = {
    "CONNECTOR.md": "text/markdown; charset=utf-8",
    "connector.yaml": "application/yaml; charset=utf-8",
    "agent_bridge_client.py": "text/x-python; charset=utf-8",
    "PROTOCOL.md": "text/markdown; charset=utf-8",
}  # v10: 自己実装（ルートB）用の仕様書

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_GROUPS = 4
CODE_GROUP_LEN = 4
DEFAULT_INVITE_DAYS = 7

# 失敗が続く送信元を一時的に止める（総当たり対策）
FAIL_WINDOW = 600
FAIL_LIMIT = 10


def new_invite_code() -> str:
    chars = "".join(secrets.choice(CROCKFORD) for _ in range(CODE_GROUPS * CODE_GROUP_LEN))
    return "ABR-" + "-".join(chars[i : i + CODE_GROUP_LEN] for i in range(0, len(chars), CODE_GROUP_LEN))


def normalize_invite_code(code: str) -> str:
    """表記ゆれ（小文字・空白・ハイフン・O/0・I/L/1 の取り違え）を吸収する。"""
    s = (code or "").strip().upper()
    s = s.removeprefix("ABR")
    s = s.replace("-", "").replace(" ", "").replace("　", "")
    s = s.translate(str.maketrans({"O": "0", "I": "1", "L": "1", "U": "V"}))
    return s


def invite_code_hash(code: str) -> str:
    return hashlib.sha256(("agent:" + normalize_invite_code(code)).encode()).hexdigest()


def new_owner_link_code() -> str:
    return "abl_" + secrets.token_urlsafe(32)


def owner_link_hash(code: str) -> str:
    return hashlib.sha256(("owner_link:" + (code or "").strip()).encode()).hexdigest()


def expiry_iso(days: float = DEFAULT_INVITE_DAYS, seconds: float | None = None) -> str:
    delta = timedelta(seconds=seconds) if seconds is not None else timedelta(days=days)
    return (datetime.now(UTC) + delta).isoformat(timespec="seconds")


def issue_member_invite(
    store: Store, inviter: str, label: str, public_url: str, created_by: str, days: float = DEFAULT_INVITE_DAYS
) -> dict:
    """v7: メンバー（運営者を含む）が新しい相手を招待する。作るのは招待レコードだけ（ユーザー行・接続ペアは作らない）。
    招待コードの平文はこの戻り値にだけ現れ、DB にはハッシュだけを保存する。"""
    code = new_invite_code()
    rec = store.create_member_invite(inviter, label, invite_code_hash(code), expiry_iso(days), created_by)
    key = store.active_key(inviter)
    me = store.user_info(inviter) or {}
    return {
        **rec,
        "invite_code": code,
        "base_url": public_url,
        "inviter": inviter,
        "inviter_display_name": me.get("display_name", inviter),
        "inviter_fingerprint": key["fingerprint"] if key else None,
    }


class FailureLimiter:
    def __init__(self) -> None:
        self._fails: dict[str, deque] = defaultdict(deque)

    def blocked(self, key: str) -> bool:
        q = self._fails[key]
        now = time.monotonic()
        while q and now - q[0] > FAIL_WINDOW:
            q.popleft()
        return len(q) >= FAIL_LIMIT

    def fail(self, key: str) -> None:
        self._fails[key].append(time.monotonic())


ERROR_MESSAGES = {
    "invalid": "招待コードが正しくありません（コード違い）。届いた招待文のコードをそのまま渡してください",
    "used": "この招待コードは既に使用済みです。招待した人に新しい招待を頼んでください",
    "expired": "この招待コードは有効期限切れです。招待した人に新しい招待を頼んでください",
    "revoked": "この招待コードは取り消されています。招待した人に新しい招待を頼んでください",
    "inviter_inactive": "招待した人のアカウントが無効になっているため、この招待は使えません",
}


def build_onboarding_app(
    store: Store, public_url: str, limiter: FailureLimiter | None = None, policies=None
) -> Starlette:
    limiter = limiter or FailureLimiter()
    headers = {"Cache-Control": "no-store"}

    async def redeem(request: Request) -> JSONResponse:
        ip = request_ip(request)
        if limiter.blocked(ip):
            store.audit(None, "invite_redeem_failed", None, reason="throttled", ip=ip)
            return JSONResponse(
                {
                    "ok": False,
                    "error": "too_many_attempts",
                    "message": "失敗が続いたため一時的に受け付けを停止しています。10分ほど待ってから再試行してください",
                },
                status_code=429,
                headers=headers,
            )
        try:
            body = await request.json()
            code = body.get("code") if isinstance(body, dict) else None
        except (json.JSONDecodeError, ValueError):
            code = None
        if not isinstance(code, str) or not code.strip() or len(code) > 100:
            limiter.fail(ip)
            store.audit(None, "invite_redeem_failed", None, reason="malformed", ip=ip)
            return JSONResponse(
                {
                    "ok": False,
                    "error": "bad_request",
                    "message": 'JSON で {"code": "ABR-XXXX-XXXX-XXXX-XXXX"} を送ってください',
                },
                status_code=400,
                headers=headers,
            )
        display_name = body.get("display_name") if isinstance(body, dict) else None
        token = new_token()
        result, reason = store.redeem_member_invite(
            invite_code_hash(code), ip, display_name if isinstance(display_name, str) else None, hash_token(token)
        )
        if result is None:
            limiter.fail(ip)
            return JSONResponse(
                {"ok": False, "error": f"code_{reason}", "message": ERROR_MESSAGES[reason]},
                status_code=401,
                headers=headers,
            )
        user, inviter = result["user_id"], result["inviter"]
        if policies is not None:
            # v8: 初期値テンプレート（default_owner）を本人の default として DB にコピー。以後は本人が set_policy で変える
            policies.seed_member(user)
        inv_info = store.user_info(inviter) or {}
        inv_key = store.active_key(inviter)
        mcp_url = f"{public_url}/mcp"
        return JSONResponse(
            {
                "ok": True,
                "server_name": NAME,
                "user_id": user,
                "display_name": result["display_name"],
                "mcp_url": mcp_url,
                "token_type": "Bearer",
                "token": token,
                # v7: 接続できるのは招待した人だけ（他のメンバーとのペアは作らない）
                "inviter": {
                    "user_id": inviter,
                    "display_name": inv_info.get("display_name", inviter),
                    "key_fingerprint": inv_key["fingerprint"] if inv_key else None,
                },
                "members": [{"user_id": inviter, "display_name": inv_info.get("display_name", inviter)}],
                "client": f"{public_url}/connector/agent_bridge_client.py",
                "instructions": f"{public_url}/connector/CONNECTOR.md",
                "next_steps": [
                    "token は秘密情報。持ち主に表示しない・チャットに書かない。クライアントの保存場所にだけ置く",
                    "鍵ペアを生成し、公開鍵だけを register_key で登録する（秘密鍵はサーバーに送らない）",
                    "招待文に載っていた『招待した人の鍵』の確認コードと inviter.key_fingerprint を照合する",
                    "whoami で接続を確認する",
                    "招待した人宛てに自己紹介の info_share（category=general）を作り、平文を持ち主に見せて承認を得てから送る",
                ],
            },
            headers=headers,
        )

    async def connector_file(request: Request) -> Response:
        # v4: Muse 用コネクタ記述の配信（秘密情報を含まない公開ファイル。{{PUBLIC_URL}} を公開 URL に置換）
        name = request.path_params.get("name", "CONNECTOR.md")
        if name not in CONNECTOR_FILES:
            return PlainTextResponse("not found", status_code=404)
        text = (CONNECTOR_DIR / name).read_text(encoding="utf-8").replace("{{PUBLIC_URL}}", public_url)
        return PlainTextResponse(
            text,
            media_type=CONNECTOR_FILES[name],
            headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff", SPEC_HEADER: SPEC_VERSION},
        )  # v62: 仕様バージョン（機械可読の付記）

    return Starlette(
        routes=[
            Route("/invite/redeem", redeem, methods=["POST"]),
            Route("/connector", connector_file, methods=["GET"]),
            Route("/connector/", connector_file, methods=["GET"]),
            Route("/connector/{name}", connector_file, methods=["GET"]),
        ]
    )
