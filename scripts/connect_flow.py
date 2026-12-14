"""v12 — 接続の入口（/connect と OAuth 2.1）を外から使う検証用ヘルパー。selftest.py と verify_connect.py が使う。

- connect_page(): 接続ページで招待コードを確認 → 接続し、一度だけ表示される API キーを読み取る（人がブラウザでやる操作）
- connect_link(): v17 の招待リンク（/connect?c=…）を開き → 1画面の『接続する』を押し → 完了画面の接続コードを読み取る
- rotate_key():   キーの再発行ページで新しいキーを得る
- oauth_with_sdk(): 公式 MCP SDK の OAuthClientProvider に MCP の URL だけを渡し、
                    401 → 保護リソースメタデータ → 認可サーバーメタデータ → 動的クライアント登録 → PKCE 付き認可
                    → 同意画面 → トークン の発見と取得を SDK 自身にやらせる。同意画面の操作だけをこちらで代行する
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

import httpx
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

KEY_RE = re.compile(r"(abr_[A-Za-z0-9_-]{20,})")
CONNECT_CODE_RE = re.compile(r"(abc2\.[A-Za-z0-9_-]{20,})")


def tool_result(r) -> dict:
    if r.structured_content:
        return r.structured_content
    import json

    text = "".join(getattr(c, "text", "") for c in r.content)
    try:
        return json.loads(text)
    except ValueError:
        return {"error_text": text, "is_error": r.is_error}


def connect_page(base: str, code: str, display_name: str = "", confirm: bool = True) -> tuple[int, str, str | None]:
    """戻り値 (最後の HTTP ステータス, 最後のページ本文, API キー or None)"""
    with httpx.Client(base_url=base, follow_redirects=False, timeout=20) as c:
        r = c.post("/connect", data={"code": code, "step": "check"})
        if r.status_code != 200 or not confirm:
            return r.status_code, r.text, None
        r = c.post("/connect", data={"code": code, "step": "confirm", "display_name": display_name})
        m = KEY_RE.search(r.text)
        return r.status_code, r.text, (m.group(1) if m else None)


def connect_link(link: str, display_name: str = "", press: bool = True, forwarded_for: str | None = None) -> dict:
    """招待リンクを人がブラウザで開いて『接続する』を押すのと同じ操作。
    戻り値 {get_status, get_body, status, body, connect_code, key}（press=False なら開くだけ）"""
    u = urlparse(link)
    base = f"{u.scheme}://{u.netloc}"
    # forwarded_for: テストで送信元を分けたいとき（サーバーはループバックからの X-Forwarded-For だけを送信元として扱う）
    headers = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
    with httpx.Client(base_url=base, follow_redirects=False, timeout=20, headers=headers) as c:
        g = c.get(f"{u.path}?{u.query}")
        out = {
            "get_status": g.status_code,
            "get_body": g.text,
            "status": None,
            "body": "",
            "connect_code": None,
            "key": None,
        }
        if g.status_code != 200 or not press:
            return out
        # v48: 招待ページからフォームは撤去した。サーバーに残る POST /connect（step=confirm）を直接呼ぶ（検証用）
        data = {"code": parse_qs(u.query).get("c", [""])[0], "step": "confirm", "display_name": display_name}
        r = c.post("/connect", data=data)
        m, k = CONNECT_CODE_RE.search(r.text), KEY_RE.search(r.text)
        out.update(
            status=r.status_code,
            body=r.text,
            connect_code=m.group(1) if m else None,
            key=k.group(1) if k else None,
            headers=dict(r.headers),
        )
        return out


def rotate_key(base: str, old_key: str) -> tuple[int, str | None]:
    with httpx.Client(base_url=base, follow_redirects=False, timeout=20) as c:
        r = c.post("/connect/rotate", data={"api_key": old_key})
        m = KEY_RE.search(r.text)
        return r.status_code, (m.group(1) if m else None)


async def whoami(url: str, key: str, header: str = "authorization") -> dict:
    headers = {"Authorization": f"Bearer {key}"} if header == "authorization" else {"X-API-Key": key}
    async with Client(streamable_http_client(url, http_client=create_mcp_http_client(headers=headers))) as c:
        r = await c.call_tool("whoami", {})
        return tool_result(r)


class MemoryStorage:
    def __init__(self):
        self.tokens: OAuthToken | None = None
        self.client: OAuthClientInformationFull | None = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


async def oauth_with_sdk(
    url: str,
    invite_code: str | None = None,
    api_key: str | None = None,
    display_name: str = "",
    forwarded_for: str | None = None,
) -> tuple[dict, dict]:
    """公式 SDK の OAuth クライアントで接続して whoami を呼ぶ。戻り値 (whoami, 途中経過の記録)"""
    trace: dict = {}
    box: dict = {}
    base = f"{urlparse(url).scheme}://{urlparse(url).netloc}"

    async def redirect_handler(auth_url: str) -> None:
        # ここから先は「人がブラウザで同意画面を操作する」部分を代行する
        trace["authorization_url"] = auth_url.split("?")[0]
        trace["resource"] = parse_qs(urlparse(auth_url).query).get("resource", [None])[
            0
        ]  # v57: 認可要求の resource（パスごとに一致させる）
        # forwarded_for: テストで送信元を分けたいとき（同意画面の総当たり対策の枠を、前の検査の失敗と分ける）
        xh = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
        async with httpx.AsyncClient(follow_redirects=False, timeout=20, headers=xh) as h:
            r = await h.get(auth_url)
            trace["authorize_status"] = r.status_code
            consent = r.headers["location"]
            trace["consent_page"] = consent.split("?")[0]
            req = parse_qs(urlparse(consent).query)["req"][0]
            if api_key:
                r = await h.post(f"{base}/connect/authorize", data={"req": req, "step": "member", "api_key": api_key})
            else:
                r = await h.post(f"{base}/connect/authorize", data={"req": req, "step": "check", "code": invite_code})
                trace["consent_check_status"] = r.status_code
                trace["consent_shows_inviter"] = "招待した人" in r.text
                r = await h.post(
                    f"{base}/connect/authorize",
                    data={"req": req, "step": "confirm", "code": invite_code, "display_name": display_name},
                )
            trace["consent_submit_status"] = r.status_code
            q = parse_qs(urlparse(r.headers.get("location", "")).query)
            box["code"], box["state"] = q.get("code", [None])[0], q.get("state", [None])[0]

    async def callback_handler() -> AuthorizationCodeResult:
        return AuthorizationCodeResult(code=box["code"], state=box["state"])

    storage = MemoryStorage()
    provider = OAuthClientProvider(
        server_url=url,
        client_metadata=OAuthClientMetadata(
            client_name="Personal Agent Connector verify (SDK)",
            redirect_uris=["http://localhost:47123/callback"],
            grant_types=["authorization_code"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        ),
        storage=storage,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )
    http = create_mcp_http_client(auth=provider)  # SDK の httpx2 クライアント（OAuthClientProvider は httpx2.Auth）
    async with Client(streamable_http_client(url, http_client=http)) as c:
        r = await c.call_tool("whoami", {})
        who = tool_result(r)
    trace["registered_client"] = bool(storage.client and storage.client.client_id)
    trace["got_token"] = bool(storage.tokens and storage.tokens.access_token)
    trace["access_token"] = storage.tokens.access_token if storage.tokens else None
    return who, trace


# ---- v33: 自分で始める（/connect/start）と管理画面（/me） ------------------------------------------------
# 完了画面の「アカウント <b>ID</b>（表示名: …）を作りました」／「Created the account <b>ID</b>」から、割り当てられた ID を読む
SIGNUP_ID_RE = re.compile(r"(?:アカウント|Created the account) <b>([^<]+)</b>")


def self_signup(base: str, display_name: str, forwarded_for: str | None = None, extra: dict | None = None) -> dict:
    """人がブラウザで『招待なしで新しく始める』フォームを送るのと同じ操作（入力は表示名だけ。ID はサーバーが割り当てる）。
    戻り値 {status, body, connect_code, key, user_id, headers}。user_id は完了画面に出た割り当て済みの ID（作れなかったら None）"""
    headers = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
    with httpx.Client(base_url=base, follow_redirects=False, timeout=20, headers=headers) as c:
        r = c.post("/connect/start", data={"step": "create", "display_name": display_name, **(extra or {})})
        m, k = CONNECT_CODE_RE.search(r.text), KEY_RE.search(r.text)
        u = SIGNUP_ID_RE.search(r.text) if r.status_code == 200 else None
        return {
            "status": r.status_code,
            "body": r.text,
            "connect_code": m.group(1) if m else None,
            "key": k.group(1) if k else None,
            "user_id": u.group(1) if u else None,
            "headers": dict(r.headers),
        }


class MePage:
    """管理画面（/me）を人がブラウザで操作するのと同じ操作（クッキーと CSRF トークンを引き継ぐ）。"""

    CSRF_RE = re.compile(r'<input type="hidden" name="csrf" value="([^"]+)">')

    def __init__(self, base: str, forwarded_for: str | None = None):
        headers = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
        self.c = httpx.Client(base_url=base, follow_redirects=False, timeout=20, headers=headers)
        self.csrf = None
        self.last = None

    def login(self, secret: str) -> httpx.Response:
        r = self.c.post("/me", data={"action": "login", "secret": secret})
        self.last = r
        if r.status_code == 303:
            return self.get()
        return r

    def get(self) -> httpx.Response:
        r = self.c.get("/me")
        m = self.CSRF_RE.search(r.text)
        self.csrf = m.group(1) if m else None
        self.last = r
        return r

    def act(self, action: str, **fields) -> httpx.Response:
        r = self.c.post("/me", data={"action": action, "csrf": self.csrf or "", **fields})
        m = self.CSRF_RE.search(r.text)
        if m:
            self.csrf = m.group(1)
        self.last = r
        return r

    def close(self) -> None:
        self.c.close()


# ---- v34: OAuth を素の HTTP で1段ずつ（client_secret_basic / client_secret_post の検証と、交換の失敗→やり直し） -------
def oauth_register(
    base: str, auth_method: str, client_name: str = "PAC v34 check", headers: dict | None = None
) -> dict:
    """動的クライアント登録。戻り値は登録応答（client_id・client_secret など）。"""
    r = httpx.post(
        f"{base}/register",
        json={
            "client_name": client_name,
            "redirect_uris": ["http://localhost:47124/callback"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        },
        headers=headers or {},
        timeout=20,
    )
    r.raise_for_status()
    return r.json()


def oauth_authorize(
    base: str,
    client: dict,
    invite_code: str | None = None,
    api_key: str | None = None,
    display_name: str = "",
    headers: dict | None = None,
) -> dict:
    """認可（PKCE S256）→ 同意画面で招待コード（または接続コード・キー）を入れて許可 → 認可コード。戻り値 {code, verifier, status}"""
    import base64 as _b
    import hashlib as _h
    import secrets as _s

    verifier = _s.token_urlsafe(48)
    challenge = _b.urlsafe_b64encode(_h.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = _s.token_urlsafe(12)
    with httpx.Client(base_url=base, follow_redirects=False, timeout=20, headers=headers or {}) as c:
        r = c.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": client["redirect_uris"][0],
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
            },
        )
        if r.status_code != 302:
            return {"code": None, "verifier": verifier, "status": r.status_code}
        req = parse_qs(urlparse(r.headers["location"]).query)["req"][0]
        if api_key:
            r = c.post("/connect/authorize", data={"req": req, "step": "member", "api_key": api_key})
        else:
            r = c.post(
                "/connect/authorize",
                data={"req": req, "step": "confirm", "code": invite_code, "display_name": display_name},
            )
        q = parse_qs(urlparse(r.headers.get("location", "")).query)
        ok_state = q.get("state", [None])[0] == state
        return {"code": q.get("code", [None])[0] if ok_state else None, "verifier": verifier, "status": r.status_code}


def oauth_token(
    base: str,
    client: dict,
    code: str,
    verifier: str,
    method: str,
    secret: str | None = None,
    headers: dict | None = None,
) -> httpx.Response:
    """認可コードをトークンに交換する。method: basic（client_id とシークレットを Authorization: Basic だけで送る）/ post（本文で送る）"""
    import base64 as _b
    from urllib.parse import quote as _q

    secret = client.get("client_secret") if secret is None else secret
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": client["redirect_uris"][0],
        "code_verifier": verifier,
    }
    h = dict(headers or {})
    if method == "basic":
        h["Authorization"] = (
            "Basic " + _b.b64encode(f"{_q(client['client_id'], safe='')}:{_q(secret or '', safe='')}".encode()).decode()
        )
    else:
        data["client_id"] = client["client_id"]
        if secret:
            data["client_secret"] = secret
    return httpx.post(f"{base}/token", data=data, headers=h, timeout=20)
