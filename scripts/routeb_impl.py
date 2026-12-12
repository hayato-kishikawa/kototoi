"""ルートB（仕様ベースの自己実装）の独立実装 — src/agent_bridge/connector/PROTOCOL.md だけを見て書いたもの。

公式クライアント（agent_bridge_client.py）は一切 import しない。セルフテストでこの実装と公式クライアントを
相互に送受信させ、仕様書だけで接続から送受信まで実装できること（仕様書の自己完結性）を確かめる。
依存: httpx（HTTPS）と cryptography（X25519・HKDF・ChaCha20-Poly1305）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # PROTOCOL.md §4.3
V, ALG = "ab-e2e-1", "X25519-HKDF-SHA256-ChaCha20Poly1305"  # §4.4


# ---- §4.1 表記 ----------------------------------------------------------------------
def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canon(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---- §4.3 指紋 ----------------------------------------------------------------------
def fingerprint(pub: bytes) -> str:
    h = hashlib.sha256(b"ab-e2e-1 key" + b"\x00" + pub).digest()
    bits = int.from_bytes(h[:10], "big")
    chars = "".join(CROCKFORD[(bits >> (5 * (15 - i))) & 31] for i in range(16))
    return "-".join(chars[i : i + 4] for i in range(0, 16, 4))


# ---- §3.2 / §4.2 鍵 -----------------------------------------------------------------
def raw_pub(sk: X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def keypair(secret: bytes | None = None) -> tuple[bytes, bytes]:
    sk = X25519PrivateKey.from_private_bytes(secret) if secret else X25519PrivateKey.generate()
    return sk.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ), raw_pub(sk)


def dh(sec: bytes, pub: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sec).exchange(X25519PublicKey.from_public_bytes(pub))


def derive(ikm: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"agent-bridge e2e v1").derive(ikm)


def aad(meta: dict, skid: str, rkid: str) -> bytes:  # §4.5
    return canon(
        {
            "v": V,
            "from": meta["from"],
            "to": meta["to"],
            "type": meta["type"],
            "category": meta["category"],
            "in_reply_to": meta.get("in_reply_to"),
            "skid": skid,
            "rkid": rkid,
        }
    )


# ---- §4.5 暗号化 / §4.7 復号 ---------------------------------------------------------
def encrypt(
    plaintext: bytes,
    s_sec: bytes,
    s_pub: bytes,
    r_pub: bytes,
    meta: dict,
    e_sec: bytes | None = None,
    nonce: bytes | None = None,
) -> dict:
    e_sec, e_pub = keypair(e_sec)
    key = derive(dh(e_sec, r_pub) + dh(s_sec, r_pub), e_pub + r_pub + s_pub)
    nonce = nonce or os.urandom(12)
    skid, rkid = fingerprint(s_pub), fingerprint(r_pub)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad(meta, skid, rkid))
    return {
        "v": V,
        "alg": ALG,
        "skid": skid,
        "rkid": rkid,
        "epk": b64url(e_pub),
        "nonce": b64url(nonce),
        "ct": b64url(ct),
    }


def decrypt(env: dict, r_sec: bytes, r_pub: bytes, s_pub: bytes, meta: dict) -> bytes:
    epk = unb64url(env["epk"])
    key = derive(dh(r_sec, epk) + dh(r_sec, s_pub), epk + r_pub + s_pub)
    return ChaCha20Poly1305(key).decrypt(
        unb64url(env["nonce"]), unb64url(env["ct"]), aad(meta, env["skid"], env["rkid"])
    )


# ---- §2 MCP Streamable HTTP ---------------------------------------------------------
class Session:
    def __init__(self, mcp_url: str, token: str):
        self.url, self.n, self.sid = mcp_url, 0, None
        self.h = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-06-18",
        }
        self.http = httpx.Client(timeout=20)

    def _post(self, body: dict):
        h = dict(self.h, **({"Mcp-Session-Id": self.sid} if self.sid else {}))
        r = self.http.post(self.url, content=json.dumps(body), headers=h)
        if r.status_code == 401:
            raise PermissionError("401")
        if r.headers.get("mcp-session-id"):
            self.sid = r.headers["mcp-session-id"]
        if "event-stream" in r.headers.get("content-type", ""):
            for line in r.text.splitlines():
                if line.startswith("data:"):
                    m = json.loads(line[5:])
                    if m.get("id") == body.get("id"):
                        return m
            return None
        return r.json() if r.text.strip() else None

    def __enter__(self):
        self.n += 1
        self._post(
            {
                "jsonrpc": "2.0",
                "id": self.n,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "routeb", "version": "1"},
                },
            }
        )
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def __exit__(self, *a):
        if self.sid:
            self.http.delete(self.url, headers=dict(self.h, **{"Mcp-Session-Id": self.sid}))
        self.http.close()

    def call(self, name: str, args: dict | None = None) -> tuple[bool, dict]:
        self.n += 1
        m = self._post(
            {"jsonrpc": "2.0", "id": self.n, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
        )
        res = (m or {}).get("result", {})
        data = res.get("structuredContent")
        if data is None:
            text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            try:
                data = json.loads(text) if text.strip() else {}
            except ValueError:
                data = {"text": text}
        return bool(res.get("isError")), data


# ---- §3.1 交換 ----------------------------------------------------------------------
def redeem(base_url: str, code: str, display_name: str | None = None) -> dict:
    body = {"code": code}
    if display_name:
        body["display_name"] = display_name
    r = httpx.post(f"{base_url.rstrip('/')}/invite/redeem", json=body, timeout=20)
    data = r.json()
    if r.status_code != 200 or not data.get("ok"):
        raise RuntimeError(f"redeem failed: {r.status_code} {data.get('error')}")
    return data


# ---- §6.2 型の検査（info_share だけの最小版） ------------------------------------------
def check_info_share(payload: dict) -> bool:
    return (
        isinstance(payload, dict)
        and set(payload) == {"category", "text"}
        and payload["category"] in ("general", "travel", "schedule_detail", "address", "money", "health", "third_party")
        and isinstance(payload["text"], str)
        and 1 <= len(payload["text"]) <= 500
    )
