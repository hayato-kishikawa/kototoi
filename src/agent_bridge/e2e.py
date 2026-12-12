"""v5 — E2E 暗号化のサーバー側（形式検査と鍵指紋のみ。サーバーは秘密鍵を持たず、復号処理も持たない）。

暗号エンベロープ形式 ab-e2e-1（クライアント実装: src/agent_bridge/connector/agent_bridge_client.py）:

    {
      "v":     "ab-e2e-1",
      "alg":   "X25519-HKDF-SHA256-ChaCha20Poly1305",
      "skid":  送信者の鍵 ID（= 送信者公開鍵の指紋）,
      "rkid":  受信者の鍵 ID（= 受信者公開鍵の指紋）,
      "epk":   使い捨て公開鍵 32byte（base64url）,
      "nonce": 12byte（base64url）,
      "ct":    暗号文＋認証タグ（base64url）
    }

    鍵導出:  ikm  = X25519(e, R) || X25519(S, R)        … 送信者認証つき（S=送信者の静的鍵）
             salt = epk || R_pub || S_pub
             key  = HKDF-SHA256(ikm, salt, info="agent-bridge e2e v1", 32)
    AEAD:    ChaCha20-Poly1305(key, nonce, plaintext, aad)
    AAD:     {"v","from","to","type","category","in_reply_to","skid","rkid"} の正規化 JSON
             → サーバーがメタデータ（送信者・宛先・型・カテゴリ・返信先）を書き換えると復号に失敗する
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

ENVELOPE_VERSION = "ab-e2e-1"
ENVELOPE_ALG = "X25519-HKDF-SHA256-ChaCha20Poly1305"
ENVELOPE_KEYS = {"v", "alg", "skid", "rkid", "epk", "nonce", "ct"}
MAX_CT_BYTES = 6144  # 平文の上限（クライアント側 4KB）＋余裕
MAX_ENVELOPE_JSON = 10_000
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class EnvelopeError(ValueError):
    pass


def b64d(s: str, expect_len: int | None = None, field: str = "") -> bytes:
    if not isinstance(s, str) or not s or len(s) > MAX_ENVELOPE_JSON:
        raise EnvelopeError(f"{field} は base64url 文字列でなければなりません")
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise EnvelopeError(f"{field} の base64url が不正です") from None
    if expect_len is not None and len(raw) != expect_len:
        raise EnvelopeError(f"{field} の長さが不正です（{expect_len} バイトであること）")
    return raw


def fingerprint(public_key: bytes) -> str:
    """公開鍵の指紋（= 鍵 ID）。人が見比べやすい 16 文字（80bit）、4文字ずつ区切り。"""
    h = hashlib.sha256(b"ab-e2e-1 key\x00" + public_key).digest()[:10]
    bits = int.from_bytes(h, "big")
    chars = "".join(CROCKFORD[(bits >> (5 * i)) & 31] for i in reversed(range(16)))
    return "-".join(chars[i : i + 4] for i in range(0, 16, 4))


def parse_public_key(public_key_b64: str) -> bytes:
    raw = b64d(public_key_b64, 32, "public_key")
    if raw == b"\x00" * 32:
        raise EnvelopeError("public_key が不正です")
    return raw


def looks_like_plaintext(data: bytes) -> bool:
    """暗号文の代わりに平文（を base64 にしたもの）が入っていないかの粗い検査。
    ChaCha20 の出力はランダムなバイト列で、UTF-8 の印字可能テキストとして読めることはまず無い。"""
    if len(data) < 8:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return printable / max(len(text), 1) > 0.85


def validate_envelope(envelope, sender_kid: str, recipient_kid: str) -> dict:
    """暗号エンベロープの形式を検査し、正規化した dict を返す。平文・形式違反は EnvelopeError。"""
    if isinstance(envelope, str):
        try:
            envelope = json.loads(envelope)
        except json.JSONDecodeError:
            raise EnvelopeError(
                "envelope は ab-e2e-1 形式の JSON オブジェクトでなければなりません（平文は受け付けません）"
            ) from None
    if not isinstance(envelope, dict):
        raise EnvelopeError("envelope は ab-e2e-1 形式の JSON オブジェクトでなければなりません（平文は受け付けません）")
    keys = set(envelope)
    if keys != ENVELOPE_KEYS:
        extra = sorted(keys - ENVELOPE_KEYS)
        missing = sorted(ENVELOPE_KEYS - keys)
        raise EnvelopeError(
            f"envelope のフィールドが不正です（余分: {extra}, 不足: {missing}）。平文フィールドは受け付けません"
        )
    if envelope["v"] != ENVELOPE_VERSION or envelope["alg"] != ENVELOPE_ALG:
        raise EnvelopeError(f"未対応の形式です（v={ENVELOPE_VERSION}, alg={ENVELOPE_ALG} のみ）")
    if envelope["skid"] != sender_kid:
        raise EnvelopeError("skid が送信者の現在の公開鍵と一致しません（鍵を登録・更新してください）")
    if envelope["rkid"] != recipient_kid:
        raise EnvelopeError(
            "rkid が宛先の現在の公開鍵と一致しません（get_public_key で最新の鍵を取得して暗号化し直してください）"
        )
    epk = b64d(envelope["epk"], 32, "epk")
    if epk == b"\x00" * 32:
        raise EnvelopeError("epk が不正です")
    b64d(envelope["nonce"], 12, "nonce")
    ct = b64d(envelope["ct"], None, "ct")
    if not 17 <= len(ct) <= MAX_CT_BYTES:
        raise EnvelopeError(f"ct の長さが不正です（17〜{MAX_CT_BYTES} バイト）")
    if looks_like_plaintext(ct):
        raise EnvelopeError("ct が暗号文ではなく平文に見えます。平文は受け付けません")
    normalized = {k: envelope[k] for k in sorted(ENVELOPE_KEYS)}
    if len(json.dumps(normalized)) > MAX_ENVELOPE_JSON:
        raise EnvelopeError("envelope が大きすぎます")
    return normalized


def ct_size(envelope: dict) -> int:
    return len(b64d(envelope["ct"], None, "ct"))
