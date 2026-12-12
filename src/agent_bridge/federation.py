"""v60: フェデレーション最小実験（別々に建てたサーバー同士の、通常メッセージの配送）。

設計: federation-design.md §9（確定版）。要点:
- 住所は `handle@domain`。handle は本人が決める（サーバー内で一意・本人は変更不可）。内部 ID とは別の対応表で持つ。
- 宛先サーバーの解決は許可リスト（BRIDGE_FED_PEERS）の静的登録だけ。リスト外のサーバーとは送受信しない。
- サーバー間認証は共有シークレット（BRIDGE_FED_SECRET）の HMAC-SHA256 署名。許可リストの検査を署名の検査より先に行う。
- ペアは連邦招待コードがあって初めて成立する（住所を知っているだけでは届かない）。
- 送信は現行どおり「下書き → 確認コード → 送信」を送信側サーバーが強制する。連邦配送は送信確定後の配送だけを担う。
- 本文は配送区間だけ共有シークレットから導いた鍵で包む（保存時の暗号化は各サーバーの BRIDGE_DATA_KEY のまま）。
  送信側は受領応答を得た時点で、受信側は持ち主が受け取った時点で暗号文を削除する。監査・ログに本文を残さない。
- 一時失敗は指数バックオフで再送（配送 ID で冪等）。恒常失敗・打ち切りは送信者の受信箱に「届かなかった」通知を入れる。
- 連邦ペアでは送信取り消しと自律調整（交渉）はできない。

有効化: BRIDGE_FEDERATION=1 かつ BRIDGE_FED_SECRET（32文字以上）と BRIDGE_FED_PEERS が設定されているときだけ。
無効なら連邦のテーブル・ツール・エンドポイント・配送スレッドを一切作らない（既存の動作は変わらない）。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import connector_mode as cm
from . import guardrails as g
from .db import LABEL_MAX, Store, clean_name, now_iso

log = logging.getLogger("agent_bridge.federation")

ENABLE_ENV = "BRIDGE_FEDERATION"
SECRET_ENV = "BRIDGE_FED_SECRET"
PEERS_ENV = "BRIDGE_FED_PEERS"
DOMAIN_ENV = "BRIDGE_FED_DOMAIN"
RETRY_BASE_ENV = "BRIDGE_FED_RETRY_BASE"

PROTOCOL = "pac-fed-v1"
DRAFT_ID_BASE = 1_000_000_000  # 連邦の下書き・送信メッセージの ID（既存の ID と重ならない番号帯）
INBOX_ID_BASE = 2_000_000_000  # 連邦で受け取ったメッセージの ID
MAX_ATTEMPTS = 6  # 一時失敗の再送を含めた試行回数の上限
RETRY_FACTOR = 4  # 30秒 → 2分 → 8分 → 32分 → 約2時間
CLOCK_SKEW = 300  # 署名の時刻のずれの許容（秒）
MAX_BODY = 64 * 1024
INVITE_TTL_DAYS = 7
MAX_OPEN_INVITES = 3
SENT_KEEP_DAYS = 7  # 配送済み・不達の送信側ステータスを残す日数（本文は残さない）
SEEN_KEEP_DAYS = 30  # 受け取った配送 ID（冪等キー）を覚えておく日数
HTTP_TIMEOUT = 10.0

HANDLE_RE = re.compile(r"^[a-z][a-z0-9_-]{2,29}$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
HANDLE_RULE_TEXT = "英小文字で始まる 3〜30 文字。使えるのは英小文字・数字・ - ・ _"
RESERVED_HANDLES = frozenset({"system", "admin", "operator", "postmaster", "abuse", "root", "support", "security"})

H_ORIGIN = "x-pac-fed-origin"
H_TS = "x-pac-fed-timestamp"
H_SIG = "x-pac-fed-signature"

FED_SCHEMA = """
CREATE TABLE IF NOT EXISTS fed_addresses (
    user        TEXT PRIMARY KEY REFERENCES users(name),
    handle      TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fed_invites (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    inviter      TEXT NOT NULL REFERENCES users(name),
    label        TEXT NOT NULL,
    code_sha256  TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    used_at      TEXT,
    used_by      TEXT
);
CREATE TABLE IF NOT EXISTS fed_contacts (
    user            TEXT NOT NULL REFERENCES users(name),
    remote          TEXT NOT NULL,                 -- 相手の住所 handle@domain
    label           TEXT NOT NULL,                 -- 持ち主がその相手を呼ぶ名前（持ち主にだけ見せる）
    remote_display  TEXT NOT NULL DEFAULT '',      -- 相手の表示名（ペア成立時に相手のサーバーから受け取る）
    created_via     TEXT NOT NULL CHECK (created_via IN ('invited', 'accepted')),
    created_at      TEXT NOT NULL,
    PRIMARY KEY (user, remote)
);
CREATE TABLE IF NOT EXISTS fed_drafts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    owner          TEXT NOT NULL REFERENCES users(name),
    recipient      TEXT NOT NULL,
    msg_type       TEXT NOT NULL,
    category       TEXT NOT NULL,
    in_reply_to    INTEGER,
    body_box       TEXT NOT NULL,
    confirm_sha256 TEXT NOT NULL,
    attempts       INTEGER NOT NULL DEFAULT 0,
    expires_at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fed_outbox (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id      TEXT NOT NULL UNIQUE,
    sender           TEXT NOT NULL REFERENCES users(name),
    recipient        TEXT NOT NULL,
    msg_type         TEXT NOT NULL,
    category         TEXT NOT NULL,
    in_reply_to      INTEGER,
    body_box         TEXT,                         -- 受領応答・不達の時点で NULL にする
    state            TEXT NOT NULL CHECK (state IN ('queued', 'delivered', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TEXT,
    last_error       TEXT,
    expires_on       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fed_inbox (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient    TEXT NOT NULL REFERENCES users(name),
    sender       TEXT NOT NULL,                    -- 相手の住所、または 'system'（不達通知）
    kind         TEXT NOT NULL CHECK (kind IN ('message', 'notice')),
    msg_type     TEXT NOT NULL,
    category     TEXT NOT NULL,
    in_reply_to  INTEGER,
    body_box     TEXT NOT NULL,
    expires_on   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fed_inbox_recipient ON fed_inbox(recipient);
CREATE TABLE IF NOT EXISTS fed_seen (
    delivery_id  TEXT PRIMARY KEY,
    origin       TEXT NOT NULL,
    expires_on   TEXT NOT NULL
);
"""


class FedError(ValueError):
    """持ち主（エージェント）に見せてよい理由つきのエラー。"""


# ============================================================== 設定
@dataclass
class FedConfig:
    domain: str
    peers: dict[str, str]  # domain -> base URL
    secret: bytes = field(repr=False)
    retry_base: float = 30.0


def enabled_flag() -> bool:
    return os.environ.get(ENABLE_ENV, "").strip() == "1"


def parse_peers(raw: str) -> dict[str, str]:
    """`domain` または `domain=https://base-url` をカンマ区切りで。URL を省略すると https://domain。"""
    peers: dict[str, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        dom, _, url = item.partition("=")
        dom = dom.strip().lower()
        url = (url.strip() or f"https://{dom}").rstrip("/")
        if not DOMAIN_RE.match(dom) and dom != "localhost":
            raise ValueError(f"{PEERS_ENV}: ドメインの形式が不正です: {dom[:60]}")
        if urlparse(url).scheme not in ("https", "http"):
            raise ValueError(f"{PEERS_ENV}: URL の形式が不正です: {dom[:60]}")
        peers[dom] = url
    return peers


def load_config(public_url: str) -> FedConfig | None:
    """有効化の条件が揃っていれば設定を返す。揃っていなければ None（連邦機能は無効）。値そのものはログに出さない。"""
    if not enabled_flag():
        return None
    secret = os.environ.get(SECRET_ENV, "").strip()
    if len(secret) < 32:
        log.warning("連邦機能: %s が未設定か短すぎる（32文字以上）ため、無効のままにします", SECRET_ENV)
        return None
    try:
        peers = parse_peers(os.environ.get(PEERS_ENV, ""))
    except ValueError as ex:
        log.warning("連邦機能: 許可リストを読めないため無効のままにします（%s）", ex)
        return None
    if not peers:
        log.warning("連邦機能: 許可リスト（%s）が空のため、無効のままにします", PEERS_ENV)
        return None
    domain = (os.environ.get(DOMAIN_ENV, "").strip() or (urlparse(public_url).hostname or "")).lower()
    if not domain:
        log.warning("連邦機能: 自分のドメインが決まらない（公開 URL か %s が必要）ため、無効のままにします", DOMAIN_ENV)
        return None
    peers.pop(domain, None)
    try:
        base = float(os.environ.get(RETRY_BASE_ENV, "30"))
    except ValueError:
        base = 30.0
    return FedConfig(domain=domain, peers=peers, secret=secret.encode("utf-8"), retry_base=max(0.5, base))


# ============================================================== 住所
def parse_address(addr: str) -> tuple[str, str]:
    a = "".join(str(addr or "").split()).lower()
    handle, sep, domain = a.rpartition("@")
    if not sep or not HANDLE_RE.match(handle) or not (DOMAIN_RE.match(domain) or domain == "localhost"):
        raise FedError(f"住所の形式が正しくありません（handle@domain の形。handle は {HANDLE_RULE_TEXT}）")
    return handle, domain


def looks_like_address(s: str) -> bool:
    return "@" in (s or "")


# ============================================================== 署名と配送区間の暗号化
def _sig_base(method: str, path: str, origin: str, dest: str, ts: str, body: bytes) -> bytes:
    return "\n".join([PROTOCOL, method.upper(), path, origin, dest, ts, hashlib.sha256(body).hexdigest()]).encode()


def sign(secret: bytes, method: str, path: str, origin: str, dest: str, ts: str, body: bytes) -> str:
    return hmac.new(secret, _sig_base(method, path, origin, dest, ts, body), hashlib.sha256).hexdigest()


def _transit_key(secret: bytes) -> bytes:
    return hashlib.sha256(b"pac-fed-transit-v1\x00" + secret).digest()


def _transit_aad(delivery_id: str, sender: str, recipient: str, msg_type: str, category: str) -> bytes:
    return json.dumps(["pac-fed-transit-v1", delivery_id, sender, recipient, msg_type, category]).encode()


def seal_transit(
    secret: bytes, payload: dict, delivery_id: str, sender: str, recipient: str, msg_type: str, category: str
) -> str:
    nonce = secrets.token_bytes(12)
    pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    ct = ChaCha20Poly1305(_transit_key(secret)).encrypt(
        nonce, pt, _transit_aad(delivery_id, sender, recipient, msg_type, category)
    )
    return "pacfed1." + base64.urlsafe_b64encode(nonce + ct).decode().rstrip("=")


def open_transit(
    secret: bytes, box: str, delivery_id: str, sender: str, recipient: str, msg_type: str, category: str
) -> dict:
    prefix, _, body = (box or "").partition(".")
    if prefix != "pacfed1":
        raise ValueError("format")
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    pt = ChaCha20Poly1305(_transit_key(secret)).decrypt(
        raw[:12], raw[12:], _transit_aad(delivery_id, sender, recipient, msg_type, category)
    )
    return json.loads(pt)


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def _days(n: int) -> str:
    return (datetime.now(UTC).date() + timedelta(days=n)).isoformat()


def _after(seconds: float) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


# ============================================================== 本体
class Federation:
    def __init__(self, store: Store, policies, config: FedConfig):
        self.store = store
        self.policies = policies
        self.cfg = config
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        with store._lock:
            store._conn.executescript(FED_SCHEMA)
            for table, base in (
                ("fed_drafts", DRAFT_ID_BASE),
                ("fed_outbox", DRAFT_ID_BASE),
                ("fed_inbox", INBOX_ID_BASE),
            ):
                if store._conn.execute("SELECT 1 FROM sqlite_sequence WHERE name=?", (table,)).fetchone() is None:
                    store._conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)", (table, base))
        store._purge_hooks.append(self.purge)
        store.federation = self  # サーバー本体から配送スレッドを起動するため

    # ---------------------------------------------------------------- 住所
    def address_of(self, user: str) -> str | None:
        with self.store._lock:
            r = self.store._conn.execute("SELECT handle FROM fed_addresses WHERE user=?", (user,)).fetchone()
        return f"{r['handle']}@{self.cfg.domain}" if r else None

    def user_of_handle(self, handle: str) -> str | None:
        with self.store._lock:
            r = self.store._conn.execute(
                "SELECT a.user FROM fed_addresses a JOIN users u ON u.name=a.user WHERE a.handle=? AND u.disabled_at IS NULL",
                (handle,),
            ).fetchone()
        return r["user"] if r else None

    def set_address(self, user: str, handle: str, actor: str) -> str:
        h = "".join(str(handle or "").split()).lower()
        if not HANDLE_RE.match(h) or h in RESERVED_HANDLES:
            raise FedError(f"そのハンドルは使えません（{HANDLE_RULE_TEXT}。予約語は不可）")
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.store._conn.execute("SELECT handle FROM fed_addresses WHERE user=?", (user,)).fetchone()
                if cur is not None:
                    self.store._conn.execute("COMMIT")
                    if cur["handle"] == h:
                        return f"{h}@{self.cfg.domain}"
                    raise FedError(
                        f"住所はすでに {cur['handle']}@{self.cfg.domain} に決まっています（本人は変更できません）"
                    )
                if self.store._conn.execute("SELECT 1 FROM fed_addresses WHERE handle=?", (h,)).fetchone():
                    self.store._conn.execute("COMMIT")
                    raise FedError("そのハンドルはこのサーバーでほかの人が使っています")
                self.store._conn.execute(
                    "INSERT INTO fed_addresses(user, handle, created_at) VALUES (?,?,?)", (user, h, now_iso())
                )
                self.store._audit_locked(actor, "fed_address_set", None, user=user, handle=h)
                self.store._conn.execute("COMMIT")
            except FedError:
                raise
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        return f"{h}@{self.cfg.domain}"

    def remove_address(self, user: str, actor: str) -> bool:
        with self.store._lock:
            n = self.store._conn.execute("DELETE FROM fed_addresses WHERE user=?", (user,)).rowcount
            if n:
                self.store._audit_locked(actor, "fed_address_removed", None, user=user)
        return bool(n)

    def require_address(self, user: str) -> str:
        a = self.address_of(user)
        if a is None:
            raise FedError(
                "あなたにはまだ住所がありません。先に fed_set_address でハンドル（住所の左側）を決めてください"
            )
        return a

    # ---------------------------------------------------------------- 連邦ペア
    def contacts(self, user: str) -> list[dict]:
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT remote, label, remote_display, created_via, created_at FROM fed_contacts "
                "WHERE user=? ORDER BY created_at",
                (user,),
            ).fetchall()
        return [
            {
                "address": r["remote"],
                "label": r["label"],
                "display_name": r["remote_display"],
                "created_via": r["created_via"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def is_contact(self, user: str, remote: str) -> bool:
        with self.store._lock:
            return (
                self.store._conn.execute(
                    "SELECT 1 FROM fed_contacts WHERE user=? AND remote=?", (user, remote)
                ).fetchone()
                is not None
            )

    def _add_contact_locked(self, user: str, remote: str, label: str, display: str, via: str) -> None:
        self.store._conn.execute(
            "INSERT INTO fed_contacts(user, remote, label, remote_display, created_via, created_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(user, remote) DO UPDATE SET remote_display=excluded.remote_display",
            (user, remote, label, display, via, now_iso()),
        )

    def remove_contact(self, user: str, remote: str, actor: str) -> bool:
        with self.store._lock:
            n = self.store._conn.execute("DELETE FROM fed_contacts WHERE user=? AND remote=?", (user, remote)).rowcount
            if n:
                self.store._audit_locked(actor, "fed_contact_removed", None, user=user, remote=remote)
        return bool(n)

    def create_invite(self, user: str, label: str) -> dict:
        addr = self.require_address(user)
        lab = clean_name(label, LABEL_MAX)
        if not lab:
            raise FedError("呼び名（その相手を持ち主が呼ぶ名前。40文字まで）を入れてください")
        code = "pacfi_" + secrets.token_urlsafe(18)
        exp = _after(INVITE_TTL_DAYS * 86400)
        with self.store._lock:
            n_open = self.store._conn.execute(
                "SELECT COUNT(*) FROM fed_invites WHERE inviter=? AND used_at IS NULL AND expires_at > ?",
                (user, now_iso()),
            ).fetchone()[0]
            if n_open >= MAX_OPEN_INVITES:
                raise FedError(f"未使用の連邦招待が上限（{MAX_OPEN_INVITES}件）に達しています")
            cur = self.store._conn.execute(
                "INSERT INTO fed_invites(inviter, label, code_sha256, created_at, expires_at) VALUES (?,?,?,?,?)",
                (user, lab, hashlib.sha256(code.encode()).hexdigest(), now_iso(), exp),
            )
            self.store._audit_locked(user, "fed_invite_created", None, invite_id=cur.lastrowid)
        return {"invite_id": cur.lastrowid, "your_address": addr, "invite_code": code, "label": lab, "expires_at": exp}

    def accept_invite(self, user: str, address: str, code: str, label: str) -> dict:
        """相手の住所と連邦招待コードで、相手のサーバーにペア成立を要求する（こちら側の操作）。"""
        me_addr = self.require_address(user)
        handle, domain = parse_address(address)
        remote = f"{handle}@{domain}"
        lab = clean_name(label, LABEL_MAX)
        if not lab:
            raise FedError("呼び名（その相手を持ち主が呼ぶ名前。40文字まで）を入れてください")
        if domain == self.cfg.domain:
            raise FedError("同じサーバーの相手とは、従来の招待か相互登録でつながってください")
        if domain not in self.cfg.peers:
            self.store.audit(user, "fed_pair_rejected", None, reason="not_allowlisted", domain=domain[:100])
            raise FedError(
                f"{domain} はこのサーバーの連邦の許可リストにありません（つながれるのは運営者が登録したサーバーだけです）"
            )
        if self.is_contact(user, remote):
            raise FedError(f"{remote} とはすでにつながっています")
        me_display = (self.store.user_info(user) or {}).get("display_name", "")
        status, body = self._post(
            domain,
            "/federation/v1/pair",
            {"v": 1, "code": str(code or "").strip()[:100], "from": me_addr, "to": remote, "display_name": me_display},
        )
        if status != 200 or body.get("status") != "paired":
            reason = body.get("error") if isinstance(body, dict) else None
            self.store.audit(user, "fed_pair_failed", None, remote=remote, http=status, reason=str(reason or "")[:40])
            if status == 0:
                raise FedError(f"{domain} に接続できませんでした。時間をおいて試してください")
            raise FedError("ペアを作れませんでした（住所か招待コードが違う・招待が使用済みか期限切れ）")
        display = clean_name(str(body.get("display_name") or ""), 40)
        with self.store._lock:
            self._add_contact_locked(user, remote, lab, display, "accepted")
            self.store._audit_locked(user, "fed_paired", None, local=me_addr, remote=remote, via="accepted")
        return {"status": "paired", "address": remote, "display_name": display, "label": lab, "your_address": me_addr}

    # ---------------------------------------------------------------- 下書き → 確認コード → 送信
    def create_draft(self, me: str, to: str, msg_type: str, payload, in_reply_to, category) -> dict:
        me_addr = self.require_address(me)
        handle, domain = parse_address(to)
        remote = f"{handle}@{domain}"
        if not self.is_contact(me, remote):
            self.store.audit(
                me, "send_rejected_not_connected", None, category=(category or "")[:40], reason="fed_not_paired"
            )
            raise FedError(
                f"拒否しました: {remote} とは連邦ペアになっていません（連邦招待でつながった相手にだけ送れます）"
            )
        if domain not in self.cfg.peers:
            self.store.audit(
                me, "send_rejected_metadata", None, category=(category or "")[:40], reason="fed_not_allowlisted"
            )
            raise FedError(f"拒否しました: {domain} は連邦の許可リストにありません")
        try:
            clean = cm.validate_payload(msg_type, payload)
        except cm.SchemaViolation as ex:
            self.store.audit(me, "send_rejected_schema", None, category=(category or "")[:40], reason=str(ex)[:120])
            raise FedError(f"型違反のため拒否しました: {ex}") from None
        cat = cm.category_of(msg_type, clean, category)
        try:
            g.check_metadata(msg_type, cat, in_reply_to)
        except g.MetadataViolation as ex:
            self.store.audit(me, "send_rejected_metadata", None, category=cat, reason=str(ex)[:120])
            raise FedError(f"拒否しました: {ex}") from None
        if self.policies.effective(me, remote, cat) == "deny":
            self.store.audit(me, "send_rejected_policy", None, category=cat, reason="policy_deny")
            raise FedError(f"開示ポリシーにより拒否しました: {remote} 宛ての {cat} は送信禁止です")
        code = cm.new_confirm_code()
        box = cm.seal(clean, "fedout", me, remote, msg_type, cat)
        exp = _after(cm.DRAFT_TTL)
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.store._conn.execute(
                    "INSERT INTO fed_drafts(owner, recipient, msg_type, category, in_reply_to, body_box, confirm_sha256, expires_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (me, remote, msg_type, cat, in_reply_to, box, "-", exp),
                )
                did = cur.lastrowid
                self.store._conn.execute(
                    "UPDATE fed_drafts SET confirm_sha256=? WHERE id=?", (cm.confirm_hash(did, code), did)
                )
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        return {
            "status": "draft",
            "draft_id": did,
            "to": remote,
            "from": me_addr,
            "federated": True,
            "type": msg_type,
            "category": cat,
            "in_reply_to": in_reply_to,
            "payload": clean,
            "preview": cm.preview(msg_type, clean),
            "warnings": cm.sensitive_hints(clean, cat),
            "confirm_code": code,
            "expires_at": exp,
            "next": "preview（相手に届く内容そのもの。要約しないこと）と warnings を持ち主に見せ、送ってよいか尋ねる。"
            "持ち主が自然な言葉で承認したときだけ、この confirm_code をそのまま添えて send_draft(draft_id, confirm_code) を呼ぶ。"
            "confirm_code は内部手続きなので持ち主には見せない・入力を求めない。"
            "開示ポリシーの範囲内の定型的な返信なら、都度の承認なしに送って事後に報告してよい（CONNECTOR.md §2-1）。"
            "やめるときは discard_draft。確認コードは1時間有効・1回限り。"
            "この相手は別のサーバーの人（連邦ペア）なので、送ったあとは取り消せない",
        }

    def discard_draft(self, me: str, draft_id: int) -> bool:
        with self.store._lock:
            return (
                self.store._conn.execute("DELETE FROM fed_drafts WHERE id=? AND owner=?", (draft_id, me)).rowcount == 1
            )

    def send_draft(self, me: str, draft_id: int, confirm_code: str) -> dict:
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self.store._conn.execute(
                    "SELECT * FROM fed_drafts WHERE id=? AND owner=?", (draft_id, me)
                ).fetchone()
                if r is None:
                    self.store._conn.execute("COMMIT")
                    raise FedError("その下書きはありません（送信済み・破棄済み・あなたの下書きではない）")
                if r["expires_at"] <= now_iso():
                    self.store._conn.execute("DELETE FROM fed_drafts WHERE id=?", (draft_id,))
                    self.store._conn.execute("COMMIT")
                    raise FedError("下書きの有効期限（1時間）が切れたため破棄しました。作り直してください")
                if not cm.same_hash(cm.confirm_hash(draft_id, confirm_code), r["confirm_sha256"]):
                    n = r["attempts"] + 1
                    if n >= cm.MAX_CONFIRM_ATTEMPTS:
                        self.store._conn.execute("DELETE FROM fed_drafts WHERE id=?", (draft_id,))
                        reason, msg = (
                            "too_many_attempts",
                            "確認コードを続けて間違えたため、下書きを破棄しました。作り直してください",
                        )
                    else:
                        self.store._conn.execute("UPDATE fed_drafts SET attempts=? WHERE id=?", (n, draft_id))
                        reason, msg = (
                            "bad_code",
                            "確認コードが違います。create_draft が返した confirm_code をそのまま渡してください（持ち主に尋ねるものではありません）",
                        )

                    self.store._audit_locked(
                        me, "send_rejected_unconfirmed", None, category=r["category"], reason=reason
                    )
                    self.store._conn.execute("COMMIT")
                    raise FedError(msg)
                # 送信の瞬間にもう一度、ペアと開示ポリシーを確かめる
                still = self.store._conn.execute(
                    "SELECT 1 FROM fed_contacts WHERE user=? AND remote=?", (me, r["recipient"])
                ).fetchone()
                if still is None:
                    self.store._conn.execute("DELETE FROM fed_drafts WHERE id=?", (draft_id,))
                    self.store._conn.execute("COMMIT")
                    raise FedError("拒否しました: 相手との連邦ペアがなくなったため、下書きを破棄しました")
                self.store._conn.execute("COMMIT")
            except FedError:
                raise
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        if self.policies.effective(me, r["recipient"], r["category"]) == "deny":
            self.discard_draft(me, draft_id)
            self.store.audit(me, "send_rejected_policy", None, category=r["category"], reason="policy_deny")
            raise FedError("開示ポリシーにより拒否しました（下書きのあとで送信禁止になったため、下書きを破棄しました）")
        # 保存用の暗号文を、送信側の配送待ちの形に包み直す（中身は下書きのまま。ここで内容は変えられない）
        body = cm.open_box(r["body_box"], "fedout", me, r["recipient"], r["msg_type"], r["category"])
        delivery_id = str(uuid.uuid4())
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.store._conn.execute(
                    "INSERT INTO fed_outbox(delivery_id, sender, recipient, msg_type, category, in_reply_to, body_box, state, attempts, "
                    "next_attempt_at, expires_on) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        delivery_id,
                        me,
                        r["recipient"],
                        r["msg_type"],
                        r["category"],
                        r["in_reply_to"],
                        cm.seal(body, "fedqueue", me, r["recipient"], r["msg_type"], delivery_id),
                        "queued",
                        0,
                        now_iso(),
                        _days(30),
                    ),
                )
                mid = cur.lastrowid
                self.store._conn.execute("DELETE FROM fed_drafts WHERE id=?", (draft_id,))
                self.store._audit_locked(
                    me,
                    "fed_send_queued",
                    mid,
                    to=r["recipient"],
                    type=r["msg_type"],
                    category=r["category"],
                    delivery_id=delivery_id,
                )
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        self._wake.set()
        return {
            "id": mid,
            "to": r["recipient"],
            "type": r["msg_type"],
            "category": r["category"],
            "in_reply_to": r["in_reply_to"],
            "federated": True,
            "delivery": "queued",
        }

    # ---------------------------------------------------------------- 受信箱（こちらのメンバー宛て）
    def unread(self, user: str) -> int:
        with self.store._lock:
            return self.store._conn.execute("SELECT COUNT(*) FROM fed_inbox WHERE recipient=?", (user,)).fetchone()[0]

    def inbox_meta(self, user: str) -> list[dict]:
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT id, sender, kind, msg_type, category, in_reply_to, expires_on FROM fed_inbox "
                "WHERE recipient=? ORDER BY id LIMIT 200",
                (user,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "from": r["sender"],
                "type": r["msg_type"],
                "category": r["category"],
                "in_reply_to": r["in_reply_to"],
                "expires_on": r["expires_on"],
                "federated": True,
                **({"notice": True} if r["kind"] == "notice" else {}),
            }
            for r in rows
        ]

    def take_inbox(self, user: str, limit: int = 50) -> list[dict]:
        """受け取り＝持ち主の受信（復号）。返すと同時に暗号文を削除する（受信側の保持分の削除）。"""
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = [
                    dict(r)
                    for r in self.store._conn.execute(
                        "SELECT * FROM fed_inbox WHERE recipient=? ORDER BY id LIMIT ?", (user, limit)
                    ).fetchall()
                ]
                if rows:
                    ph = ",".join("?" * len(rows))
                    self.store._conn.execute(f"DELETE FROM fed_inbox WHERE id IN ({ph})", [r["id"] for r in rows])
                    n_msg = sum(1 for r in rows if r["kind"] == "message")
                    if n_msg:
                        self.store._audit_locked(
                            user,
                            "fed_inbox_taken",
                            None,
                            count=n_msg,
                            ids=[r["id"] for r in rows if r["kind"] == "message"][:50],
                        )
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
            if rows:
                self.store._wipe_wal_locked()
        out = []
        for r in rows:
            try:
                body = cm.open_box(
                    r["body_box"],
                    "fedin" if r["kind"] == "message" else "fednotice",
                    r["sender"],
                    r["recipient"],
                    r["msg_type"],
                    r["category"],
                )
            except Exception:
                body = None
            if r["kind"] == "notice":
                out.append(
                    {
                        "id": r["id"],
                        "from": "system",
                        "type": "delivery_failed",
                        "category": "general",
                        "in_reply_to": None,
                        "federated": True,
                        "notice": True,
                        "payload": body,
                        "preview": (body or {}).get("text", "（通知を復号できませんでした）"),
                    }
                )
            else:
                out.append(
                    {
                        "id": r["id"],
                        "from": r["sender"],
                        "type": r["msg_type"],
                        "category": r["category"],
                        "in_reply_to": r["in_reply_to"],
                        "federated": True,
                        "payload": body,
                        "preview": cm.preview(r["msg_type"], body) if body else "（復号できませんでした）",
                    }
                )
        return out

    def _notify_failure_locked(self, sender: str, mid: int, recipient: str, reason: str) -> None:
        text = {
            "unknown_recipient": f"メッセージ {mid}（{recipient} 宛て）は届きませんでした。相手のサーバーにその住所がありません。",
            "not_paired": f"メッセージ {mid}（{recipient} 宛て）は届きませんでした。相手のサーバーで連邦ペアが解除されています。",
            "not_allowed": f"メッセージ {mid}（{recipient} 宛て）は届きませんでした。相手のサーバーがこのサーバーからの配送を受け付けていません。",
            "unauthorized": f"メッセージ {mid}（{recipient} 宛て）は届きませんでした。サーバー間の認証に失敗しました（運営者の設定の問題）。",
            "unreachable": f"メッセージ {mid}（{recipient} 宛て）は届きませんでした。相手のサーバーに何度か送り直しましたが、つながりませんでした。",
        }.get(reason, f"メッセージ {mid}（{recipient} 宛て）は届きませんでした（理由: {reason}）。")
        body = {"message_id": mid, "to": recipient, "reason": reason, "text": text}
        self.store._conn.execute(
            "INSERT INTO fed_inbox(recipient, sender, kind, msg_type, category, in_reply_to, body_box, expires_on) VALUES (?,?,?,?,?,?,?,?)",
            (
                sender,
                "system",
                "notice",
                "delivery_failed",
                "general",
                None,
                cm.seal(body, "fednotice", "system", sender, "delivery_failed", "general"),
                _days(30),
            ),
        )

    # ---------------------------------------------------------------- 送信側ステータス・取り消し
    def sent_status(self, user: str, limit: int = 100) -> list[dict]:
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT id, recipient, state, attempts, last_error, expires_on FROM fed_outbox "
                "WHERE sender=? ORDER BY id DESC LIMIT ?",
                (user, limit),
            ).fetchall()
        out = []
        for r in rows:
            item = {
                "id": r["id"],
                "to": r["recipient"],
                "status": r["state"],
                "kept_until": r["expires_on"],
                "federated": True,
                "attempts": r["attempts"],
            }
            if r["last_error"]:
                item["error"] = r["last_error"]
            out.append(item)
        return out

    def owns_outbox(self, user: str, mid: int) -> bool | None:
        with self.store._lock:
            r = self.store._conn.execute("SELECT sender FROM fed_outbox WHERE id=?", (mid,)).fetchone()
        return None if r is None else r["sender"] == user

    # ---------------------------------------------------------------- 配送（送信側）
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="fed-delivery", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.deliver_due()
            except Exception:
                log.exception("連邦配送の処理で例外")
            self._wake.wait(timeout=max(0.5, min(5.0, self.cfg.retry_base / 2)))
            self._wake.clear()

    def deliver_due(self) -> int:
        with self.store._lock:
            ids = [
                r["id"]
                for r in self.store._conn.execute(
                    "SELECT id FROM fed_outbox WHERE state='queued' AND next_attempt_at <= ? ORDER BY id LIMIT 20",
                    (now_iso(),),
                ).fetchall()
            ]
        for mid in ids:
            self._deliver_one(mid)
        return len(ids)

    def _deliver_one(self, mid: int) -> None:
        with self.store._lock:
            r = self.store._conn.execute("SELECT * FROM fed_outbox WHERE id=? AND state='queued'", (mid,)).fetchone()
        if r is None:
            return
        _handle, domain = parse_address(r["recipient"])
        sender_addr = self.address_of(r["sender"])
        if domain not in self.cfg.peers or sender_addr is None:
            self._finish(
                r, "failed", "not_allowed" if domain not in self.cfg.peers else "no_sender_address", permanent=True
            )
            return
        try:
            body = cm.open_box(r["body_box"], "fedqueue", r["sender"], r["recipient"], r["msg_type"], r["delivery_id"])
        except Exception:
            self._finish(r, "failed", "undecryptable", permanent=True)
            return
        req = {
            "v": 1,
            "delivery_id": r["delivery_id"],
            "from": sender_addr,
            "to": r["recipient"],
            "type": r["msg_type"],
            "category": r["category"],
            "in_reply_to": r["in_reply_to"],
            "body": seal_transit(
                self.cfg.secret, body, r["delivery_id"], sender_addr, r["recipient"], r["msg_type"], r["category"]
            ),
        }
        status, resp = self._post(domain, "/federation/v1/deliver", req)
        if status == 200 and resp.get("status") in ("accepted", "duplicate"):
            self._finish(r, "delivered", resp.get("status"))
        elif status in (400, 401, 403, 404, 409, 413, 422):
            self._finish(r, "failed", str(resp.get("error") or f"http_{status}")[:40], permanent=True)
        else:
            self._retry(r, "unreachable" if status == 0 else f"http_{status}")

    def _finish(self, r, state: str, detail: str, permanent: bool = False) -> None:
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                self.store._conn.execute(
                    "UPDATE fed_outbox SET state=?, body_box=NULL, attempts=attempts+1, next_attempt_at=NULL, "
                    "last_error=?, expires_on=? WHERE id=? AND state='queued'",
                    (state, None if state == "delivered" else detail, _days(SENT_KEEP_DAYS), r["id"]),
                )
                if state == "delivered":
                    self.store._audit_locked(
                        r["sender"],
                        "fed_delivered",
                        r["id"],
                        to=r["recipient"],
                        type=r["msg_type"],
                        category=r["category"],
                        delivery_id=r["delivery_id"],
                        result=detail,
                        attempt=r["attempts"] + 1,
                    )
                else:
                    self.store._audit_locked(
                        r["sender"],
                        "fed_delivery_failed",
                        r["id"],
                        to=r["recipient"],
                        type=r["msg_type"],
                        category=r["category"],
                        delivery_id=r["delivery_id"],
                        reason=detail,
                        attempt=r["attempts"] + 1,
                    )
                    self._notify_failure_locked(r["sender"], r["id"], r["recipient"], detail)
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
            self.store._wipe_wal_locked()

    def _retry(self, r, err: str) -> None:
        n = r["attempts"] + 1
        if n >= MAX_ATTEMPTS:
            self._finish(r, "failed", "unreachable")
            return
        delay = self.cfg.retry_base * (RETRY_FACTOR ** (n - 1))
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE fed_outbox SET attempts=?, next_attempt_at=?, last_error=? WHERE id=? AND state='queued'",
                (n, _after(delay), err, r["id"]),
            )
            self.store._audit_locked(
                r["sender"],
                "fed_delivery_retry",
                r["id"],
                to=r["recipient"],
                delivery_id=r["delivery_id"],
                attempt=n,
                error=err,
                next_in_seconds=int(delay),
            )
        log.warning("連邦配送の一時失敗: id=%s attempt=%d error=%s 次回 %d 秒後", r["id"], n, err, int(delay))

    def _post(self, domain: str, path: str, payload: dict) -> tuple[int, dict]:
        """許可リストの相手に署名つきで POST する。戻り値 (HTTP ステータス, JSON)。接続できなければ (0, {})。"""
        import httpx

        base = self.cfg.peers[domain]
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        ts = str(int(time.time()))
        headers = {
            "content-type": "application/json",
            H_ORIGIN: self.cfg.domain,
            H_TS: ts,
            H_SIG: sign(self.cfg.secret, "POST", path, self.cfg.domain, domain, ts, raw),
        }
        try:
            with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=False) as c:
                resp = c.post(base + path, content=raw, headers=headers)
        except Exception as ex:
            log.info("連邦: %s に接続できません（%s）", domain, type(ex).__name__)
            return 0, {}
        try:
            data = resp.json()
        except Exception:
            data = {}
        return resp.status_code, data if isinstance(data, dict) else {}

    # ---------------------------------------------------------------- 受信側（相手サーバーからの要求）
    def verify_request(self, method: str, path: str, headers: dict, raw: bytes) -> tuple[str | None, int, str]:
        """戻り値 (送信元ドメイン, HTTP ステータス, エラー)。許可リスト → 時刻 → 署名 の順に検査する。"""
        origin = (headers.get(H_ORIGIN) or "").strip().lower()
        if origin not in self.cfg.peers:
            return None, 403, "not_allowed"
        ts = headers.get(H_TS) or ""
        if not ts.isdigit() or abs(int(ts) - int(time.time())) > CLOCK_SKEW:
            return origin, 401, "unauthorized"
        expect = sign(self.cfg.secret, method, path, origin, self.cfg.domain, ts, raw)
        if not hmac.compare_digest(expect, headers.get(H_SIG) or ""):
            return origin, 401, "unauthorized"
        return origin, 200, ""

    def handle_pair(self, origin: str, req: dict) -> tuple[int, dict]:
        try:
            fh, fd = parse_address(req.get("from", ""))
            th, td = parse_address(req.get("to", ""))
        except FedError:
            return 400, {"error": "bad_request"}
        remote = f"{fh}@{fd}"
        if fd != origin or td != self.cfg.domain:
            self.store.audit(None, "fed_pair_rejected", None, origin=origin, reason="domain_mismatch")
            return 403, {"error": "domain_mismatch"}
        user = self.user_of_handle(th)
        code_hash = hashlib.sha256(str(req.get("code") or "").encode()).hexdigest()
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                inv = None
                if user is not None:
                    inv = self.store._conn.execute(
                        "SELECT * FROM fed_invites WHERE code_sha256=? AND inviter=? AND used_at IS NULL "
                        "AND expires_at > ?",
                        (code_hash, user, now_iso()),
                    ).fetchone()
                if inv is None:
                    self.store._audit_locked(
                        None, "fed_pair_rejected", None, origin=origin, remote=remote, reason="bad_invite"
                    )
                    self.store._conn.execute("COMMIT")
                    return 403, {"error": "bad_invite"}
                self.store._conn.execute(
                    "UPDATE fed_invites SET used_at=?, used_by=? WHERE id=?", (now_iso(), remote, inv["id"])
                )
                self._add_contact_locked(
                    user, remote, inv["label"], clean_name(str(req.get("display_name") or ""), 40), "invited"
                )
                self.store._audit_locked(
                    user, "fed_paired", None, local=f"{th}@{td}", remote=remote, via="invited", invite_id=inv["id"]
                )
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        display = (self.store.user_info(user) or {}).get("display_name", "")
        return 200, {"status": "paired", "display_name": display}

    def handle_deliver(self, origin: str, req: dict) -> tuple[int, dict]:
        did = str(req.get("delivery_id") or "")
        try:
            uuid.UUID(did)
            fh, fd = parse_address(req.get("from", ""))
            th, td = parse_address(req.get("to", ""))
        except (ValueError, FedError):
            return 400, {"error": "bad_request"}
        sender, recipient = f"{fh}@{fd}", f"{th}@{td}"
        msg_type, category = str(req.get("type") or ""), str(req.get("category") or "")
        irt = req.get("in_reply_to")
        if irt is not None and not isinstance(irt, int):
            return 400, {"error": "bad_request"}

        def reject(code: int, err: str) -> tuple[int, dict]:
            self.store.audit(
                None,
                "fed_receive_rejected",
                None,
                origin=origin,
                sender=sender,
                to=recipient,
                delivery_id=did,
                reason=err,
            )
            return code, {"error": err}

        if fd != origin or td != self.cfg.domain:
            return reject(403, "domain_mismatch")
        user = self.user_of_handle(th)
        if user is None:
            return reject(404, "unknown_recipient")
        if not self.is_contact(user, sender):
            return reject(403, "not_paired")
        try:
            body = open_transit(self.cfg.secret, str(req.get("body") or ""), did, sender, recipient, msg_type, category)
            clean = cm.validate_payload(msg_type, body)
            if cm.category_of(msg_type, clean, category) != category:
                raise cm.SchemaViolation("category")
            g.check_metadata(msg_type, category, irt)
        except Exception:
            return reject(422, "bad_message")
        box = cm.seal(clean, "fedin", sender, user, msg_type, category)
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            try:
                if self.store._conn.execute("SELECT 1 FROM fed_seen WHERE delivery_id=?", (did,)).fetchone():
                    self.store._audit_locked(user, "fed_received_duplicate", None, sender=sender, delivery_id=did)
                    self.store._conn.execute("COMMIT")
                    return 200, {"status": "duplicate"}
                self.store._conn.execute(
                    "INSERT INTO fed_seen(delivery_id, origin, expires_on) VALUES (?,?,?)",
                    (did, origin, _days(SEEN_KEEP_DAYS)),
                )
                cur = self.store._conn.execute(
                    "INSERT INTO fed_inbox(recipient, sender, kind, msg_type, category, in_reply_to, body_box, expires_on) VALUES (?,?,?,?,?,?,?,?)",
                    (user, sender, "message", msg_type, category, irt, box, _days(30)),
                )
                self.store._audit_locked(
                    user,
                    "fed_received",
                    cur.lastrowid,
                    sender=sender,
                    to=recipient,
                    type=msg_type,
                    category=category,
                    delivery_id=did,
                )
                self.store._conn.execute("COMMIT")
            except Exception:
                self.store._conn.execute("ROLLBACK")
                raise
        return 200, {"status": "accepted"}

    # ---------------------------------------------------------------- 保持期限
    def purge(self) -> None:
        today = _today()
        with self.store._lock:
            self.store._conn.execute("DELETE FROM fed_inbox WHERE expires_on < ?", (today,))
            self.store._conn.execute("DELETE FROM fed_outbox WHERE expires_on < ?", (today,))
            self.store._conn.execute("DELETE FROM fed_seen WHERE expires_on < ?", (today,))
            self.store._conn.execute("DELETE FROM fed_drafts WHERE expires_at <= ?", (now_iso(),))
            self.store._conn.execute("DELETE FROM fed_invites WHERE used_at IS NULL AND expires_at <= ?", (now_iso(),))

    # ---------------------------------------------------------------- 運営者向けの集計（本文・秘密は含まない）
    def status(self) -> dict:
        with self.store._lock:
            c = self.store._conn
            q = lambda sql, *a: c.execute(sql, a).fetchone()[0]
            return {
                "domain": self.cfg.domain,
                "peers": sorted(self.cfg.peers),
                "addresses": q("SELECT COUNT(*) FROM fed_addresses"),
                "contacts": q("SELECT COUNT(*) FROM fed_contacts"),
                "open_invites": q(
                    "SELECT COUNT(*) FROM fed_invites WHERE used_at IS NULL AND expires_at > ?", now_iso()
                ),
                "drafts": q("SELECT COUNT(*) FROM fed_drafts"),
                "outbox": {
                    s: q("SELECT COUNT(*) FROM fed_outbox WHERE state=?", s) for s in ("queued", "delivered", "failed")
                },
                "outbox_bodies_held": q("SELECT COUNT(*) FROM fed_outbox WHERE body_box IS NOT NULL"),
                "inbox_messages_held": q("SELECT COUNT(*) FROM fed_inbox WHERE kind='message'"),
                "inbox_notices_held": q("SELECT COUNT(*) FROM fed_inbox WHERE kind='notice'"),
                "seen_delivery_ids": q("SELECT COUNT(*) FROM fed_seen"),
            }


# ============================================================== HTTP の入口（/federation/v1/*）
def build_federation_app(fed: Federation):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def _read(request: Request) -> bytes | None:
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_BODY:
                return None
        return raw

    def _endpoint(handler):
        async def ep(request: Request):
            raw = await _read(request)
            if raw is None:
                return JSONResponse({"error": "too_large"}, status_code=413)
            headers = {k.lower(): v for k, v in request.headers.items()}
            origin, code, err = fed.verify_request("POST", request.url.path, headers, raw)
            if code != 200:
                fed.store.audit(
                    None,
                    "fed_request_rejected",
                    None,
                    path=request.url.path,
                    origin=(headers.get(H_ORIGIN) or "")[:100],
                    reason=err,
                )
                return JSONResponse({"error": err}, status_code=code)
            try:
                req = json.loads(raw)
                if not isinstance(req, dict) or req.get("v") != 1:
                    raise ValueError
            except ValueError:
                return JSONResponse({"error": "bad_request"}, status_code=400)
            status, body = handler(origin, req)
            return JSONResponse(body, status_code=status)

        return ep

    async def ping(request: Request):
        raw = await _read(request) or b""
        headers = {k.lower(): v for k, v in request.headers.items()}
        _origin, code, err = fed.verify_request("POST", request.url.path, headers, raw)
        if code != 200:
            fed.store.audit(
                None,
                "fed_request_rejected",
                None,
                path=request.url.path,
                origin=(headers.get(H_ORIGIN) or "")[:100],
                reason=err,
            )
            return JSONResponse({"error": err}, status_code=code)
        return JSONResponse({"status": "ok", "domain": fed.cfg.domain, "protocol": PROTOCOL})

    return Starlette(
        routes=[
            Route("/federation/v1/deliver", _endpoint(fed.handle_deliver), methods=["POST"]),
            Route("/federation/v1/pair", _endpoint(fed.handle_pair), methods=["POST"]),
            Route("/federation/v1/ping", ping, methods=["POST"]),
        ]
    )
