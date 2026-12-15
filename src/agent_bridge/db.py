"""SQLite ストレージ（v5: E2E 暗号化）。

サーバーが保持するのは「誰が・誰に・いつ・どの型/カテゴリで・どのくらいの大きさを送ったか」というメタデータと、
復号できない暗号文（ab-e2e-1 エンベロープ）、公開鍵、監査ログ（イベントのみ）だけ。
件名・本文・下書きの平文を保存する列は存在しない。

v1〜v4 の DB（平文の messages / drafts テーブルを持つ）はそのまま開かない。scripts/reset_db.py でリセットすること。
"""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import demo as demo_mod
from .config import UserConfig, hash_token

SCHEMA_VERSION = 5

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    name                TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    role                TEXT NOT NULL DEFAULT 'member',
    token_sha256        TEXT NOT NULL UNIQUE,
    owner_token_sha256  TEXT,
    created_at          TEXT NOT NULL
);

-- 公開鍵（X25519）。秘密鍵はサーバーに存在しない。差し替え時は旧鍵に revoked_at を入れる
CREATE TABLE IF NOT EXISTS user_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user         TEXT NOT NULL REFERENCES users(name),
    public_key   TEXT NOT NULL,             -- base64url 32byte
    fingerprint  TEXT NOT NULL UNIQUE,      -- = 鍵 ID（kid）
    created_at   TEXT NOT NULL,
    revoked_at   TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_keys_active ON user_keys(user) WHERE revoked_at IS NULL;

-- v11: 配送キュー。未配送の暗号文と、受信者が復号するのに要る最小限のメタデータだけを置く。
-- 受信者が取得した瞬間に削除し、未取得でも expires_on（日単位・送信から30日）を過ぎたら自動で削除する。
-- 送信時刻（秒）・暗号文サイズ・取得時刻は持たない。in_reply_to は不透明な整数（親は配送済みで消えているので FK にしない）
CREATE TABLE IF NOT EXISTS e2e_queue (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sender       TEXT NOT NULL REFERENCES users(name),
    recipient    TEXT NOT NULL REFERENCES users(name),
    msg_type     TEXT NOT NULL,
    category     TEXT NOT NULL,
    in_reply_to  INTEGER,
    envelope     TEXT NOT NULL,
    expires_on   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queue_recipient ON e2e_queue(recipient);
CREATE INDEX IF NOT EXISTS idx_queue_expires ON e2e_queue(expires_on);

-- 監査ログ: イベントとメタデータのみ（本文・暗号文・秘密は入れない）
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT,
    event       TEXT NOT NULL,
    message_id  INTEGER,
    detail      TEXT
);

-- v6: 接続を許可されたペア（無向。user_a < user_b で1行）。ここに無いペアは送受信も鍵の取得もできない
CREATE TABLE IF NOT EXISTS connections (
    user_a      TEXT NOT NULL REFERENCES users(name),
    user_b      TEXT NOT NULL REFERENCES users(name),
    created_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    PRIMARY KEY (user_a, user_b),
    CHECK (user_a < user_b)
);

CREATE TABLE IF NOT EXISTS invites (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    user         TEXT NOT NULL REFERENCES users(name),
    code_sha256  TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    used_at      TEXT,
    used_ip      TEXT,
    revoked_at   TEXT,
    created_by   TEXT
);
CREATE INDEX IF NOT EXISTS idx_invites_user ON invites(user, kind);

CREATE TABLE IF NOT EXISTS agent_tokens (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user          TEXT NOT NULL REFERENCES users(name),
    token_sha256  TEXT NOT NULL UNIQUE,
    source        TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    revoked_at    TEXT
);

CREATE TABLE IF NOT EXISTS owner_sessions (
    sid_sha256  TEXT PRIMARY KEY,
    user        TEXT NOT NULL REFERENCES users(name),
    csrf        TEXT NOT NULL,
    source      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
"""

# v7: メンバー発行の招待。招待を作っただけではユーザー行も接続ペアも作らない（交換の成功時に作る）
V7_SCHEMA = """
CREATE TABLE IF NOT EXISTS member_invites (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    inviter      TEXT NOT NULL REFERENCES users(name),
    label        TEXT NOT NULL,             -- 発行者がその相手を呼ぶ名前（発行者と運営者にだけ見せる）
    code_sha256  TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,             -- member:<user_id> / operator:gen_invite
    used_at      TEXT,
    used_ip      TEXT,
    new_user     TEXT,                      -- 交換で作られたメンバーの user_id
    revoked_at   TEXT,
    revoked_by   TEXT
);
CREATE INDEX IF NOT EXISTS idx_member_invites_inviter ON member_invites(inviter);

-- v8: 開示ポリシーの正本（メンバー本人が自分の Muse から設定する）。recipient='*' は本人の default
CREATE TABLE IF NOT EXISTS member_policies (
    owner       TEXT NOT NULL REFERENCES users(name),
    recipient   TEXT NOT NULL,
    category    TEXT NOT NULL,
    rule        TEXT NOT NULL CHECK (rule IN ('auto', 'approve', 'deny')),
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL,
    PRIMARY KEY (owner, recipient, category)
);
"""
# v12: OAuth 2.1（MCP の認可モデル）。秘密（認可コード）はハッシュだけを保存。アクセストークンは agent_tokens に入る
V12_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id    TEXT PRIMARY KEY,
    info         TEXT NOT NULL,            -- 登録されたクライアント情報（RFC 7591）の JSON
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_pending (
    id           TEXT PRIMARY KEY,         -- 同意画面の URL に入るランダムな ID
    client_id    TEXT NOT NULL,
    params       TEXT NOT NULL,            -- redirect_uri / state / code_challenge / scopes / resource
    expires_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_sha256  TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL,
    user         TEXT NOT NULL REFERENCES users(name),
    params       TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);
"""
# v18: 接続コード＝1回限りの引き換えコード。サーバーには引き換えコードのハッシュと、引き換えコードからしか
# 復号できない形に暗号化したキーだけを置く（キーの平文もコードの平文も保存しない）。引き換えたら暗号文も消す
V18_SCHEMA = """
CREATE TABLE IF NOT EXISTS connect_claims (
    claim_sha256 TEXT PRIMARY KEY,
    user         TEXT NOT NULL REFERENCES users(name),
    token_box    TEXT,                     -- 引き換えコードから導いた鍵で暗号化したキー（引き換え・失効・期限切れで NULL）
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    used_at      TEXT,
    revoked_at   TEXT
);
"""
# v29: コネクター方式。本文はサーバーの暗号鍵で暗号化した形（body_box）でだけ置く。平文の列は無い
V29_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox_drafts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    owner          TEXT NOT NULL REFERENCES users(name),
    recipient      TEXT NOT NULL REFERENCES users(name),
    msg_type       TEXT NOT NULL,
    category       TEXT NOT NULL,
    in_reply_to    INTEGER,
    body_box       TEXT NOT NULL,          -- 保存時の暗号化済み（BRIDGE_DATA_KEY）
    confirm_sha256 TEXT NOT NULL,          -- 確認コードのハッシュ（コードの平文は保存しない）
    attempts       INTEGER NOT NULL DEFAULT 0,
    expires_at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS msg_queue (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sender       TEXT NOT NULL REFERENCES users(name),
    recipient    TEXT NOT NULL REFERENCES users(name),
    msg_type     TEXT NOT NULL,
    category     TEXT NOT NULL,
    in_reply_to  INTEGER,
    body_box     TEXT NOT NULL,            -- 保存時の暗号化済み。受信者が取得した時点で行ごと削除
    expires_on   TEXT NOT NULL
);
"""
# v31: 招待リクエスト（招待を持っていない人が「招待がほしい」と伝える）。連絡先と送信元 IP は持たない。30日で自動削除
V31_SCHEMA = """
CREATE TABLE IF NOT EXISTS invite_requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    display_name  TEXT NOT NULL,            -- 本人の呼び名（40文字まで）
    acquaintance  TEXT NOT NULL,            -- 招待してくれそうな知人の名前（心当たり。40文字まで）
    note          TEXT NOT NULL DEFAULT '', -- ひとこと（任意。300文字まで）
    created_at    TEXT NOT NULL
);
"""
# v33: 相互登録（メンバーが相手の ID と「その人への自分の呼び名」を登録する）。片側だけなら保留。
# 相手も自分を登録した時点で connections にペアを作る（created_by='mutual'）。呼び名は登録した本人にだけ見せる
V33_SCHEMA = """
CREATE TABLE IF NOT EXISTS contact_requests (
    owner       TEXT NOT NULL REFERENCES users(name),   -- 登録した人
    target      TEXT NOT NULL REFERENCES users(name),   -- 登録された相手
    label       TEXT NOT NULL,                          -- 登録した人がその相手を呼ぶ名前（登録した本人にだけ見せる）
    created_at  TEXT NOT NULL,
    PRIMARY KEY (owner, target),
    CHECK (owner <> target)
);
CREATE INDEX IF NOT EXISTS idx_contact_requests_target ON contact_requests(target);
"""
MAX_PENDING_CONTACTS = 20
# v35: 送信側ステータス（配送待ち／相手が取得済み）。持つのは メッセージ ID・送信者・宛先・状態・期限（日付）だけ。
# 本文・型・カテゴリ・返信先・時刻（秒）は持たない。配送待ちのあいだは配送キューと同じ期限（送信から30日）、
# 相手が取得したら状態を fetched にして、期限を取得した日＋RECEIPT_KEEP_DAYS 日に縮める（期限から取得した日が分かる）
V35_SCHEMA = """
CREATE TABLE IF NOT EXISTS delivery_receipts (
    id          INTEGER PRIMARY KEY,                    -- msg_queue の id（send_draft が返した id）
    sender      TEXT NOT NULL REFERENCES users(name),
    recipient   TEXT NOT NULL REFERENCES users(name),
    state       TEXT NOT NULL CHECK (state IN ('queued', 'fetched')),
    expires_on  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_sender ON delivery_receipts(sender);
"""
RECEIPT_KEEP_DAYS = 7
# v43: 自律調整プロトコル（運営者フラグの内側・試験中）。設計は自律調整プロトコルの設計文書（v40/v40b）。
# 候補日時・マンデートの条件・仮合意の枠・確認コードは BRIDGE_DATA_KEY で暗号化した形（*_box）でだけ置く
V43_SCHEMA = """
CREATE TABLE IF NOT EXISTS autonomy_policies (
    owner        TEXT NOT NULL REFERENCES users(name),
    recipient    TEXT NOT NULL,              -- '*' = default
    purpose      TEXT NOT NULL,              -- v1: 'scheduling'
    autonomy     TEXT NOT NULL CHECK (autonomy IN ('off', 'mandate')),
    disclosure   TEXT NOT NULL CHECK (disclosure IN ('L1', 'L2', 'L3')),
    may_use      TEXT NOT NULL,              -- JSON 配列（宣言。サーバーは検証できない）
    ceiling      TEXT NOT NULL,              -- JSON（マンデートの上限）
    updated_at   TEXT NOT NULL,
    updated_by   TEXT NOT NULL,
    PRIMARY KEY (owner, recipient, purpose)
);
CREATE TABLE IF NOT EXISTS mandates (
    id             TEXT PRIMARY KEY,
    owner          TEXT NOT NULL REFERENCES users(name),
    recipient      TEXT NOT NULL REFERENCES users(name),
    purpose        TEXT NOT NULL,
    terms_box      TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('pending_confirm', 'active', 'used', 'revoked', 'expired')),
    confirm_sha256 TEXT,
    attempts       INTEGER NOT NULL DEFAULT 0,
    expires_at     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS negotiations (
    id               TEXT PRIMARY KEY,
    initiator        TEXT NOT NULL REFERENCES users(name),
    responder        TEXT NOT NULL REFERENCES users(name),
    purpose          TEXT NOT NULL,
    state            TEXT NOT NULL,
    outcome          TEXT,
    turn             TEXT,
    round            INTEGER NOT NULL,
    round_limit      INTEGER NOT NULL,
    extensions_used  INTEGER NOT NULL DEFAULT 0,
    limit_changed    TEXT,
    params_box       TEXT NOT NULL,
    i_mandate        TEXT,
    r_mandate        TEXT,
    tentative_box    TEXT,
    i_confirm_box    TEXT,
    r_confirm_box    TEXT,
    i_confirmed      INTEGER NOT NULL DEFAULT 0,
    r_confirmed      INTEGER NOT NULL DEFAULT 0,
    review_turn      TEXT,
    i_review_box     TEXT,
    r_review_box     TEXT,
    i_review         TEXT,
    r_review         TEXT,
    review_result    TEXT,
    expires_at       TEXT NOT NULL,
    confirm_by       TEXT,
    review_by        TEXT,
    created_at       TEXT NOT NULL,
    closed_at        TEXT,
    purge_after      TEXT
);
CREATE TABLE IF NOT EXISTS negotiation_moves (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    negotiation_id  TEXT NOT NULL REFERENCES negotiations(id),
    round           INTEGER NOT NULL,
    round_limit     INTEGER NOT NULL,
    actor           TEXT NOT NULL,
    kind            TEXT NOT NULL,
    body_box        TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""
# v77: 来訪カウンタ（公開ページの日次集計）。JST の日付 × パス × 種類（human／machine）× 件数だけを持つ。
# クッキー・IP・UA・時刻（秒）・クエリは持たない。集計値だけなので保持期間は無期限（purge しない）。詳細は visits.py
V77_SCHEMA = """
CREATE TABLE IF NOT EXISTS page_views (
    day    TEXT NOT NULL,                                   -- JST の日付（YYYY-MM-DD）
    path   TEXT NOT NULL,
    kind   TEXT NOT NULL CHECK (kind IN ('human', 'machine')),
    count  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, path, kind)
);
"""  # v33: 保留中（相手がまだ登録していない）の登録は1人20件まで
# same-owner（Spec 1.3.0）: 自分のアカウント同士の紐付け。持ち主グループ（同じ group_id の行どうしが同じ持ち主）。
# 1人だけのグループは作らない（紐付けが1組も無いアカウントは行を持たない）。開示ポリシー・自律設定は書き換えず、
# 判定の時点でグループを見て上から重ねる（解除すると紐付け前の設定がそのまま効く）
SAME_OWNER_SCHEMA = """
CREATE TABLE IF NOT EXISTS owner_groups (
    member     TEXT PRIMARY KEY REFERENCES users(name),
    group_id   TEXT NOT NULL,
    joined_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_owner_groups_group ON owner_groups(group_id);
-- 紐付けコード（10分・1回限り）。コードの平文は保存しない（ハッシュだけ）
CREATE TABLE IF NOT EXISTS own_link_codes (
    code_sha256  TEXT PRIMARY KEY,
    issuer       TEXT NOT NULL REFERENCES users(name),
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    used_at      TEXT,
    used_by      TEXT
);
-- 紐付け・解除の通知（関係するすべてのアカウントに1行ずつ）。whoami / list_own_accounts で一度届けたら seen_at を入れる。30日で削除
CREATE TABLE IF NOT EXISTS own_account_notices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user        TEXT NOT NULL REFERENCES users(name),
    event       TEXT NOT NULL CHECK (event IN ('linked', 'unlinked')),
    peer        TEXT NOT NULL,              -- 紐付いた／外れた相手の ID（相手が削除されても残すので FK にしない）
    actor       TEXT NOT NULL,              -- 操作したアカウントの ID
    created_at  TEXT NOT NULL,
    seen_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_own_notices_user ON own_account_notices(user);
"""
INVITE_REQUEST_RETENTION_DAYS = 30
CONNECT_CLAIM_TTL = 1800  # v18: 引き換えコードの有効時間（秒）＝30分
OAUTH_PENDING_TTL = 600  # 同意画面の有効時間（秒）
OAUTH_CODE_TTL = 300  # 認可コードの有効時間（秒）

V7_USER_COLUMNS = [("invited_by", "TEXT"), ("created_via", "TEXT"), ("disabled_at", "TEXT")]
# v34: 招待の「保留」（OAuth の同意は済んだが、トークンの発行はまだ）。認可コードのハッシュと保留の期限
V34_INVITE_COLUMNS = [
    ("reserved_code", "TEXT"),
    ("reserved_until", "TEXT"),
    ("planned_user", "TEXT"),
]  # v38: 交換で作るメンバーのランダムな ID（招待を作るときに決める）
# v90: 同意が済んだ認可要求は消さずに、発行した認可コードのハッシュを残す（同じ同意画面からの2回目の送信に、
# 「期限切れ」ではなく同じ認可応答を返すため。行は従来どおり OAUTH_PENDING_TTL で消える）
V90_PENDING_COLUMNS = [("code_sha256", "TEXT")]
MAX_OPEN_INVITES = 3
QUEUE_TTL_DAYS = 30  # v11: 未配送メッセージの保持期限
AUDIT_RETENTION_DAYS = 30  # v11: 監査ログの保持期限
# v11: 1件ごとのやり取りを表す監査イベント（記録しない。移行時に既存分も削除する）
PER_MESSAGE_EVENTS = ("send", "receive", "read", "list_inbox", "list_sent")
DISPLAY_NAME_MAX = 40
LABEL_MAX = 40

LEGACY_TABLES = {"messages", "drafts"}


def _expires_on(sent_date_iso: str | None = None) -> str:
    """送信日（UTC）から QUEUE_TTL_DAYS 日後の日付。時刻は持たない（日単位）。"""
    from datetime import date, timedelta

    d = date.fromisoformat(sent_date_iso) if sent_date_iso else datetime.now(UTC).date()
    return (d + timedelta(days=QUEUE_TTL_DAYS)).isoformat()


def member_user_id(invite_id: int) -> str:
    """v37 までの採番（招待レコードの連番 m + 4桁）。v38 以降は、ID を持たない古い招待（v38 より前に作った招待）にだけ使う。"""
    return f"m{invite_id:04d}"


# v38: 招待で作られるメンバーの ID はランダム（連番だと総数が数えられ、ID を当てて見知らぬ人に相互登録を置けたため）。
# 形式: "m-" + 10文字。文字は口頭・手入力で紛れにくい 31 種（数字 2〜9 と、i・l・o を除く英小文字）。
# 31^10 ≈ 8.2×10^14 ≈ 49.5 ビット。ID は招待を作るときに決めて招待の行（planned_user）に持たせるので、
# 同じ招待の再試行・並行の手続きでは同じ ID を使い回す（v34 の「招待から ID が決まる」性質をそのまま保つ）
MEMBER_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
MEMBER_ID_LEN = 10
MEMBER_ID_PREFIX = "m-"


def new_member_id() -> str:
    import secrets as _s

    return MEMBER_ID_PREFIX + "".join(_s.choice(MEMBER_ID_ALPHABET) for _ in range(MEMBER_ID_LEN))


def clean_name(s: str | None, limit: int) -> str:
    s = "".join(ch for ch in (s or "") if ch.isprintable()).strip()
    return s[:limit]


class LegacySchemaError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA secure_delete = ON")  # 削除した行の内容をファイル上でもゼロ埋めする
        self._lock = threading.Lock()
        self._purge_hooks: list = []  # v43: 交渉の期限処理など（purge_expired の最後に呼ぶ）
        with self._lock:
            tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables & LEGACY_TABLES:
                raise LegacySchemaError(
                    f"{self.path} は v4 以前の DB です（平文の {sorted(tables & LEGACY_TABLES)} テーブルがある）。"
                    "v5（E2E 暗号化）では開きません。scripts/reset_db.py でリセットしてください"
                )
            self._conn.executescript(SCHEMA)
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
            )
            self._conn.executescript(V7_SCHEMA)
            self._conn.executescript(V12_SCHEMA)
            self._conn.executescript(V18_SCHEMA)
            self._conn.executescript(V29_SCHEMA)
            self._conn.executescript(V31_SCHEMA)
            self._conn.executescript(V33_SCHEMA)
            self._conn.executescript(V35_SCHEMA)
            self._conn.executescript(V43_SCHEMA)
            self._conn.executescript(V77_SCHEMA)
            self._conn.executescript(SAME_OWNER_SCHEMA)
            self._conn.executescript(demo_mod.SCHEMA)  # お試し相手（デモ）のレート制限と集計
            self._migrate_v11(tables)
            existing = {r["name"] for r in self._conn.execute("PRAGMA table_info(users)")}
            for col, typ in V7_USER_COLUMNS:
                if col not in existing:
                    self._conn.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
            inv_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(member_invites)")}
            for col, typ in V34_INVITE_COLUMNS:
                if col not in inv_cols:
                    self._conn.execute(f"ALTER TABLE member_invites ADD COLUMN {col} {typ}")
            pend_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(oauth_pending)")}
            for col, typ in V90_PENDING_COLUMNS:
                if col not in pend_cols:
                    self._conn.execute(f"ALTER TABLE oauth_pending ADD COLUMN {col} {typ}")
            self._drop_v93_autonomy_allowlist()

    def _drop_v93_autonomy_allowlist(self) -> None:
        """v93: 自律調整のメンバー許可リスト（v43〜v92。meta の autonomy_users）を廃止した。ゲートとして使わない値を残すと、
        完全削除したメンバーの ID が残り続けるため、起動時に1回だけ消す（2回目以降は行が無いので何もしない）。監査には件数だけ。"""
        r = self._conn.execute("SELECT value FROM meta WHERE key='autonomy_users'").fetchone()
        if r is None:
            return
        try:
            n = len(json.loads(r["value"]))
        except (ValueError, TypeError):
            n = -1
        self._conn.execute("DELETE FROM meta WHERE key='autonomy_users'")
        self._audit_locked("system", "v93_autonomy_allowlist_removed", None, members=n)

    def _migrate_v11(self, tables_before: set) -> None:
        """v5〜v10 の e2e_messages（配送済みも残る・送信時刻やサイズを持つ）を配送キューへ移す。
        配送済みの行は捨て、未配送の行だけを最小の列で移す。1件ごとの監査イベントも削除する。"""
        if "e2e_messages" not in tables_before:
            return
        old = self._conn.execute("SELECT * FROM e2e_messages WHERE fetched_at IS NULL").fetchall()
        seq = self._conn.execute("SELECT seq FROM sqlite_sequence WHERE name='e2e_messages'").fetchone()
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for r in old:
                exp = _expires_on(r["created_at"][:10])
                self._conn.execute(
                    "INSERT INTO e2e_queue(id, sender, recipient, msg_type, category, in_reply_to, envelope, "
                    "expires_on) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        r["id"],
                        r["sender"],
                        r["recipient"],
                        r["msg_type"],
                        r["category"],
                        r["in_reply_to"],
                        r["envelope"],
                        exp,
                    ),
                )
            if seq:  # id を再利用しない（クライアントの記録と衝突させない）
                self._conn.execute("DELETE FROM sqlite_sequence WHERE name='e2e_queue'")
                self._conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('e2e_queue', ?)", (seq["seq"],))
            total = self._conn.execute("SELECT COUNT(*) FROM e2e_messages").fetchone()[0]
            self._conn.execute("DROP TABLE e2e_messages")
            ph = ",".join("?" * len(PER_MESSAGE_EVENTS))
            ev = self._conn.execute(f"DELETE FROM audit_log WHERE event IN ({ph})", PER_MESSAGE_EVENTS).rowcount
            self._audit_locked(
                "system",
                "v11_metadata_minimized",
                None,
                queued_kept=len(old),
                delivered_dropped=total - len(old),
                per_message_audit_removed=ev,
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def purge_expired(self, today: str | None = None) -> dict:
        """v11: 保持期限の過ぎたものを削除する（期限切れの未配送メッセージ・30日より古い監査ログ・切れたセッション）。
        today（YYYY-MM-DD・UTC）は配送キューの期限の判定に使う日付（既定は今日。削除ジョブの検証で日付を進めるため）。"""
        from datetime import timedelta

        today = today or datetime.now(UTC).date().isoformat()
        cutoff = (datetime.now(UTC) - timedelta(days=AUDIT_RETENTION_DAYS)).isoformat(timespec="seconds")
        with self._lock:
            q = self._conn.execute("DELETE FROM e2e_queue WHERE expires_on < ?", (today,)).rowcount
            q += self._conn.execute("DELETE FROM msg_queue WHERE expires_on < ?", (today,)).rowcount  # v29
            self._conn.execute("DELETE FROM delivery_receipts WHERE expires_on < ?", (today,))  # v35
            # お試し相手: 1日の送信数は前日（JST）までの行を消す（レート制限にしか使わない）
            yesterday = (datetime.fromisoformat(demo_mod.jst_day()) - timedelta(days=1)).date().isoformat()
            self._conn.execute("DELETE FROM demo_usage WHERE day < ?", (yesterday,))
            self._conn.execute("DELETE FROM outbox_drafts WHERE expires_at <= ?", (now_iso(),))  # v29: 期限切れの下書き
            rq = self._conn.execute("DELETE FROM invite_requests WHERE created_at < ?", (cutoff,)).rowcount  # v31: 30日
            a = self._conn.execute("DELETE FROM audit_log WHERE ts < ?", (cutoff,)).rowcount
            # v22: 招待を使った送信元 IP も、監査ログと同じく30日で消す（招待の状態＝使用済み・使用日時・作られたメンバーは残す）
            ip = self._conn.execute(
                "UPDATE member_invites SET used_ip=NULL WHERE used_ip IS NOT NULL AND used_at < ?", (cutoff,)
            ).rowcount
            ip += self._conn.execute(
                "UPDATE invites SET used_ip=NULL WHERE used_ip IS NOT NULL AND used_at < ?", (cutoff,)
            ).rowcount
            self._conn.execute("DELETE FROM owner_sessions WHERE expires_at <= ?", (now_iso(),))
            # same-owner: 紐付けの通知は30日、紐付けコードは期限から1日で消す
            self._conn.execute("DELETE FROM own_account_notices WHERE created_at < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM own_link_codes WHERE expires_at <= ?",
                ((datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds"),),
            )
            # v34: 期限（認可コードの有効期限）を過ぎてもトークンが発行されなかった保留は、招待を未使用に戻す
            for r in self._conn.execute(
                "SELECT * FROM member_invites WHERE used_at IS NULL AND reserved_until IS NOT NULL "
                "AND reserved_until <= ?",
                (now_iso(),),
            ).fetchall():
                self._release_reservation_locked(r, "expired")
            self._conn.execute("DELETE FROM oauth_pending WHERE expires_at <= ?", (now_iso(),))  # v12
            self._conn.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now_iso(),))
            # v18: 期限切れの引き換えコードは暗号文を消し、1日たったら行ごと消す
            self._conn.execute(
                "UPDATE connect_claims SET token_box=NULL WHERE expires_at <= ? AND token_box IS NOT NULL", (now_iso(),)
            )
            self._conn.execute(
                "DELETE FROM connect_claims WHERE expires_at <= ?",
                ((datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds"),),
            )
            if q or a or ip or rq:
                self._audit_locked(
                    "system",
                    "retention_purge",
                    None,
                    queue_expired=q,
                    audit_removed=a,
                    invite_ip_cleared=ip,
                    invite_requests_removed=rq,
                )
        for hook in list(self._purge_hooks):  # v43: 交渉・マンデートの期限処理と、終了後7日の削除
            hook()
        return {"queue_expired": q, "audit_removed": a, "invite_ip_cleared": ip, "invite_requests_removed": rq}

    def sync_users(self, users: list[UserConfig]) -> None:
        """users.json の内容を users テーブルへ反映（トークンはハッシュのみ保存）。"""
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                for u in users:
                    self._conn.execute(
                        """INSERT INTO users(name, display_name, role, token_sha256, owner_token_sha256, created_at, created_via)
                           VALUES (?, ?, ?, ?, ?, ?, 'config')
                           ON CONFLICT(name) DO UPDATE SET
                             display_name=excluded.display_name,
                             role=excluded.role,
                             token_sha256=excluded.token_sha256,
                             owner_token_sha256=excluded.owner_token_sha256""",
                        (
                            u.name,
                            u.display_name,
                            u.role,
                            hash_token(u.token),
                            hash_token(u.owner_token) if u.owner_token else None,
                            now_iso(),
                        ),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def authenticate(self, token: str) -> str | None:
        """エージェント用トークン → user。v92: 全行の照合をやめ、トークンの SHA-256 で UNIQUE 索引を引いて1行だけ取る。
        照合時間から漏れうるのは保存されたハッシュ（の先頭部分）についての情報だけで、トークン自体の文字は検索に使わない。
        ハッシュを知ってもログインには元のトークン（256bit の乱数。users.json も32文字以上を強制）が要り、それを
        求めるのは SHA-256 の原像計算にあたるので、推測の手がかりにならない（agent_tokens 側は v3 から同じ索引引き）。
        引けた行にも定数時間比較をかけておく。自力登録・招待の行の users.token_sha256 は "self-only:…" / "invite-only:…"
        （16進64桁にならない）なのでここでは一致せず、agent_tokens のほうで引かれる（v91 までと同じ）。"""
        digest = hash_token(token)
        with self._lock:
            r = self._conn.execute(
                "SELECT name, token_sha256 FROM users WHERE token_sha256 = ? AND disabled_at IS NULL", (digest,)
            ).fetchone()
        user = r["name"] if r is not None and hmac.compare_digest(r["token_sha256"], digest) else None
        if user is None:
            # v3: 招待コードの交換で発行したトークン（失効していないもの）
            with self._lock:
                row = self._conn.execute(
                    "SELECT t.user FROM agent_tokens t JOIN users u ON u.name = t.user "
                    "WHERE t.token_sha256 = ? AND t.revoked_at IS NULL AND u.disabled_at IS NULL",
                    (digest,),
                ).fetchone()
            user = row["user"] if row else None
        return user

    def authenticate_owner(self, token: str) -> str | None:
        """承認画面用の持ち主トークンを照合する（エージェント用トークンでは通らない）。"""
        digest = hash_token(token)
        with self._lock:
            rows = self._conn.execute(
                "SELECT name, owner_token_sha256 FROM users WHERE owner_token_sha256 IS NOT NULL"
            ).fetchall()
        user = None
        for r in rows:
            if hmac.compare_digest(r["owner_token_sha256"], digest):
                user = r["name"]
        return user

    def user_exists(self, name: str) -> bool:
        with self._lock:
            return (
                self._conn.execute("SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (name,)).fetchone()
                is not None
            )

    def paired_members(self, user: str) -> list[dict[str, Any]]:
        """v92: user とペアが成立している有効なメンバー（name, display_name, role。name 順）。
        list_members（全員）を取ってから connected_peers で絞っていた処理と同じ結果を、相手の行だけ引いて返す。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT u.name, u.display_name, u.role FROM connections c "
                "JOIN users u ON u.name = CASE WHEN c.user_a = ? THEN c.user_b ELSE c.user_a END "
                "WHERE (c.user_a = ? OR c.user_b = ?) AND u.name != ? AND u.disabled_at IS NULL ORDER BY u.name",
                (user, user, user, user),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_members(self, exclude: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT name, display_name, role FROM users WHERE name != ? AND disabled_at IS NULL ORDER BY name",
                (exclude,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---- audit -------------------------------------------------------------
    def _audit_locked(self, actor: str | None, event: str, message_id: int | None = None, **detail: Any) -> None:
        self._conn.execute(
            "INSERT INTO audit_log(ts, actor, event, message_id, detail) VALUES (?, ?, ?, ?, ?)",
            (now_iso(), actor, event, message_id, json.dumps(detail, ensure_ascii=False) if detail else None),
        )

    def audit(self, actor: str | None, event: str, message_id: int | None = None, **detail: Any) -> None:
        with self._lock:
            self._audit_locked(actor, event, message_id, **detail)

    def audit_events(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    # ---- messages ----------------------------------------------------------
    # ---- v6: 接続ペア -----------------------------------------------------------------
    @staticmethod
    def _pair(a: str, b: str) -> tuple[str, str]:
        return (a, b) if a < b else (b, a)

    def is_connected(self, a: str, b: str) -> bool:
        if a == b:
            return False
        with self._lock:
            return (
                self._conn.execute("SELECT 1 FROM connections WHERE user_a=? AND user_b=?", self._pair(a, b)).fetchone()
                is not None
            )

    def connected_peers(self, user: str) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT user_a, user_b FROM connections WHERE user_a=? OR user_b=?", (user, user)
            ).fetchall()
        return {r["user_b"] if r["user_a"] == user else r["user_a"] for r in rows}

    def list_connections(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT user_a, user_b, created_at, created_by FROM connections ORDER BY user_a, user_b"
            ).fetchall()
        return [dict(r) for r in rows]

    def set_connection(self, a: str, b: str, allowed: bool, actor: str) -> bool:
        """ペアの許可/取り消し。状態が変わったら True。変更は監査ログに残す。"""
        if a == b:
            raise ValueError("同じ参加者同士のペアは作れません")
        for u in (a, b):
            if not self.user_exists(u):
                raise ValueError(f"参加者 '{u}' はいません")
        ua, ub = self._pair(a, b)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if allowed:
                    cur = self._conn.execute(
                        "INSERT OR IGNORE INTO connections(user_a, user_b, created_at, created_by) VALUES (?,?,?,?)",
                        (ua, ub, now_iso(), actor),
                    )
                else:
                    cur = self._conn.execute("DELETE FROM connections WHERE user_a=? AND user_b=?", (ua, ub))
                changed = cur.rowcount == 1
                self._audit_locked(
                    actor,
                    "connection_allowed" if allowed else "connection_denied",
                    None,
                    pair=[ua, ub],
                    changed=changed,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return changed

    # ---- v7: メンバー発行の招待 -----------------------------------------------------------
    def create_member_invite(
        self, inviter: str, label: str, code_sha256: str, expires_at: str, created_by: str
    ) -> dict:
        """招待レコードだけを作る（ユーザー行・接続ペアは作らない）。未使用の招待が上限に達していればエラー。"""
        label = clean_name(label, LABEL_MAX)
        if not label:
            raise InviteError(
                "ラベル（その相手をあなたが呼ぶ名前）を指定してください",
                "Specify a label (the name you use for that person)",
            )
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if not self._conn.execute(
                    "SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (inviter,)
                ).fetchone():
                    raise InviteError(
                        f"発行者 '{inviter}' は有効なメンバーではありません",
                        f"The issuer '{inviter}' is not an active member",
                    )
                open_n = self._conn.execute(
                    "SELECT COUNT(*) FROM member_invites WHERE inviter=? AND used_at IS NULL AND revoked_at IS NULL "
                    "AND expires_at > ?",
                    (inviter, ts),
                ).fetchone()[0]
                if open_n >= MAX_OPEN_INVITES:
                    self._audit_locked(inviter, "invite_create_rejected", None, reason="limit", open=open_n)
                    raise InviteError(
                        f"未使用の招待が上限（{MAX_OPEN_INVITES}件）に達しています。"
                        "不要な招待を revoke_invite で取り消してから作り直してください",
                        f"You have reached the limit of unused invites ({MAX_OPEN_INVITES}). "
                        "Revoke invites you no longer need with revoke_invite, then create a new one",
                    )
                planned = self._fresh_member_id_locked()  # v38: ランダムな ID をここで決めて招待に持たせる
                cur = self._conn.execute(
                    "INSERT INTO member_invites(inviter, label, code_sha256, created_at, expires_at, created_by, planned_user) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (inviter, label, code_sha256, ts, expires_at, created_by, planned),
                )
                iid = cur.lastrowid
                self._audit_locked(
                    inviter,
                    "invite_created",
                    None,
                    invite_id=iid,
                    by=created_by,
                    expires_at=expires_at,
                    user_id_on_redeem=planned,
                )
                self._conn.execute("COMMIT")
            except InviteError:
                self._conn.execute("COMMIT")
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {
            "invite_id": iid,
            "label": label,
            "expires_at": expires_at,
            "user_id_on_redeem": planned,
            "created_at": ts,
        }

    def _fresh_member_id_locked(self) -> str:
        """v38: まだ誰も使っていない（メンバーにも、ほかの招待の予定 ID にも無い）ランダムな ID。衝突したら引き直す。"""
        for _ in range(50):
            cand = new_member_id()
            if (
                self._conn.execute("SELECT 1 FROM users WHERE lower(name)=?", (cand,)).fetchone() is None
                and self._conn.execute("SELECT 1 FROM member_invites WHERE planned_user=?", (cand,)).fetchone() is None
            ):
                return cand
        raise RuntimeError(
            "メンバー ID を採番できませんでした"
        )  # 49.5 ビットの空間で50回続けて衝突することは実際には起きない

    @staticmethod
    def _planned_id(r) -> str:
        """その招待で作る（作った）メンバーの ID。v38 より前の招待（planned_user が無い）は従来の m + 4桁。"""
        return r["planned_user"] or member_user_id(r["id"])

    @staticmethod
    def _invite_status(r, now: str) -> str:
        """open → pending（v34: OAuth の同意は済み、トークンの発行待ち）→ used。pending の期限切れは open（または expired）に戻る。"""
        if r["used_at"]:
            return "used"
        if r["revoked_at"]:
            return "revoked"
        if r["reserved_until"] and r["reserved_until"] > now:
            return "pending"  # 期限は認可コードの有効期限と同じ。過ぎたら下の判定に戻る（行の後片付けは purge_expired）
        if r["expires_at"] <= now:
            return "expired"
        return "open"

    def list_member_invites(self, inviter: str | None = None) -> list[dict]:
        sql = "SELECT * FROM member_invites" + (" WHERE inviter=?" if inviter else "") + " ORDER BY id DESC"
        with self._lock:
            rows = self._conn.execute(sql, (inviter,) if inviter else ()).fetchall()
        now = now_iso()
        out = []
        for r in rows:
            st = self._invite_status(r, now)
            out.append(
                {
                    "invite_id": r["id"],
                    "inviter": r["inviter"],
                    "label": r["label"],
                    "status": st,
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                    "created_by": r["created_by"],
                    "used_at": r["used_at"],
                    # 確定していない（保留・保留切れ）招待の new_user は見せない（まだメンバーとして成立していない）
                    "new_user": r["new_user"] if r["used_at"] else None,
                    "revoked_at": r["revoked_at"],
                    "pending_until": r["reserved_until"] if st == "pending" else None,
                    "user_id_on_redeem": self._planned_id(r),
                }
            )
        return out

    def revoke_member_invite(self, invite_id: int, actor: str, inviter: str | None = None) -> bool:
        """未使用（保留中を含む）の招待を失効させる。inviter を指定した場合は本人の招待に限る。
        v34: 保留中なら、その認可コードと、まだトークンの無い保留中のメンバーも消す（あとから確定させない）。"""
        sql = "SELECT * FROM member_invites WHERE id=? AND used_at IS NULL AND revoked_at IS NULL" + (
            " AND inviter=?" if inviter else ""
        )
        args: list = [invite_id] + ([inviter] if inviter else [])
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(sql, args).fetchone()
                ok = r is not None
                if ok:
                    if r["reserved_code"] or r["new_user"]:
                        self._release_reservation_locked(r, "revoked")
                    self._conn.execute(
                        "UPDATE member_invites SET revoked_at=?, revoked_by=? WHERE id=?", (now_iso(), actor, invite_id)
                    )
                self._audit_locked(actor, "invite_revoked" if ok else "invite_revoke_failed", None, invite_id=invite_id)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return ok

    def peek_member_invite(self, code_sha256: str) -> tuple[dict | None, str]:
        """v12: 招待を消費せずに確かめる（接続ページで招待した人を表示するため）。戻り値 (情報, reason)
        v34: 保留中（pending）の招待も、続きの手続き（やり直し）のために ok として扱う。"""
        ts = now_iso()
        with self._lock:
            r = self._conn.execute("SELECT * FROM member_invites WHERE code_sha256=?", (code_sha256,)).fetchone()
            if r is None:
                return None, "invalid"
            st = self._invite_status(r, ts)
            if st not in ("open", "pending"):
                return None, st
            u = self._conn.execute(
                "SELECT display_name, disabled_at FROM users WHERE name=?", (r["inviter"],)
            ).fetchone()
        if u is None or u["disabled_at"]:
            return None, "inviter_inactive"
        return {
            "inviter": r["inviter"],
            "inviter_display_name": u["display_name"],
            "expires_at": r["expires_at"],
            "user_id_on_redeem": self._planned_id(r),
        }, "ok"

    def redeem_member_invite(
        self,
        code_sha256: str,
        ip: str | None,
        display_name: str | None,
        token_sha256: str | None,
        reserve_code: str | None = None,
    ) -> tuple[dict | None, str]:
        """招待の交換。戻り値 (結果, reason)。reason: ok / invalid / used / expired / revoked / inviter_inactive

        - token_sha256 あり（接続ページ・/invite/redeem）: メンバー・発行者との接続ペア・トークンを同一トランザクションで作り、招待を used にする。
        - reserve_code あり（v34: OAuth の同意画面）: メンバーは作るが、招待は「保留」にするだけ（接続ペアもまだ作らない）。
          確定（used・接続ペア）は、その認可コードでトークンを発行したとき（oauth_consume_code_and_issue）に行う。
          保留の期限は認可コードの有効期限（OAUTH_CODE_TTL）と同じで、過ぎたら招待は未使用に戻る。
        - 保留中（または保留切れでまだ片付いていない）招待をもう一度使ったとき（やり直し・並行の手続き）は、同じメンバー
          （ID は招待番号から決まる）を使い回し、前の認可コードは消す（最後の手続きだけが有効。メンバーは二重に作られない）。"""
        from datetime import timedelta

        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute("SELECT * FROM member_invites WHERE code_sha256=?", (code_sha256,)).fetchone()
                reason = "invalid" if r is None else self._invite_status(r, ts)
                if reason in ("open", "pending"):
                    reason = "ok"
                    if not self._conn.execute(
                        "SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (r["inviter"],)
                    ).fetchone():
                        reason = "inviter_inactive"
                if reason != "ok":
                    self._audit_locked(
                        r["inviter"] if r else None,
                        "invite_redeem_failed",
                        None,
                        reason=reason,
                        invite_id=r["id"] if r else None,
                        ip=ip,
                        code_sha256_prefix=code_sha256[:12],
                    )
                    self._conn.execute("COMMIT")
                    return None, reason
                uid = self._planned_id(r)
                existing = (
                    self._conn.execute("SELECT name FROM users WHERE name=?", (uid,)).fetchone()
                    if r["new_user"] == uid
                    else None
                )
                if (
                    not existing
                    and self._conn.execute("SELECT 1 FROM users WHERE lower(name)=lower(?)", (uid,)).fetchone()
                ):
                    # v38: 予定の ID が交換までのあいだに埋まっていたら（実際にはまず起きない）、引き直して招待に持たせ直す
                    uid = self._fresh_member_id_locked()
                    self._conn.execute("UPDATE member_invites SET planned_user=? WHERE id=?", (uid, r["id"]))
                name = clean_name(display_name, DISPLAY_NAME_MAX) or uid
                # 前の手続きの認可コードは使えなくする（最後の手続きだけが有効）。v90: 同じ同意画面からの2回目の送信は
                # 同じ認可コード（認可要求から決まる）になるので消さない（1回目のコードがクライアントで交換中かもしれない）
                if r["reserved_code"] and r["reserved_code"] != reserve_code:
                    self._conn.execute("DELETE FROM oauth_codes WHERE code_sha256=?", (r["reserved_code"],))
                if existing:
                    if clean_name(display_name, DISPLAY_NAME_MAX):
                        self._conn.execute("UPDATE users SET display_name=? WHERE name=?", (name, uid))
                    else:
                        name = self._conn.execute("SELECT display_name FROM users WHERE name=?", (uid,)).fetchone()[0]
                    self._audit_locked(uid, "invite_reservation_resumed", None, invite_id=r["id"], ip=ip)
                else:
                    import secrets as _s

                    self._conn.execute(
                        "INSERT INTO users(name, display_name, role, token_sha256, created_at, invited_by, created_via) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (uid, name, "member", "invite-only:" + _s.token_hex(16), ts, r["inviter"], f"invite:{r['id']}"),
                    )
                    self._audit_locked(
                        "system", "member_created", None, user=uid, invited_by=r["inviter"], invite_id=r["id"]
                    )
                if token_sha256:
                    self._conn.execute(
                        "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                        (uid, token_sha256, f"member_invite:{r['id']}", ts),
                    )
                    self._finalize_invite_locked(r, uid, ip, ts)
                    self._audit_locked(uid, "agent_token_issued", None, source=f"member_invite:{r['id']}")
                else:
                    until = (datetime.now(UTC) + timedelta(seconds=OAUTH_CODE_TTL)).isoformat(timespec="seconds")
                    self._conn.execute(
                        "UPDATE member_invites SET new_user=?, used_ip=?, reserved_code=?, reserved_until=? WHERE id=?",
                        (uid, ip, reserve_code, until, r["id"]),
                    )
                    self._audit_locked(
                        uid, "invite_reserved", None, invite_id=r["id"], inviter=r["inviter"], ip=ip, until=until
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {
            "user_id": uid,
            "display_name": name,
            "inviter": r["inviter"],
            "invite_id": r["id"],
            "pending": not token_sha256,
        }, "ok"

    def _finalize_invite_locked(self, r, uid: str, ip: str | None, ts: str) -> None:
        """招待を確定する（used・発行者との接続ペア）。トークンを発行するのと同じトランザクションの中で呼ぶ。"""
        ua, ub = self._pair(r["inviter"], uid)
        self._conn.execute(
            "INSERT OR IGNORE INTO connections(user_a, user_b, created_at, created_by) VALUES (?,?,?,?)",
            (ua, ub, ts, f"invite:{r['id']}"),
        )
        self._conn.execute(
            "UPDATE member_invites SET used_at=?, used_ip=?, new_user=?, reserved_code=NULL, reserved_until=NULL "
            "WHERE id=?",
            (ts, ip, uid, r["id"]),
        )
        self._audit_locked(uid, "invite_redeemed", None, invite_id=r["id"], inviter=r["inviter"], ip=ip)
        self._audit_locked(f"invite:{r['id']}", "connection_allowed", None, pair=[ua, ub], changed=True)

    def _release_reservation_locked(self, r, reason: str) -> None:
        """保留を取り消し、招待を未使用に戻す。保留中に作ったメンバー（トークンをまだ持たない）と、その認可コードを消す。"""
        uid = r["new_user"]
        if r["reserved_code"]:
            self._conn.execute("DELETE FROM oauth_codes WHERE code_sha256=?", (r["reserved_code"],))
        if uid:
            u = self._conn.execute("SELECT created_via FROM users WHERE name=?", (uid,)).fetchone()
            has_token = self._conn.execute("SELECT 1 FROM agent_tokens WHERE user=?", (uid,)).fetchone()
            if u is not None and u["created_via"] == f"invite:{r['id']}" and not has_token:
                for sql in (
                    "DELETE FROM member_policies WHERE owner=?1 OR recipient=?1",
                    "DELETE FROM connections WHERE user_a=?1 OR user_b=?1",
                    "DELETE FROM contact_requests WHERE owner=?1 OR target=?1",
                    "DELETE FROM oauth_codes WHERE user=?1",
                    "DELETE FROM connect_claims WHERE user=?1",
                    "DELETE FROM owner_sessions WHERE user=?1",
                    "DELETE FROM users WHERE name=?1",
                ):
                    self._conn.execute(sql, (uid,))
        self._conn.execute(
            "UPDATE member_invites SET new_user=NULL, used_ip=NULL, reserved_code=NULL, reserved_until=NULL WHERE id=?",
            (r["id"],),
        )
        self._audit_locked("system", "invite_reservation_released", None, invite_id=r["id"], reason=reason)

    def release_invite_reservation(self, reserve_code: str, reason: str) -> bool:
        """v34: 認可コードを発行できなかったとき（同意画面の期限切れなど）に、その保留をすぐ取り消す。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM member_invites WHERE reserved_code=? AND used_at IS NULL", (reserve_code,)
                ).fetchone()
                if r is not None:
                    self._release_reservation_locked(r, reason)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return r is not None

    def delete_member_invite(self, invite_id: int, actor: str) -> bool:
        """v34: 招待の行を消す（検証で作った招待の後片付け用。運営者コマンドから）。使用済みでも消す。保留中なら保留も取り消す。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute("SELECT * FROM member_invites WHERE id=?", (invite_id,)).fetchone()
                if r is not None:
                    if r["used_at"] is None and (r["reserved_code"] or r["new_user"]):
                        self._release_reservation_locked(r, "invite_deleted")
                    self._conn.execute("DELETE FROM member_invites WHERE id=?", (invite_id,))
                    self._audit_locked(actor, "invite_deleted", None, invite_id=invite_id)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return r is not None

    # ---- v8: 開示ポリシー（本人が設定） -------------------------------------------------------
    def policy_rows(self, owner: str) -> dict[str, dict[str, str]]:
        """owner の設定 {recipient('*'=default): {category: rule}}"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT recipient, category, rule FROM member_policies WHERE owner=?", (owner,)
            ).fetchall()
        out: dict[str, dict[str, str]] = {}
        for r in rows:
            out.setdefault(r["recipient"], {})[r["category"]] = r["rule"]
        return out

    def set_policy_rule(
        self, owner: str, recipient: str, category: str, rule: str | None, actor: str, old_effective: str | None = None
    ) -> bool:
        """1件の設定を保存（rule=None は相手別の行を削除して default に戻す）。変化があれば True。監査ログに残す。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT rule FROM member_policies WHERE owner=? AND recipient=? AND category=?",
                    (owner, recipient, category),
                ).fetchone()
                before = cur["rule"] if cur else None
                if rule is None:
                    changed = (
                        self._conn.execute(
                            "DELETE FROM member_policies WHERE owner=? AND recipient=? AND category=?",
                            (owner, recipient, category),
                        ).rowcount
                        == 1
                    )
                else:
                    self._conn.execute(
                        "INSERT INTO member_policies(owner, recipient, category, rule, updated_at, updated_by) VALUES (?,?,?,?,?,?) "
                        "ON CONFLICT(owner, recipient, category) DO UPDATE SET rule=excluded.rule, updated_at=excluded.updated_at, "
                        "updated_by=excluded.updated_by",
                        (owner, recipient, category, rule, ts, actor),
                    )
                    changed = before != rule
                self._audit_locked(
                    actor,
                    "policy_changed",
                    None,
                    owner=owner,
                    scope="default" if recipient == "*" else "recipient",
                    recipient=None if recipient == "*" else recipient,
                    category=category,
                    stored_before=before,
                    stored_after=rule,
                    effective_before=old_effective,
                    changed=changed,
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return changed

    def seed_policies(
        self, owner: str, table: dict[str, dict[str, str]], actor: str, only_if_empty: bool = True
    ) -> int:
        """初期値を DB に書き込む（本人の設定がまだ無いときだけ）。table={recipient('*'=default): {category: rule}}"""
        ts = now_iso()
        n = 0
        with self._lock:
            if only_if_empty and self._conn.execute("SELECT 1 FROM member_policies WHERE owner=?", (owner,)).fetchone():
                return 0
            for rcpt, cats in table.items():
                for cat, rule in cats.items():
                    n += self._conn.execute(
                        "INSERT OR IGNORE INTO member_policies(owner, recipient, category, rule, updated_at, updated_by) "
                        "VALUES (?,?,?,?,?,?)",
                        (owner, rcpt, cat, rule, ts, actor),
                    ).rowcount
            if n:
                self._audit_locked(actor, "policy_seeded", None, owner=owner, rows=n)
        return n

    def meta_get(self, key: str) -> str | None:
        with self._lock:
            r = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def meta_set(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    # ---- v12: キーの再発行と OAuth ------------------------------------------------------------
    def rotate_agent_token(self, old_sha256: str, new_sha256: str) -> str | None:
        """招待・OAuth で発行したキーを再発行する（旧キーは即失効）。設定ファイルのトークンは対象外。戻り値は user。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT t.id, t.user FROM agent_tokens t JOIN users u ON u.name=t.user "
                    "WHERE t.token_sha256=? AND t.revoked_at IS NULL AND u.disabled_at IS NULL",
                    (old_sha256,),
                ).fetchone()
                if r is None:
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute("UPDATE agent_tokens SET revoked_at=? WHERE id=?", (ts, r["id"]))
                self._conn.execute(
                    "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                    (r["user"], new_sha256, "rotate", ts),
                )
                n = self._revoke_claims_locked(r["user"], ts)  # v18: 未使用の引き換えコードもすべて無効に
                self._audit_locked(r["user"], "agent_token_rotated", None, claims_revoked=n)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return r["user"]

    # ---- v18: 1回限りの引き換えコード ----------------------------------------------------------
    def _revoke_claims_locked(self, user: str, ts: str) -> int:
        return self._conn.execute(
            "UPDATE connect_claims SET token_box=NULL, revoked_at=? WHERE user=? AND used_at IS NULL "
            "AND revoked_at IS NULL",
            (ts, user),
        ).rowcount

    def issue_connect_claim(self, user: str, claim_sha256: str, token_box: str, ttl: int = CONNECT_CLAIM_TTL) -> str:
        from datetime import timedelta

        now = datetime.now(UTC)
        exp = (now + timedelta(seconds=ttl)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute(
                "INSERT INTO connect_claims(claim_sha256, user, token_box, created_at, expires_at) VALUES (?,?,?,?,?)",
                (claim_sha256, user, token_box, now.isoformat(timespec="seconds"), exp),
            )
            self._audit_locked(user, "connect_claim_issued", None)
        return exp

    def redeem_connect_claim(self, claim_sha256: str) -> tuple[dict | None, str]:
        """未使用・期限内・未失効なら使用済みにして {user, token_box} を返す（暗号文は DB から消す）。
        失敗の理由: invalid / used / expired / revoked"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT c.*, u.disabled_at FROM connect_claims c JOIN users u ON u.name=c.user "
                    "WHERE c.claim_sha256=?",
                    (claim_sha256,),
                ).fetchone()
                if r is None:
                    reason = "invalid"
                elif r["used_at"]:
                    reason = "used"
                elif r["revoked_at"] or r["disabled_at"]:
                    reason = "revoked"
                elif r["expires_at"] <= ts or not r["token_box"]:
                    reason = "expired"
                else:
                    reason = ""
                if reason:
                    self._conn.execute("COMMIT")
                    return None, reason
                self._conn.execute(
                    "UPDATE connect_claims SET used_at=?, token_box=NULL WHERE claim_sha256=?", (ts, claim_sha256)
                )
                self._audit_locked(r["user"], "connect_claim_redeemed", None)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"user": r["user"], "token_box": r["token_box"]}, ""

    def token_is_active(self, user: str, token_sha256: str) -> bool:
        with self._lock:
            return (
                self._conn.execute(
                    "SELECT 1 FROM agent_tokens t JOIN users u ON u.name=t.user WHERE t.user=? AND "
                    "t.token_sha256=? AND t.revoked_at IS NULL AND u.disabled_at IS NULL",
                    (user, token_sha256),
                ).fetchone()
                is not None
            )

    def revoke_agent_token(self, token_sha256: str, actor: str) -> bool:
        with self._lock:
            ok = (
                self._conn.execute(
                    "UPDATE agent_tokens SET revoked_at=? WHERE token_sha256=? AND revoked_at IS NULL",
                    (now_iso(), token_sha256),
                ).rowcount
                == 1
            )
            if ok:
                self._audit_locked(actor, "agent_token_revoked", None)
        return ok

    def oauth_save_client(self, client_id: str, info_json: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO oauth_clients(client_id, info, created_at) VALUES (?,?,?)",
                (client_id, info_json, now_iso()),
            )
            self._audit_locked("system", "oauth_client_registered", None)

    def oauth_delete_client(self, client_id: str, actor: str) -> bool:
        """v34: 登録された OAuth クライアントを消す（検証で作ったクライアントの後片付け用。運営者コマンドから）。"""
        with self._lock:
            ok = self._conn.execute("DELETE FROM oauth_clients WHERE client_id=?", (client_id,)).rowcount == 1
            self._conn.execute("DELETE FROM oauth_codes WHERE client_id=?", (client_id,))
            self._conn.execute("DELETE FROM oauth_pending WHERE client_id=?", (client_id,))
            if ok:
                self._audit_locked(actor, "oauth_client_deleted", None)
        return ok

    def oauth_get_client(self, client_id: str) -> str | None:
        with self._lock:
            r = self._conn.execute("SELECT info FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone()
        return r["info"] if r else None

    def oauth_put_pending(self, pid: str, client_id: str, params_json: str) -> None:
        from datetime import timedelta

        exp = (datetime.now(UTC) + timedelta(seconds=OAUTH_PENDING_TTL)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute("DELETE FROM oauth_pending WHERE expires_at <= ?", (now_iso(),))
            self._conn.execute(
                "INSERT INTO oauth_pending(id, client_id, params, expires_at) VALUES (?,?,?,?)",
                (pid, client_id, params_json, exp),
            )

    def oauth_get_pending(self, pid: str) -> dict | None:
        """同意待ちの認可要求（v90: 同意が済んだもの＝code_sha256 があるものは含めない）。"""
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM oauth_pending WHERE id=? AND expires_at > ? AND code_sha256 IS NULL", (pid, now_iso())
            ).fetchone()
        return dict(r) if r else None

    def oauth_get_authorized(self, pid: str) -> dict | None:
        """v90: 同意が済んだ認可要求（同じ同意画面からの2回目の送信の扱いを決めるため）。
        戻り値の code_unused は、その認可コードがまだ交換されていない（かつ期限内）かどうか。"""
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM oauth_pending WHERE id=? AND expires_at > ? AND code_sha256 IS NOT NULL",
                (pid, now_iso()),
            ).fetchone()
            if r is None:
                return None
            unused = self._conn.execute(
                "SELECT 1 FROM oauth_codes WHERE code_sha256=? AND expires_at > ?", (r["code_sha256"], now_iso())
            ).fetchone()
        return {**dict(r), "code_unused": unused is not None}

    def oauth_issue_code(self, pid: str, code_sha256: str, user: str) -> dict | None:
        """同意が済んだ保留中の認可要求を、認可コードに置き換える。
        v90: 保留の行は消さずに発行した認可コードのハッシュを残す（以後 oauth_get_pending には出ない。2回目の送信の判定用）。"""
        from datetime import timedelta

        exp = (datetime.now(UTC) + timedelta(seconds=OAUTH_CODE_TTL)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM oauth_pending WHERE id=? AND expires_at > ? AND code_sha256 IS NULL",
                    (pid, now_iso()),
                ).fetchone()
                if r is None:
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute("UPDATE oauth_pending SET code_sha256=? WHERE id=?", (code_sha256, pid))
                self._conn.execute(
                    "INSERT INTO oauth_codes(code_sha256, client_id, user, params, expires_at) VALUES (?,?,?,?,?)",
                    (code_sha256, r["client_id"], user, r["params"], exp),
                )
                self._audit_locked(user, "oauth_authorized", None)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return dict(r)

    def oauth_get_code(self, code_sha256: str) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM oauth_codes WHERE code_sha256=? AND expires_at > ?", (code_sha256, now_iso())
            ).fetchone()
        return dict(r) if r else None

    def oauth_consume_code_and_issue(self, code_sha256: str, client_id: str, token_sha256: str) -> str | None:
        """認可コードを1回だけ消費し、そのユーザーのメンバートークンを発行する。戻り値は user。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM oauth_codes WHERE code_sha256=? AND client_id=? AND expires_at > ?",
                    (code_sha256, client_id, now_iso()),
                ).fetchone()
                if r is None:
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute("DELETE FROM oauth_codes WHERE code_sha256=?", (code_sha256,))
                self._conn.execute(
                    "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                    (r["user"], token_sha256, f"oauth:{client_id[:40]}", now_iso()),
                )
                self._audit_locked(r["user"], "agent_token_issued", None, source="oauth")
                # v34: この認可コードで保留にしていた招待があれば、トークンの発行と同じトランザクションで確定する
                inv = self._conn.execute(
                    "SELECT * FROM member_invites WHERE reserved_code=? AND used_at IS NULL", (code_sha256,)
                ).fetchone()
                if inv is not None:
                    self._finalize_invite_locked(inv, inv["new_user"], inv["used_ip"], now_iso())
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return r["user"]

    def labels_for(self, inviter: str) -> dict[str, str]:
        """発行者が招待した相手の user_id → ラベル（発行者本人にだけ見せる）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT new_user, label FROM member_invites WHERE inviter=? AND new_user IS NOT NULL", (inviter,)
            ).fetchall()
            contacts = self._conn.execute(
                "SELECT target, label FROM contact_requests WHERE owner=?", (inviter,)
            ).fetchall()
        out = {r["new_user"]: r["label"] for r in rows}
        out.update(
            {r["target"]: r["label"] for r in contacts}
        )  # v33: 相互登録で付けた呼び名（あとから付けたほうを優先）
        return out

    def user_info(self, name: str) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT name, display_name, role, created_at, invited_by, created_via, disabled_at "
                "FROM users WHERE name=?",
                (name,),
            ).fetchone()
        return dict(r) if r else None

    def all_users(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT name, display_name, role, created_at, invited_by, created_via, disabled_at "
                "FROM users ORDER BY created_at, name"
            ).fetchall()
        return [dict(r) for r in rows]

    def disable_user(self, name: str, actor: str) -> dict:
        """メンバーを無効化: トークン失効・接続ペア削除・未使用の招待を失効・以後の認証を拒否。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute("SELECT role, disabled_at FROM users WHERE name=?", (name,)).fetchone()
                if r is None:
                    raise ValueError(f"メンバー '{name}' はいません")
                if r["role"] == "operator":
                    raise ValueError("運営者は無効化できません")
                if r["disabled_at"]:
                    self._conn.execute("COMMIT")
                    return {"changed": False}
                self._conn.execute("UPDATE users SET disabled_at=? WHERE name=?", (ts, name))
                tk = self._conn.execute(
                    "UPDATE agent_tokens SET revoked_at=? WHERE user=? AND revoked_at IS NULL", (ts, name)
                ).rowcount
                self._revoke_claims_locked(name, ts)
                self._conn.execute("DELETE FROM outbox_drafts WHERE owner=? OR recipient=?", (name, name))  # v29
                pairs = [
                    dict(x)
                    for x in self._conn.execute(
                        "SELECT user_a, user_b FROM connections WHERE user_a=? OR user_b=?", (name, name)
                    )
                ]
                self._conn.execute("DELETE FROM connections WHERE user_a=? OR user_b=?", (name, name))
                self._conn.execute("DELETE FROM contact_requests WHERE owner=? OR target=?", (name, name))  # v33
                self._cancel_negotiations_locked(name, None, "counterparty_gone")  # v43
                self._leave_group_locked(name, actor, ts, "member_disabled")  # same-owner: 持ち主グループから外す
                self._conn.execute("DELETE FROM own_link_codes WHERE issuer=? AND used_at IS NULL", (name,))
                inv = self._conn.execute(
                    "UPDATE member_invites SET revoked_at=?, revoked_by=? WHERE inviter=? "
                    "AND used_at IS NULL AND revoked_at IS NULL",
                    (ts, actor, name),
                ).rowcount
                for pr in pairs:
                    self._audit_locked(
                        actor,
                        "connection_denied",
                        None,
                        pair=[pr["user_a"], pr["user_b"]],
                        changed=True,
                        reason="member_disabled",
                    )
                self._audit_locked(
                    actor,
                    "member_disabled",
                    None,
                    user=name,
                    tokens_revoked=tk,
                    pairs_removed=len(pairs),
                    invites_revoked=inv,
                )
                self._conn.execute("COMMIT")
            except ValueError:
                self._conn.execute("ROLLBACK")
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"changed": True, "tokens_revoked": tk, "pairs_removed": len(pairs), "invites_revoked": inv}

    # ---- v33: 自分で始める（招待なしのアカウント作成） -------------------------------------------------
    def create_self_member(
        self, uid: str | None, display_name: str, token_sha256: str, ip: str | None
    ) -> tuple[dict | None, str]:
        """表示名でメンバーを作る（接続ペアは作らない）。戻り値 (結果, reason)。reason: ok / taken。
        uid=None（/connect/start の経路。2026-12-14 から）は、招待と同じ方式（m- ＋ 10文字）でサーバーが ID を採番する。採番は同じ
        トランザクションの中で、既存メンバー・招待の予定 ID と衝突しない値を引き直して決める（_fresh_member_id_locked）。
        uid を渡す（運営者の道具など）ときは、ID の文字種・予約語の検査を呼び出し側（accounts.validate_user_id）で済ませておくこと。"""
        ts = now_iso()
        import secrets as _s

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if uid is None:
                    uid = self._fresh_member_id_locked()
                name = clean_name(display_name, DISPLAY_NAME_MAX) or uid
                if self._conn.execute("SELECT 1 FROM users WHERE lower(name)=lower(?)", (uid,)).fetchone():
                    self._conn.execute("COMMIT")
                    return None, "taken"
                self._conn.execute(
                    "INSERT INTO users(name, display_name, role, token_sha256, created_at, invited_by, created_via) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (uid, name, "member", "self-only:" + _s.token_hex(16), ts, None, "self_signup"),
                )
                self._conn.execute(
                    "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                    (uid, token_sha256, "self_signup", ts),
                )
                # 作成の事実だけを残す（表示名などの内容は書かない）。送信元 IP は濫用対策のため（30日で消える）
                self._audit_locked("system", "member_self_signup", None, user=uid, ip=ip)
                self._audit_locked(uid, "agent_token_issued", None, source="self_signup")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"user_id": uid, "display_name": name}, "ok"

    def set_display_name(self, user: str, display_name: str) -> str | None:
        name = clean_name(display_name, DISPLAY_NAME_MAX)
        if not name:
            return None
        with self._lock:
            ok = (
                self._conn.execute(
                    "UPDATE users SET display_name=? WHERE name=? AND disabled_at IS NULL", (name, user)
                ).rowcount
                == 1
            )
        return name if ok else None

    def issue_member_token(self, user: str, token_sha256: str, source: str) -> bool:
        """v33: 管理画面から接続コードを発行するための追加のキー（既存のキーは失効させない）。"""
        with self._lock:
            if not self._conn.execute("SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (user,)).fetchone():
                return False
            self._conn.execute(
                "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                (user, token_sha256, source, now_iso()),
            )
            self._audit_locked(user, "agent_token_issued", None, source=source)
        return True

    # ---- v33: 相互登録 ------------------------------------------------------------------------
    def add_contact(self, owner: str, target: str, label: str) -> tuple[dict | None, str]:
        """owner が target を登録する。相手もすでに owner を登録していれば、その場でペアを作る。
        戻り値 (結果, reason)。reason: ok / unavailable（存在しない・無効・自分自身。理由は区別しない）/ label / limit"""
        label = clean_name(label, LABEL_MAX)
        if not label:
            return None, "label"
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                ok_target = (
                    target != owner
                    and self._conn.execute(
                        "SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (target,)
                    ).fetchone()
                    is not None
                )
                if not ok_target:
                    self._audit_locked(owner, "contact_add_failed", None, reason="unavailable")  # 相手の ID は書かない
                    self._conn.execute("COMMIT")
                    return None, "unavailable"
                ua, ub = self._pair(owner, target)
                connected = (
                    self._conn.execute("SELECT 1 FROM connections WHERE user_a=? AND user_b=?", (ua, ub)).fetchone()
                    is not None
                )
                exists = self._conn.execute(
                    "SELECT 1 FROM contact_requests WHERE owner=? AND target=?", (owner, target)
                ).fetchone()
                reverse = self._conn.execute(
                    "SELECT 1 FROM contact_requests WHERE owner=? AND target=?", (target, owner)
                ).fetchone()
                if not exists and not connected and not reverse:
                    pending = self._conn.execute(
                        "SELECT COUNT(*) FROM contact_requests c WHERE c.owner=? AND NOT EXISTS (SELECT 1 FROM connections p "
                        "WHERE (p.user_a=c.owner AND p.user_b=c.target) OR (p.user_a=c.target AND p.user_b=c.owner))",
                        (owner,),
                    ).fetchone()[0]
                    if pending >= MAX_PENDING_CONTACTS:
                        self._audit_locked(owner, "contact_add_failed", None, reason="limit")
                        self._conn.execute("COMMIT")
                        return None, "limit"
                self._conn.execute(
                    "INSERT INTO contact_requests(owner, target, label, created_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(owner, target) DO UPDATE SET label=excluded.label",
                    (owner, target, label, ts),
                )
                formed = False
                if reverse and not connected:
                    self._conn.execute(
                        "INSERT INTO connections(user_a, user_b, created_at, created_by) VALUES (?,?,?,?)",
                        (ua, ub, ts, "mutual"),
                    )
                    self._audit_locked("mutual", "connection_allowed", None, pair=[ua, ub], changed=True)
                    formed = True
                status = "connected" if (connected or formed) else "pending"
                self._audit_locked(owner, "contact_added", None, status=status)  # 相手の ID と呼び名は書かない
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"user_id": target, "label": label, "status": status, "newly_connected": formed}, "ok"

    def cancel_contact(self, owner: str, target: str) -> str:
        """保留中の自分の登録を取り消す。戻り値: cancelled / connected（成立済みは解除で） / not_found"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if (
                    target != owner
                    and self._conn.execute(
                        "SELECT 1 FROM connections WHERE user_a=? AND user_b=?", self._pair(owner, target)
                    ).fetchone()
                ):
                    self._conn.execute("COMMIT")
                    return "connected"
                n = self._conn.execute(
                    "DELETE FROM contact_requests WHERE owner=? AND target=?", (owner, target)
                ).rowcount
                if n:
                    self._audit_locked(owner, "contact_cancelled", None)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return "cancelled" if n else "not_found"

    def contacts_view(self, user: str) -> dict:
        """管理画面・list_contacts 用。connected = つながっている相手、added = 自分が登録した相手（呼び名と状態）、
        added_me = 自分を登録したが、自分はまだ登録していない人（ID と表示名だけ。相手が付けた呼び名は見せない）。"""
        with self._lock:
            conns = {
                r["user_b"] if r["user_a"] == user else r["user_a"]: r["created_by"]
                for r in self._conn.execute(
                    "SELECT user_a, user_b, created_by FROM connections WHERE user_a=? OR user_b=?", (user, user)
                )
            }
            mine = self._conn.execute(
                "SELECT c.target, c.label, c.created_at FROM contact_requests c "
                "JOIN users u ON u.name=c.target WHERE c.owner=? AND u.disabled_at IS NULL "
                "ORDER BY c.created_at",
                (user,),
            ).fetchall()
            incoming = self._conn.execute(
                "SELECT c.owner, u.display_name FROM contact_requests c JOIN users u ON u.name=c.owner "
                "WHERE c.target=? AND u.disabled_at IS NULL ORDER BY c.created_at",
                (user,),
            ).fetchall()
            names = {
                r["name"]: r["display_name"]
                for r in self._conn.execute("SELECT name, display_name FROM users WHERE disabled_at IS NULL")
            }
        mine_set = {r["target"] for r in mine}
        labels = self.labels_for(user)
        added = [
            {
                "user_id": r["target"],
                "label": r["label"],
                "status": "connected" if r["target"] in conns else "pending",
                "registered_at": r["created_at"],
            }
            for r in mine
        ]
        added_me = [
            {"user_id": r["owner"], "display_name": r["display_name"]}
            for r in incoming
            if r["owner"] not in mine_set and r["owner"] not in conns
        ]
        connected = [
            {
                "user_id": u,
                "display_name": names[u],
                "label": labels.get(u),
                "via": "mutual"
                if by == "mutual"
                else "same_owner"  # same-owner: 自分のアカウント同士の紐付けで成立したペア
                if by == "same_owner"
                else ("invite" if str(by).startswith("invite:") else "operator"),
            }
            for u, by in sorted(conns.items())
            if u in names
        ]
        return {"connected": connected, "added": added, "added_me": added_me}

    def disconnect(self, user: str, peer: str, actor: str) -> bool:
        """v33: 本人がつながりを解除する。ペアと、2人のあいだの相互登録（両方向）と下書きを消す。
        配送待ちのメッセージ（承認済みで送ったもの）は、受け取られるか30日で消えるまで残す。"""
        if user == peer:
            return False
        ua, ub = self._pair(user, peer)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                n = self._conn.execute("DELETE FROM connections WHERE user_a=? AND user_b=?", (ua, ub)).rowcount
                if n:
                    self._conn.execute(
                        "DELETE FROM contact_requests WHERE (owner=? AND target=?) OR (owner=? AND target=?)",
                        (user, peer, peer, user),
                    )
                    self._conn.execute(
                        "DELETE FROM outbox_drafts WHERE (owner=? AND recipient=?) OR (owner=? AND recipient=?)",
                        (user, peer, peer, user),
                    )
                    self._audit_locked(
                        actor, "connection_denied", None, pair=[ua, ub], changed=True, reason="self_disconnect"
                    )
                    self._cancel_negotiations_locked(user, peer, "counterparty_gone")  # v43
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return n == 1

    def _cancel_negotiations_locked(self, user: str, peer: str | None, outcome: str) -> int:
        """v43: 進行中の交渉を中断にする（接続の解除・無効化のとき）。peer=None なら、その人のすべての交渉。"""
        from datetime import timedelta

        now = datetime.now(UTC)
        purge = (now + timedelta(days=7)).isoformat(timespec="seconds")
        cond = (
            "(initiator=?1 OR responder=?1)"
            if peer is None
            else "((initiator=?1 AND responder=?2) OR (initiator=?2 AND responder=?1))"
        )
        rows = self._conn.execute(
            f"SELECT id, round, round_limit, extensions_used FROM negotiations WHERE {cond} "
            "AND state IN ('awaiting_owner','open','countered','tentative','needs_review')",
            (user, peer) if peer else (user,),
        ).fetchall()
        for r in rows:
            self._conn.execute(
                "UPDATE negotiations SET state='cancelled', outcome=?, turn=NULL, closed_at=?, purge_after=? WHERE id=?",
                (outcome, now.isoformat(timespec="seconds"), purge, r["id"]),
            )
            self._conn.execute("DELETE FROM negotiation_moves WHERE negotiation_id=?", (r["id"],))
            self._audit_locked(
                "system",
                "negotiation_closed",
                None,
                negotiation_id=r["id"],
                outcome=outcome,
                rounds=r["round"],
                limit=r["round_limit"],
                extended=r["extensions_used"] > 0,
            )
        return len(rows)

    def verify_member_secret_hash(self, user: str, token_sha256: str) -> bool:
        """v33: 本人確認（削除の前のキー再入力）。招待・OAuth・管理画面で発行した有効なキーか、設定ファイルのトークン。"""
        if self.token_is_active(user, token_sha256):
            return True
        with self._lock:
            r = self._conn.execute(
                "SELECT token_sha256 FROM users WHERE name=? AND disabled_at IS NULL", (user,)
            ).fetchone()
        return bool(r) and hmac.compare_digest(r["token_sha256"], token_sha256)

    # ---- v31: 招待リクエスト ----------------------------------------------------------------
    def add_invite_request(self, display_name: str, acquaintance: str, note: str) -> int:
        """保存するだけ（監査ログには内容も件数も書かない）。"""
        with self._lock:
            return self._conn.execute(
                "INSERT INTO invite_requests(display_name, acquaintance, note, created_at) VALUES (?,?,?,?)",
                (display_name, acquaintance, note, now_iso()),
            ).lastrowid

    def count_invite_requests(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM invite_requests").fetchone()[0]

    def list_invite_requests(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM invite_requests ORDER BY id").fetchall()]

    def delete_invite_request(self, request_id: int) -> bool:
        with self._lock:
            return self._conn.execute("DELETE FROM invite_requests WHERE id=?", (request_id,)).rowcount == 1

    def delete_all_invite_requests(self) -> int:
        with self._lock:
            return self._conn.execute("DELETE FROM invite_requests").rowcount

    # ---- v29: 運営者コマンドの実行記録（縛る）。対象と操作の種類だけを残し、本文や秘密は書かない。30日で消える
    def operator_audit(self, script: str, action: str, target=None) -> None:
        detail = {"script": script, "action": str(action)[:40]}
        if target not in (None, "", [], ()):
            detail["target"] = str(target)[:80]
        self.audit(f"operator:{script}", "operator_command", None, **detail)

    # ---- v27: メンバーの完全削除（取り消せない） --------------------------------------------------
    DELETED_LABEL = "（削除済み）"

    def delete_member(self, name: str, actor: str) -> dict:
        """メンバーの記録をサーバーから完全に消す（データ削除の依頼に応じるため）。1つのトランザクションで行う。

        消すもの: メンバー記録（users の行・表示名）、公開鍵、本人の開示ポリシーと他人が本人宛てに作った相手別の設定、
        接続ペア（両方向）、配送待ち（送信・受信とも）、キー（招待・OAuth・再発行で発行したものすべて）、引き換えコード、
        OAuth の認可コード、記録ページ・管理画面のセッション、相互登録（本人がした登録・本人を登録した他人の登録）、本人が発行した招待（未使用・使用済みとも。呼び名は本人のデータ）、旧形式の招待。
        残すもの: 本人を招いた招待の行（招待の状態の記録。ただし呼び名は「（削除済み）」に置き換え、使用元 IP は消す）、
        他のメンバーの「招待した人」欄の ID（その人の記録）、監査ログ（30日で自動削除）。
        監査ログには「完全削除を実行した」事実と対象の ID だけを残す（削除した内容は残さない）。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
                if r is None:
                    raise ValueError(f"メンバー '{name}' はいません")
                if r["role"] == "operator":
                    raise ValueError("運営者はこのコマンドでは削除できません")
                ex = self._conn.execute
                ex("DELETE FROM e2e_queue WHERE sender=? OR recipient=?", (name, name))
                ex("DELETE FROM msg_queue WHERE sender=? OR recipient=?", (name, name))  # v29
                ex("DELETE FROM delivery_receipts WHERE sender=? OR recipient=?", (name, name))  # v35
                # v43: 自律ポリシー・マンデート・その人が当事者の交渉（両方向。手も含む）
                ex(
                    "DELETE FROM negotiation_moves WHERE negotiation_id IN (SELECT id FROM negotiations WHERE initiator=?1 OR responder=?1)",
                    (name,),
                )
                ex("DELETE FROM negotiations WHERE initiator=? OR responder=?", (name, name))
                ex("DELETE FROM mandates WHERE owner=? OR recipient=?", (name, name))
                ex("DELETE FROM autonomy_policies WHERE owner=? OR recipient=?", (name, name))
                ex("DELETE FROM outbox_drafts WHERE owner=? OR recipient=?", (name, name))  # v29
                ex("DELETE FROM user_keys WHERE user=?", (name,))
                ex("DELETE FROM member_policies WHERE owner=? OR recipient=?", (name, name))
                ex("DELETE FROM connections WHERE user_a=? OR user_b=?", (name, name))
                ex("DELETE FROM contact_requests WHERE owner=? OR target=?", (name, name))  # v33: 相互登録（両方向）
                ex("DELETE FROM connect_claims WHERE user=?", (name,))
                ex("DELETE FROM oauth_codes WHERE user=?", (name,))
                ex("DELETE FROM agent_tokens WHERE user=?", (name,))
                ex("DELETE FROM owner_sessions WHERE user=?", (name,))
                ex("DELETE FROM member_invites WHERE inviter=?", (name,))
                ex("DELETE FROM invites WHERE user=?", (name,))
                ex("DELETE FROM demo_usage WHERE user=?", (name,))  # お試し相手の1日の送信数
                # same-owner: 持ち主グループから外し（残った側には通知）、本人の紐付けコードと通知を消す
                self._leave_group_locked(name, actor, now_iso(), "member_deleted")
                ex("DELETE FROM own_account_notices WHERE user=?", (name,))
                ex("DELETE FROM own_link_codes WHERE issuer=? OR used_by=?", (name, name))
                ex("DELETE FROM meta WHERE key=? AND value=?", (demo_mod.META_KEY, name))  # デモメンバー自身を消すとき
                # v34: 保留中（未確定）の招待がこのメンバーを指していたら、招待を未使用に戻す
                ex(
                    "UPDATE member_invites SET new_user=NULL, used_ip=NULL, reserved_code=NULL, reserved_until=NULL "
                    "WHERE new_user=? AND used_at IS NULL",
                    (name,),
                )
                ex("UPDATE member_invites SET label=?, used_ip=NULL WHERE new_user=?", (self.DELETED_LABEL, name))
                ex("DELETE FROM users WHERE name=?", (name,))
                self._audit_locked(actor, "member_deleted", None, user=name)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"deleted": name}

    def member_residue(self, name: str) -> dict:
        """v27: 完全削除の確認用。その ID が各表に残っている行数（本人を招いた招待の行は除く）。"""
        q = {
            "users": "SELECT COUNT(*) FROM users WHERE name=?",
            "user_keys": "SELECT COUNT(*) FROM user_keys WHERE user=?",
            "member_policies": "SELECT COUNT(*) FROM member_policies WHERE owner=?1 OR recipient=?1",
            "connections": "SELECT COUNT(*) FROM connections WHERE user_a=?1 OR user_b=?1",
            "contact_requests": "SELECT COUNT(*) FROM contact_requests WHERE owner=?1 OR target=?1",
            "e2e_queue": "SELECT COUNT(*) FROM e2e_queue WHERE sender=?1 OR recipient=?1",
            "msg_queue": "SELECT COUNT(*) FROM msg_queue WHERE sender=?1 OR recipient=?1",
            "delivery_receipts": "SELECT COUNT(*) FROM delivery_receipts WHERE sender=?1 OR recipient=?1",
            "negotiations": "SELECT COUNT(*) FROM negotiations WHERE initiator=?1 OR responder=?1",
            "mandates": "SELECT COUNT(*) FROM mandates WHERE owner=?1 OR recipient=?1",
            "autonomy_policies": "SELECT COUNT(*) FROM autonomy_policies WHERE owner=?1 OR recipient=?1",
            "outbox_drafts": "SELECT COUNT(*) FROM outbox_drafts WHERE owner=?1 OR recipient=?1",
            "connect_claims": "SELECT COUNT(*) FROM connect_claims WHERE user=?",
            "oauth_codes": "SELECT COUNT(*) FROM oauth_codes WHERE user=?",
            "agent_tokens": "SELECT COUNT(*) FROM agent_tokens WHERE user=?",
            "owner_sessions": "SELECT COUNT(*) FROM owner_sessions WHERE user=?",
            "member_invites(inviter)": "SELECT COUNT(*) FROM member_invites WHERE inviter=?",
            "member_invites(label/ip)": "SELECT COUNT(*) FROM member_invites WHERE new_user=? AND (label<>'（削除済み）' OR used_ip IS NOT NULL)",
            "invites": "SELECT COUNT(*) FROM invites WHERE user=?",
            "demo_usage": "SELECT COUNT(*) FROM demo_usage WHERE user=?",
            "owner_groups": "SELECT COUNT(*) FROM owner_groups WHERE member=?",
            "own_link_codes": "SELECT COUNT(*) FROM own_link_codes WHERE issuer=?1 OR used_by=?1",
            "own_account_notices": "SELECT COUNT(*) FROM own_account_notices WHERE user=?",
        }
        with self._lock:
            return {k: self._conn.execute(sql, (name,)).fetchone()[0] for k, sql in q.items()}

    # ---- お試し相手（デモ用アカウント。方式B: 外部ボット） ---------------------------------------------
    def _demo_member_locked(self) -> str | None:
        r = self._conn.execute(
            "SELECT u.name FROM meta m JOIN users u ON u.name = m.value WHERE m.key=? AND u.disabled_at IS NULL",
            (demo_mod.META_KEY,),
        ).fetchone()
        return r["name"] if r else None

    def _is_demo_locked(self, user: str) -> bool:
        return bool(user) and self._demo_member_locked() == user

    def demo_member(self) -> str | None:
        """お試し相手の ID（設定されていて有効なときだけ）。"""
        with self._lock:
            return self._demo_member_locked()

    def is_demo(self, user: str) -> bool:
        with self._lock:
            return self._is_demo_locked(user)

    def _demo_stat_locked(self, metric: str, n: int = 1) -> None:
        self._conn.execute(
            "INSERT INTO demo_stats(day, metric, count) VALUES (?,?,?) "
            "ON CONFLICT(day, metric) DO UPDATE SET count = count + excluded.count",
            (demo_mod.jst_day(), metric, n),
        )

    def demo_stat(self, metric: str, n: int = 1) -> None:
        with self._lock:
            self._demo_stat_locked(metric, n)

    def demo_count_agreed_locked(self, *parties: str) -> None:
        """交渉の成立（negotiation._close_locked から、store のロックの中で呼ぶ）。お試し相手が当事者なら1件数える。"""
        demo = self._demo_member_locked()
        if demo and demo in parties:
            self._demo_stat_locked("negotiations_agreed")

    def demo_stats(self, days: int = 30) -> dict:
        """日別の集計（件数だけ）と、いまデモとペアになっている人数。"""
        from datetime import timedelta

        start = (datetime.fromisoformat(demo_mod.jst_day()) - timedelta(days=days - 1)).date().isoformat()
        with self._lock:
            demo = self._demo_member_locked()
            rows = self._conn.execute(
                "SELECT day, metric, count FROM demo_stats WHERE day >= ? ORDER BY day", (start,)
            ).fetchall()
            pairs = (
                self._conn.execute("SELECT COUNT(*) FROM connections WHERE user_a=?1 OR user_b=?1", (demo,)).fetchone()[
                    0
                ]
                if demo
                else 0
            )
            totals = {
                r["metric"]: r["n"]
                for r in self._conn.execute("SELECT metric, SUM(count) AS n FROM demo_stats GROUP BY metric")
            }
        daily: dict[str, dict[str, int]] = {}
        for r in rows:
            daily.setdefault(r["day"], dict.fromkeys(demo_mod.METRICS, 0))[r["metric"]] = r["count"]
        return {
            "demo_member": demo,
            "current_pairs": pairs,
            "totals": {m: totals.get(m, 0) for m in demo_mod.METRICS},
            "daily": daily,
        }

    def pair_with_demo(self, user: str, via: str) -> tuple[dict | None, str]:
        """user とお試し相手のペアを作る（デモとだけ）。すでにあれば既存のペアを返す（1ユーザー1件）。
        戻り値 (結果, reason)。reason: ok / unavailable（デモ未設定・無効）/ bad_user（存在しない・無効・デモ自身）"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                demo = self._demo_member_locked()
                if demo is None:
                    self._conn.execute("COMMIT")
                    return None, "unavailable"
                if (
                    user == demo
                    or not self._conn.execute(
                        "SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (user,)
                    ).fetchone()
                ):
                    self._conn.execute("COMMIT")
                    return None, "bad_user"
                ua, ub = self._pair(user, demo)
                created = (
                    self._conn.execute(
                        "INSERT OR IGNORE INTO connections(user_a, user_b, created_at, created_by) VALUES (?,?,?,?)",
                        (ua, ub, ts, f"demo:{via}"),
                    ).rowcount
                    == 1
                )
                if created:
                    self._audit_locked(f"demo:{via}", "connection_allowed", None, pair=[ua, ub], changed=True)
                    self._demo_stat_locked("pairs_created")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"demo": demo, "created": created}, "ok"

    def demo_sent_today(self, user: str) -> int:
        with self._lock:
            r = self._conn.execute(
                "SELECT sent FROM demo_usage WHERE day=? AND user=?", (demo_mod.jst_day(), user)
            ).fetchone()
        return r["sent"] if r else 0

    def demo_reserve_send(self, user: str) -> bool:
        """デモ宛ての1通を今日の上限の内側で数える（上限なら数えずに False）。送れなかったら demo_refund_send で戻す。"""
        day = demo_mod.jst_day()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute("SELECT sent FROM demo_usage WHERE day=? AND user=?", (day, user)).fetchone()
                ok = (r["sent"] if r else 0) < demo_mod.DAILY_LIMIT
                if ok:
                    self._conn.execute(
                        "INSERT INTO demo_usage(day, user, sent) VALUES (?,?,1) "
                        "ON CONFLICT(day, user) DO UPDATE SET sent = sent + 1",
                        (day, user),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return ok

    def demo_refund_send(self, user: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE demo_usage SET sent = sent - 1 WHERE day=? AND user=? AND sent > 0", (demo_mod.jst_day(), user)
            )

    def set_demo_link(self, code_sha256: str, actor: str) -> int:
        """公開デモ招待リンクを登録する（運営者用）。ほかのデモ招待リンクは失効させる（有効なのは常に1本）。
        同じコードを登録し直したときは、その行を有効に戻す（コードのハッシュは表で一意のため）。戻り値は招待の行 ID。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                demo = self._demo_member_locked()
                if demo is None:
                    raise ValueError(
                        "お試し相手（meta の demo_member）が設定されていません。先に setup を実行してください"
                    )
                same = self._conn.execute("SELECT id, kind FROM invites WHERE code_sha256=?", (code_sha256,)).fetchone()
                if same is not None and same["kind"] != demo_mod.LINK_KIND:
                    raise ValueError("そのコードはほかの種類の招待で使われています。別のコードにしてください")
                self._conn.execute(
                    "UPDATE invites SET revoked_at=? WHERE kind=? AND revoked_at IS NULL AND code_sha256<>?",
                    (ts, demo_mod.LINK_KIND, code_sha256),
                )
                if same is not None:
                    self._conn.execute(
                        "UPDATE invites SET user=?, revoked_at=NULL, expires_at=? WHERE id=?",
                        (demo, demo_mod.LINK_EXPIRES, same["id"]),
                    )
                    iid = same["id"]
                else:
                    iid = self._conn.execute(
                        "INSERT INTO invites(kind, user, code_sha256, created_at, expires_at, created_by) VALUES (?,?,?,?,?,?)",
                        (demo_mod.LINK_KIND, demo, code_sha256, ts, demo_mod.LINK_EXPIRES, actor),
                    ).lastrowid
                self._audit_locked(actor, "demo_link_set", None, invite_id=iid)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return iid

    def revoke_demo_links(self, actor: str) -> int:
        with self._lock:
            n = self._conn.execute(
                "UPDATE invites SET revoked_at=? WHERE kind=? AND revoked_at IS NULL", (now_iso(), demo_mod.LINK_KIND)
            ).rowcount
            self._audit_locked(actor, "demo_link_revoked", None, count=n)
        return n

    def peek_demo_link(self, code_sha256: str) -> tuple[dict | None, str]:
        """公開デモ招待リンク（invites の kind='demo'）を確かめる。消費しない（使用回数は無制限）。
        reason: ok / invalid / revoked / inactive（デモメンバーが未設定・無効・リンクの相手と違う）"""
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM invites WHERE code_sha256=? AND kind=?", (code_sha256, demo_mod.LINK_KIND)
            ).fetchone()
            if r is None:
                return None, "invalid"
            if r["revoked_at"]:
                return None, "revoked"
            demo = self._demo_member_locked()
            if demo is None or r["user"] != demo:
                return None, "inactive"
            u = self._conn.execute("SELECT display_name FROM users WHERE name=?", (demo,)).fetchone()
        return {"demo": demo, "display_name": u["display_name"], "invite_id": r["id"]}, "ok"

    # ---- v5: 公開鍵 ------------------------------------------------------------------
    # ---- same-owner（Spec 1.3.0）: 自分のアカウント同士の紐付け ------------------------------------------
    def _group_of_locked(self, user: str) -> str | None:
        r = self._conn.execute("SELECT group_id FROM owner_groups WHERE member=?", (user,)).fetchone()
        return r["group_id"] if r else None

    def _group_members_locked(self, gid: str | None) -> list[str]:
        if gid is None:
            return []
        return [
            r["member"]
            for r in self._conn.execute(
                "SELECT member FROM owner_groups WHERE group_id=? ORDER BY joined_at, member", (gid,)
            )
        ]

    def _same_owner_locked(self, a: str, b: str) -> bool:
        if not a or not b or a == b:
            return False
        r = self._conn.execute(
            "SELECT 1 FROM owner_groups x JOIN owner_groups y ON x.group_id=y.group_id WHERE x.member=? AND y.member=?",
            (a, b),
        ).fetchone()
        return r is not None

    def same_owner(self, a: str, b: str) -> bool:
        """a と b が同じ持ち主グループ（紐付け済みの自分のアカウント同士）か。自分自身は False。"""
        with self._lock:
            return self._same_owner_locked(a, b)

    def own_accounts(self, user: str) -> list[str]:
        """user と同じ持ち主グループのほかのアカウント（紐付けた順）。紐付けが無ければ空。"""
        with self._lock:
            return [m for m in self._group_members_locked(self._group_of_locked(user)) if m != user]

    def issue_own_link_code(self, issuer: str, code_sha256: str, ttl: int) -> str:
        """紐付けコードを発行する（コードのハッシュだけを保存）。同じ人の未使用のコードは消す（有効なのは最新の1つだけ）。戻り値は期限。"""
        from datetime import timedelta

        now = datetime.now(UTC)
        exp = (now + timedelta(seconds=ttl)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM own_link_codes WHERE issuer=? AND used_at IS NULL", (issuer,))
                self._conn.execute(
                    "INSERT INTO own_link_codes(code_sha256, issuer, created_at, expires_at) VALUES (?,?,?,?)",
                    (code_sha256, issuer, now.isoformat(timespec="seconds"), exp),
                )
                self._audit_locked(issuer, "own_link_code_issued", None, ttl_seconds=ttl)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return exp

    def _notice_locked(self, user: str, event: str, peer: str, actor: str, ts: str) -> None:
        self._conn.execute(
            "INSERT INTO own_account_notices(user, event, peer, actor, created_at) VALUES (?,?,?,?,?)",
            (user, event, peer, actor, ts),
        )

    def confirm_own_link(self, me: str, code_sha256: str, max_group: int) -> tuple[dict | None, str]:
        """紐付けコードを入力して紐付けを成立させる（両側確認の2段目）。1つのトランザクションで:
        コードを使用済みにする → 2人の持ち主グループを統合する → 統合後のグループで未ペアの組にペアを作る → 両側に通知 → 監査。
        戻り値 (結果, reason)。reason: ok / invalid / expired / used / self / demo / unavailable / already / group_full。
        失敗したときは何も変えない（使用済みにもしない。ただし期限切れ・使用済みのコードはそのまま）。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:

                def fail(reason: str):
                    self._audit_locked(me, "own_link_rejected", None, reason=reason)
                    self._conn.execute("COMMIT")
                    return None, reason

                r = self._conn.execute("SELECT * FROM own_link_codes WHERE code_sha256=?", (code_sha256,)).fetchone()
                if r is None:
                    return fail("invalid")
                if r["used_at"]:
                    return fail("used")
                if r["expires_at"] <= ts:
                    return fail("expired")
                issuer = r["issuer"]
                if issuer == me:
                    return fail("self")
                if self._is_demo_locked(me) or self._is_demo_locked(issuer):
                    return fail("demo")
                if not self._conn.execute(
                    "SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (issuer,)
                ).fetchone():
                    return fail("unavailable")
                if self._same_owner_locked(me, issuer):
                    return fail("already")
                gi, gm = self._group_of_locked(issuer), self._group_of_locked(me)
                side_i = self._group_members_locked(gi) or [issuer]
                side_m = self._group_members_locked(gm) or [me]
                if len(side_i) + len(side_m) > max_group:
                    return fail("group_full")
                self._conn.execute(
                    "UPDATE own_link_codes SET used_at=?, used_by=? WHERE code_sha256=?", (ts, me, code_sha256)
                )
                gid = gi or gm or ("og-" + new_member_id()[2:])
                for u in side_i + side_m:
                    self._conn.execute(
                        "INSERT INTO owner_groups(member, group_id, joined_at) VALUES (?,?,?) "
                        "ON CONFLICT(member) DO UPDATE SET group_id=excluded.group_id",
                        (u, gid, ts),
                    )
                members = self._group_members_locked(gid)
                paired = []
                for i, a in enumerate(members):
                    for b in members[i + 1 :]:
                        ua, ub = self._pair(a, b)
                        n = self._conn.execute(
                            "INSERT OR IGNORE INTO connections(user_a, user_b, created_at, created_by) VALUES (?,?,?,?)",
                            (ua, ub, ts, "same_owner"),
                        ).rowcount
                        if n:
                            paired.append([ua, ub])
                            self._audit_locked("same_owner", "connection_allowed", None, pair=[ua, ub], changed=True)
                for a in side_i:  # 新しく同じ持ち主になった組（統合前の両側の組み合わせ）だけを、両側に通知する
                    for b in side_m:
                        self._notice_locked(a, "linked", b, me, ts)
                        self._notice_locked(b, "linked", a, me, ts)
                self._audit_locked(
                    me,
                    "own_account_linked",
                    None,
                    issuer=issuer,
                    confirmer=me,
                    group_size=len(members),
                    pairs_created=len(paired),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {
            "issuer": issuer,
            "own_accounts": [u for u in members if u != me],
            "pairs_created": paired,
            "group_size": len(members),
        }, "ok"

    def _leave_group_locked(self, target: str, actor: str, ts: str, reason: str) -> list[str]:
        """target を持ち主グループから外す（ロックとトランザクションの中で使う）。残りが1人になったらその行も消す。
        外れた側と残った側の両方に通知し、監査に残す。ペアはそのまま（つながりの解除は disconnect で別に行う）。
        進行中の交渉は、紐付けで mandate 扱いだった分が外れるので、自律設定の狭める変更と同じ扱いで見直す。戻り値は残った側。"""
        gid = self._group_of_locked(target)
        if gid is None:
            return []
        rest = [m for m in self._group_members_locked(gid) if m != target]
        self._conn.execute("DELETE FROM owner_groups WHERE member=?", (target,))
        if len(rest) == 1:
            self._conn.execute("DELETE FROM owner_groups WHERE member=?", (rest[0],))
        for o in rest:
            self._notice_locked(target, "unlinked", o, actor, ts)
            self._notice_locked(o, "unlinked", target, actor, ts)
        self._audit_locked(actor, "own_account_unlinked", None, member=target, remaining=len(rest), reason=reason)
        neg = getattr(self, "_negotiations", None)
        if neg is not None:
            for o in rest:
                neg._apply_narrowing_locked(target, o)
                neg._apply_narrowing_locked(o, target)
        return rest

    def unlink_own_account(self, me: str, target: str) -> tuple[list[str] | None, str]:
        """紐付けの解除（どちら側からでも即時）。target は自分自身（自分がグループから抜ける）か、同じグループのほかのアカウント。
        戻り値 (残った側, reason)。reason: ok / not_linked（自分が紐付いていない・target が同じグループにいない）。"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if target != me and not self._same_owner_locked(me, target):
                    self._audit_locked(me, "own_unlink_rejected", None, reason="not_linked")
                    self._conn.execute("COMMIT")
                    return None, "not_linked"
                if self._group_of_locked(target) is None:
                    self._audit_locked(me, "own_unlink_rejected", None, reason="not_linked")
                    self._conn.execute("COMMIT")
                    return None, "not_linked"
                rest = self._leave_group_locked(target, me, ts, "self_unlink")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return rest, "ok"

    def own_account_notices(self, user: str, mark_seen: bool = True, include_seen: bool = False) -> list[dict]:
        """紐付け・解除の通知。既定はまだ届けていないものだけを返し、届けた印（seen_at）を付ける。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, event, peer, actor, created_at, seen_at FROM own_account_notices WHERE user=?"
                + ("" if include_seen else " AND seen_at IS NULL")
                + " ORDER BY id",
                (user,),
            ).fetchall()
            if mark_seen and rows:
                self._conn.execute(
                    "UPDATE own_account_notices SET seen_at=? WHERE user=? AND seen_at IS NULL", (now_iso(), user)
                )
        return [
            {
                "event": r["event"],
                "account": r["peer"],
                "by": "you" if r["actor"] == user else r["actor"],
                "at": r["created_at"],
            }
            for r in rows
        ]

    def _count_negotiations_split_locked(self, user: str, since_iso: str, active_sql: str) -> dict:
        """same-owner: 交渉のレート制限用。同じ持ち主グループ内の交渉と、それ以外を分けて数える（ロックの中で使う）。"""
        own = set(self._group_members_locked(self._group_of_locked(user))) - {user}
        out = {"active": [0, 0], "today": [0, 0]}  # [グループ外, グループ内]
        for r in self._conn.execute(
            f"SELECT initiator, responder, state FROM negotiations WHERE (initiator=?1 OR responder=?1) AND state IN {active_sql} "
            "AND NOT (state='awaiting_owner' AND responder=?1)",
            (user,),
        ):
            peer = r["responder"] if r["initiator"] == user else r["initiator"]
            out["active"][peer in own] += 1
        for r in self._conn.execute(
            "SELECT responder FROM negotiations WHERE initiator=? AND created_at >= ?", (user, since_iso)
        ):
            out["today"][r["responder"] in own] += 1
        return out

    def register_key(self, user: str, public_key_b64: str, fingerprint: str, replace: bool) -> dict:
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT fingerprint FROM user_keys WHERE user=? AND revoked_at IS NULL", (user,)
                ).fetchone()
                if self._conn.execute("SELECT 1 FROM user_keys WHERE fingerprint=?", (fingerprint,)).fetchone():
                    self._audit_locked(user, "key_register_rejected", None, reason="duplicate", fingerprint=fingerprint)
                    self._conn.execute("COMMIT")
                    raise KeyRegistrationError("この公開鍵は既に登録されています（新しい鍵ペアを生成してください）")
                if cur and not replace:
                    self._audit_locked(user, "key_register_rejected", None, reason="exists", fingerprint=fingerprint)
                    self._conn.execute("COMMIT")
                    raise KeyRegistrationError("既に有効な鍵があります。差し替える場合は replace=true（旧鍵は失効）")
                revoked = None
                if cur:
                    self._conn.execute(
                        "UPDATE user_keys SET revoked_at=? WHERE user=? AND revoked_at IS NULL", (ts, user)
                    )
                    revoked = cur["fingerprint"]
                    self._audit_locked(user, "key_revoked", None, fingerprint=revoked, replaced_by=fingerprint)
                self._conn.execute(
                    "INSERT INTO user_keys(user, public_key, fingerprint, created_at) VALUES (?,?,?,?)",
                    (user, public_key_b64, fingerprint, ts),
                )
                self._audit_locked(user, "key_registered", None, fingerprint=fingerprint, replaced=revoked)
                self._conn.execute("COMMIT")
            except KeyRegistrationError:
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"fingerprint": fingerprint, "revoked": revoked, "created_at": ts}

    def active_key(self, user: str) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT public_key, fingerprint, created_at FROM user_keys WHERE user=? AND revoked_at IS NULL", (user,)
            ).fetchone()
        return dict(r) if r else None

    def revoked_keys(self, user: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT public_key, fingerprint, created_at, revoked_at FROM user_keys "
                "WHERE user=? AND revoked_at IS NOT NULL ORDER BY id DESC",
                (user,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---- v5/v11: 暗号化メッセージ（配送キュー） ----------------------------------------------
    def store_encrypted(
        self,
        sender: str,
        recipient: str,
        msg_type: str,
        category: str,
        in_reply_to: int | None,
        envelope: dict,
        ct_bytes: int,
    ) -> dict:
        """キューに入れる。v11: 成功した送信は監査ログに記録しない（カテゴリ・サイズ・時刻を残さない）。"""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO e2e_queue(sender, recipient, msg_type, category, in_reply_to, envelope, expires_on) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    sender,
                    recipient,
                    msg_type,
                    category,
                    in_reply_to,
                    json.dumps(envelope, sort_keys=True),
                    _expires_on(),
                ),
            )
            mid = cur.lastrowid
        return {"id": mid, "to": recipient, "type": msg_type, "category": category}

    @staticmethod
    def _meta(r) -> dict:
        return {
            "id": r["id"],
            "from": r["sender"],
            "to": r["recipient"],
            "type": r["msg_type"],
            "category": r["category"],
            "in_reply_to": r["in_reply_to"],
            "expires_on": r["expires_on"],
        }

    def inbox(self, user: str, unread_only: bool = False) -> list[dict]:
        """未取得のメッセージだけ（取得したものはサーバーに残らない）。記録しない。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM e2e_queue WHERE recipient=? ORDER BY id LIMIT 200", (user,)
            ).fetchall()
        return [self._meta(r) | {"unread": True} for r in rows]

    def fetch_for_recipient(self, user: str, message_id: int) -> dict | None:
        """取得と同時にキューから削除する（v11）。宛先本人以外は取得できない。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM e2e_queue WHERE id=? AND recipient=?", (message_id, user)
                ).fetchone()
                if r is None:
                    self._audit_locked(user, "read_denied", None)
                    self._conn.execute("COMMIT")
                    return None
                self._conn.execute("DELETE FROM e2e_queue WHERE id=?", (message_id,))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"meta": self._meta(r), "envelope": json.loads(r["envelope"])}

    def sent_meta(self, user: str) -> list[dict]:
        """自分が送った、まだ相手が取得していないもの（配送待ち）だけ。記録しない。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM e2e_queue WHERE sender=? ORDER BY id LIMIT 200", (user,)
            ).fetchall()
        return [self._meta(r) for r in rows]

    # ---- v29: コネクター方式（下書き → 確認コードで送信 → 受信で取得と同時に削除） ----------------------
    def create_draft(
        self,
        owner: str,
        recipient: str,
        msg_type: str,
        category: str,
        in_reply_to: int | None,
        body_box: str,
        confirm_of,
        ttl: int,
    ) -> dict:
        """confirm_of(draft_id) -> 確認コードのハッシュ。下書きの ID を含めてハッシュするので、行を作ってから入れる。"""
        from datetime import timedelta

        exp = (datetime.now(UTC) + timedelta(seconds=ttl)).isoformat(timespec="seconds")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT INTO outbox_drafts(owner, recipient, msg_type, category, in_reply_to, body_box, confirm_sha256, expires_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (owner, recipient, msg_type, category, in_reply_to, body_box, "-", exp),
                )
                did = cur.lastrowid
                self._conn.execute("UPDATE outbox_drafts SET confirm_sha256=? WHERE id=?", (confirm_of(did), did))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return {"draft_id": did, "expires_at": exp}

    def draft_for(self, owner: str, draft_id: int) -> dict | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM outbox_drafts WHERE id=? AND owner=? AND expires_at > ?", (draft_id, owner, now_iso())
            ).fetchone()
        return dict(r) if r else None

    def send_draft(self, owner: str, draft_id: int, code_hash: str, max_attempts: int, same) -> tuple[dict | None, str]:
        """確認コードが合えば、下書きを配送キューへ移す（本文の暗号文はそのまま。中身は変えられない）。
        戻り値 (送った内容のメタデータ, 失敗理由: not_found / expired / bad_code / too_many_attempts)"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                r = self._conn.execute(
                    "SELECT * FROM outbox_drafts WHERE id=? AND owner=?", (draft_id, owner)
                ).fetchone()
                if r is None:
                    self._conn.execute("COMMIT")
                    return None, "not_found"
                if r["expires_at"] <= now_iso():
                    self._conn.execute("DELETE FROM outbox_drafts WHERE id=?", (draft_id,))
                    self._conn.execute("COMMIT")
                    return None, "expired"
                if not same(code_hash, r["confirm_sha256"]):
                    n = r["attempts"] + 1
                    if n >= max_attempts:
                        self._conn.execute("DELETE FROM outbox_drafts WHERE id=?", (draft_id,))
                        reason = "too_many_attempts"
                    else:
                        self._conn.execute("UPDATE outbox_drafts SET attempts=? WHERE id=?", (n, draft_id))
                        reason = "bad_code"
                    self._audit_locked(owner, "send_rejected_unconfirmed", None, category=r["category"], reason=reason)
                    self._conn.execute("COMMIT")
                    return None, reason
                # お試し相手宛ては保持を短くする（送信から demo.KEEP_DAYS 日。通常は QUEUE_TTL_DAYS 日）
                exp = demo_mod.queue_expires_on() if self._is_demo_locked(r["recipient"]) else _expires_on()
                cur = self._conn.execute(
                    "INSERT INTO msg_queue(sender, recipient, msg_type, category, in_reply_to, body_box, expires_on) VALUES (?,?,?,?,?,?,?)",
                    (
                        r["owner"],
                        r["recipient"],
                        r["msg_type"],
                        r["category"],
                        r["in_reply_to"],
                        r["body_box"],
                        exp,
                    ),
                )
                mid = cur.lastrowid
                # v35: 送信側ステータス（宛先・状態・期限だけ。本文・型・カテゴリは持たない）
                self._conn.execute(
                    "INSERT INTO delivery_receipts(id, sender, recipient, state, expires_on) VALUES (?,?,?,?,?)",
                    (mid, r["owner"], r["recipient"], "queued", exp),
                )
                self._conn.execute("DELETE FROM outbox_drafts WHERE id=?", (draft_id,))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        # 成功した送信は記録しない（v11 の方針どおり）
        return {
            "id": mid,
            "to": r["recipient"],
            "type": r["msg_type"],
            "category": r["category"],
            "in_reply_to": r["in_reply_to"],
        }, ""

    def discard_draft(self, owner: str, draft_id: int) -> bool:
        with self._lock:
            return (
                self._conn.execute("DELETE FROM outbox_drafts WHERE id=? AND owner=?", (draft_id, owner)).rowcount == 1
            )

    def queue_meta(self, user: str) -> list[dict]:
        """自分宛ての配送待ち（メタデータだけ。本文は返さず、削除もしない）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, sender, msg_type, category, in_reply_to, expires_on FROM msg_queue "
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
            }
            for r in rows
        ]

    def take_inbox(self, user: str, limit: int = 50) -> list[dict]:
        """自分宛ての配送待ちを取り出し、同時にキューから削除する（取得したらサーバーに残らない）。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = [
                    dict(r)
                    for r in self._conn.execute(
                        "SELECT * FROM msg_queue WHERE recipient=? ORDER BY id LIMIT ?", (user, limit)
                    ).fetchall()
                ]
                if rows:
                    ph = ",".join("?" * len(rows))
                    self._conn.execute(f"DELETE FROM msg_queue WHERE id IN ({ph})", [r["id"] for r in rows])
                    # v35: 送信側ステータスを「取得済み」にし、期限を取得した日＋RECEIPT_KEEP_DAYS 日に縮める
                    from datetime import timedelta

                    keep = (datetime.now(UTC).date() + timedelta(days=RECEIPT_KEEP_DAYS)).isoformat()
                    self._conn.execute(
                        f"UPDATE delivery_receipts SET state='fetched', expires_on=? WHERE id IN ({ph})",
                        [keep] + [r["id"] for r in rows],
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            if rows:
                self._wipe_wal_locked()  # v36: 受け取られた本文（暗号文）の古い版も WAL に残さない
        return rows

    def recall_message(self, sender: str, message_id: int) -> str:
        """v36: 送信の取り消し（相手が受け取る前だけ）。戻り値: recalled / not_yours / already_fetched / not_found。
        取り消せたら、配送待ちの行（暗号化した本文を含む）と送信側ステータスの記録を同じトランザクションで消す
        （secure_delete でファイル上もゼロ埋め）。相手の側には何も残さない（通知・痕跡なし。未読件数も元に戻る）。
        監査ログには「誰が・いつ・どのメッセージ ID を取り消したか」だけを残す（本文・宛先・カテゴリは書かない。30日で消える）。
        失敗したときは状態を変えず、理由とメッセージ ID だけを記録する。"""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                q = self._conn.execute("SELECT sender FROM msg_queue WHERE id=?", (message_id,)).fetchone()
                if q is not None:
                    reason = "recalled" if q["sender"] == sender else "not_yours"
                else:
                    rc = self._conn.execute(
                        "SELECT sender, state FROM delivery_receipts WHERE id=?", (message_id,)
                    ).fetchone()
                    if rc is None:
                        reason = "not_found"  # 存在しない・期限切れで消えた・すでに取り消した
                    elif rc["sender"] != sender:
                        reason = "not_yours"
                    else:
                        reason = "already_fetched" if rc["state"] == "fetched" else "not_found"
                if reason == "recalled":
                    self._conn.execute("DELETE FROM msg_queue WHERE id=?", (message_id,))
                    self._conn.execute("DELETE FROM delivery_receipts WHERE id=?", (message_id,))
                    self._audit_locked(sender, "message_recalled", message_id)  # 監査ログの message_id 列に ID だけ
                else:
                    self._audit_locked(sender, "message_recall_rejected", message_id, reason=reason)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            if reason == "recalled":
                self._wipe_wal_locked()
        return reason

    def _wipe_wal_locked(self) -> None:
        """v36: 削除した行の古い版が WAL に残らないよう、チェックポイントして WAL を空にする（DB 本体は secure_delete でゼロ埋め済み）。"""
        try:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass  # 失敗しても削除そのものは済んでいる（次のチェックポイントで上書きされる）

    def unread_count(self, user: str) -> int:
        """v35: 自分宛ての未取得（配送待ち）の件数。旧方式のキューも数える。"""
        with self._lock:
            return (
                self._conn.execute("SELECT COUNT(*) FROM msg_queue WHERE recipient=?", (user,)).fetchone()[0]
                + self._conn.execute("SELECT COUNT(*) FROM e2e_queue WHERE recipient=?", (user,)).fetchone()[0]
            )

    def sent_status(self, user: str, limit: int = 100) -> list[dict]:
        """v35: 自分が送ったメッセージの状態（queued＝配送待ち／fetched＝相手が取得済み）。本文・型・カテゴリは返さない（持っていない）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, recipient, state, expires_on FROM delivery_receipts WHERE sender=? "
                "ORDER BY id DESC LIMIT ?",
                (user, limit),
            ).fetchall()
        return [
            {"id": r["id"], "to": r["recipient"], "status": r["state"], "kept_until": r["expires_on"]} for r in rows
        ]

    def counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "messages": self._conn.execute("SELECT COUNT(*) FROM e2e_queue").fetchone()[0],
                "keys": self._conn.execute("SELECT COUNT(*) FROM user_keys").fetchone()[0],
            }

    def create_invite(
        self, kind: str, user: str, code_sha256: str, expires_at: str, created_by: str, revoke_previous: bool = True
    ) -> int:
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if revoke_previous:
                    cur = self._conn.execute(
                        "UPDATE invites SET revoked_at=? WHERE user=? AND kind=? AND used_at IS NULL AND revoked_at IS NULL",
                        (ts, user, kind),
                    )
                    if cur.rowcount:
                        self._audit_locked(created_by, "invite_revoked", None, user=user, kind=kind, count=cur.rowcount)
                cur = self._conn.execute(
                    "INSERT INTO invites(kind, user, code_sha256, created_at, expires_at, created_by) VALUES (?,?,?,?,?,?)",
                    (kind, user, code_sha256, ts, expires_at, created_by),
                )
                iid = cur.lastrowid
                self._audit_locked(
                    created_by, "invite_created", None, invite_id=iid, user=user, kind=kind, expires_at=expires_at
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return iid

    def consume_invite(self, kind: str, code_sha256: str, ip: str | None) -> tuple[dict | None, str]:
        """招待を1回だけ消費する。戻り値 (invite, reason)。reason: ok / invalid / used / expired / revoked"""
        ts = now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM invites WHERE code_sha256=? AND kind=?", (code_sha256, kind)
                ).fetchone()
                if row is None:
                    reason = "invalid"
                elif row["used_at"]:
                    reason = "used"
                elif row["revoked_at"]:
                    reason = "revoked"
                elif row["expires_at"] <= ts:
                    reason = "expired"
                else:
                    reason = "ok"
                event = f"{'invite' if kind == 'agent' else 'owner_link'}_{'redeemed' if reason == 'ok' else 'redeem_failed'}"
                if reason == "ok":
                    self._conn.execute(
                        "UPDATE invites SET used_at=?, used_ip=? WHERE id=? AND used_at IS NULL", (ts, ip, row["id"])
                    )
                self._audit_locked(
                    row["user"] if row else None,
                    event,
                    None,
                    reason=reason,
                    invite_id=row["id"] if row else None,
                    ip=ip,
                    code_sha256_prefix=code_sha256[:12],
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return (dict(row) if reason == "ok" else None), reason

    def add_agent_token(self, user: str, token_sha256: str, source: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_tokens(user, token_sha256, source, created_at) VALUES (?,?,?,?)",
                (user, token_sha256, source, now_iso()),
            )
            self._audit_locked(user, "agent_token_issued", None, source=source)

    # ---- v3: 持ち主セッション（再起動しても残る。sid はハッシュのみ保存） ----------------
    def create_owner_session(self, user: str, sid_sha256: str, csrf: str, ttl_seconds: int, source: str) -> None:
        from datetime import timedelta

        now = datetime.now(UTC)
        with self._lock:
            self._conn.execute("DELETE FROM owner_sessions WHERE expires_at <= ?", (now.isoformat(timespec="seconds"),))
            self._conn.execute(
                "INSERT INTO owner_sessions(sid_sha256, user, csrf, source, created_at, expires_at) VALUES (?,?,?,?,?,?)",
                (
                    sid_sha256,
                    user,
                    csrf,
                    source,
                    now.isoformat(timespec="seconds"),
                    (now + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds"),
                ),
            )

    def get_owner_session(self, sid_sha256: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM owner_sessions WHERE sid_sha256=? AND expires_at > ?", (sid_sha256, now_iso())
            ).fetchone()
        return dict(row) if row else None

    def drop_owner_session(self, sid_sha256: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM owner_sessions WHERE sid_sha256=?", (sid_sha256,))

    # ---- v77: 来訪カウンタ（日付 × パス × 種類 × 件数の集計だけ） ------------------------------
    def count_visit(self, day: str, path: str, kind: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO page_views(day, path, kind, count) VALUES (?,?,?,1) "
                "ON CONFLICT(day, path, kind) DO UPDATE SET count = count + 1",
                (day, path, kind),
            )

    def visit_stats(self, today: str, days: int = 30) -> dict:
        """today（JST の日付）を含む直近 days 日の集計。daily は新しい日から順に全日（0 の日も含む）、
        by_path はパスごとの合計（期間内）。"""
        from datetime import date, timedelta

        end = date.fromisoformat(today)
        start = (end - timedelta(days=days - 1)).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT day, path, kind, count FROM page_views WHERE day >= ? AND day <= ?", (start, today)
            ).fetchall()
        daily = {(end - timedelta(days=i)).isoformat(): {"human": 0, "machine": 0} for i in range(days)}
        by_path: dict[str, dict] = {}
        for r in rows:
            daily[r["day"]][r["kind"]] += r["count"]
            by_path.setdefault(r["path"], {"human": 0, "machine": 0})[r["kind"]] += r["count"]
        return {
            "start": start,
            "end": today,
            "daily": [{"day": d, **v} for d, v in daily.items()],
            "by_path": by_path,
            "total": {k: sum(v[k] for v in daily.values()) for k in ("human", "machine")},
        }


class KeyRegistrationError(ValueError):
    pass


class InviteError(ValueError):
    """v79: str(ex) は日本語（既存 /mcp・画面用）、ex.en は掲載パス（/mcp/directory）用の英語。"""

    def __init__(self, msg: str, en: str | None = None):
        super().__init__(msg)
        self.en = en if en is not None else msg
