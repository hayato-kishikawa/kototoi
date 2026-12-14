"""v33: アカウント方式の拡張（自分で始める口・相互登録）の共通部品。

- ID の規則: 小文字の英字で始まり、英小文字・数字・ハイフン・アンダースコアで 3〜20 文字。
  予約語（admin / operator / support など）と、招待で自動採番する形（m + 数字）は使えない。
- レート制限（メモリ上だけ。保存しない）:
    SIGNUP_LIMITER  … アカウント作成（v63: SignupGate）。送信元ごとに 1時間 3件・24時間 10件、サーバー全体で 1時間 100件
                      （BRIDGE_SIGNUP_GLOBAL_PER_HOUR で変更可）。送信元は IPv4 はアドレス、IPv6 は /64 単位で数える
    CONTACT_LIMITER … 相互登録の試行。メンバーごとに 1時間 30回（MCP ツールと管理画面で共有）
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re

from .request_page import RateLimiter

USER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{2,19}$")
RESERVED_IDS = frozenset(
    {
        "admin",
        "administrator",
        "operator",
        "support",
        "root",
        "system",
        "sysadmin",
        "staff",
        "official",
        "help",
        "info",
        "security",
        "abuse",
        "moderator",
        "owner",
        "api",
        "mcp",
        "connect",
        "connector",
        "invite",
        "request",
        "me",
        "mypage",
        "account",
        "accounts",
        "login",
        "logout",
        "signup",
        "register",
        "token",
        "authorize",
        "oauth",
        "well-known",
        "null",
        "undefined",
        "anonymous",
        "everyone",
        "all",
        "mutual",
        "template",
        "member",
        "members",
        "user",
        "users",
        "test",
        "bridge",
        "agent-bridge",
        "personal-agent-connector",
        "pac",
        "muse",
        "kototoi",  # v72: 新しいサービス名
    }
)
# 人が選ぶ ID（運営者の道具などで渡すもの）が、サーバーが採番する ID（v37 までの m0007 など・v38 からの m-xxxxxxxxxx）と紛れないように
INVITE_ID_RE = re.compile(r"^m\d+$|^m-")
# サーバーが採番する ID（招待と、2026-12-14 からは自分で始める口も）。db.MEMBER_ID_ALPHABET・MEMBER_ID_LEN と同じ形
GENERATED_ID_RE = re.compile(r"m-[2-9a-hjkmnp-z]{10}")


def signup_source_key(ip: str) -> str:
    """v63: 登録の上限を数える単位。IPv4 はアドレスそのもの、IPv6 は /64（1回線に普通に割り当てられる幅。
    末尾を変えるだけで上限をすり抜けられないように）。解釈できない値はそのまま。"""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return str(ip)
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default
    return v if v > 0 else default


class SignupGate:
    """v63: 自力登録（/connect/start）の濫用対策。登録の門を開けた（合言葉ガードを外した）ときの最小限の上限。

    - 送信元ごと 1時間 per_hour 件（v33 からの値）・24時間 per_day 件（v63。1時間の上限を毎時使い切る連続作成を止める）
    - サーバー全体で 1時間 global_per_hour 件（v63。送信元を散らした大量作成で ID を買い占められないための上限。
      通常の利用では届かない値にする。届いたときは「混み合っている」と出す）
    3つをまとめて判定してから数える（1つで断ったときに、ほかの枠を減らさない）。メモリ上だけで持ち、保存しない。
    """

    def __init__(self, per_hour: int = 3, per_day: int = 10, global_per_hour: int = 100):
        self.limits = {"per_hour": per_hour, "per_day": per_day, "global_per_hour": global_per_hour}
        self.hour = RateLimiter(per_hour, 3600)
        self.day = RateLimiter(per_day, 86400)
        self.all = RateLimiter(global_per_hour, 3600)

    def check(self, ip: str) -> str | None:
        """受け付けられるなら数えて None。断るときは理由（rate / daily / busy）を返し、何も数えない。"""
        key = signup_source_key(ip)
        if not self.hour.has_room(key):
            return "rate"
        if not self.day.has_room(key):
            return "daily"
        if not self.all.has_room("*"):
            return "busy"
        self.hour.hit(key)
        self.day.hit(key)
        self.all.hit("*")
        return None


SIGNUP_LIMITER = SignupGate(3, _env_int("BRIDGE_SIGNUP_PER_DAY", 10), _env_int("BRIDGE_SIGNUP_GLOBAL_PER_HOUR", 100))
SIGNUP_REJECT_MESSAGES = {
    "rate": "この接続元からのアカウント作成が多すぎます。1時間ほど待ってから試してください。",
    "daily": "この接続元からのアカウント作成が多すぎます。明日以降にもう一度試してください。",
    "busy": "ただいまアカウントの作成が混み合っています。しばらく（1時間ほど）待ってから試してください。",
}
SIGNUP_REJECT_MESSAGES_EN = {  # v85: 登録画面の英語表示用（SIGNUP_REJECT_MESSAGES と同じ意味・同じキー）
    "rate": "Too many accounts have been created from this connection. Wait about an hour and try again.",
    "daily": "Too many accounts have been created from this connection. Try again tomorrow or later.",
    "busy": "Account creation is busy right now. Wait a while (about an hour) and try again.",
}
CONTACT_LIMITER = RateLimiter(30, 3600)
# v79: 掲載パス（/mcp/directory）の add_contact 用の英語の文言（CONTACT_ERRORS と同じ意味・同じキー）
CONTACT_ERRORS_EN = {  # v84: 掲載パス用。命令形を外し、事実の記述にした（REVIEW2 低3の横展開）
    "unavailable": "That ID cannot be registered",
    "label": "A label is required (the name you use for that person, up to 40 characters)",
    "limit": "The limit (20) of registrations that the other person has not registered back has been reached; "
    "cancel_contact removes a registration and frees a slot",
    "rate": "Too many registration attempts; registering is possible again after a while (about an hour)",
}

CONTACT_UNAVAILABLE = "その ID は登録できません（ID を確かめてください）"
CONTACT_ERRORS = {
    "unavailable": CONTACT_UNAVAILABLE,
    "label": "呼び名（その人をあなたが呼ぶ名前。40文字まで）を入れてください",
    "limit": "相手がまだ登録していない登録が上限（20件）に達しています。不要な登録を取り消してから追加してください",
    "rate": "登録の試行が多すぎます。しばらく（1時間ほど）待ってから試してください",
}


# v39: 自力登録の合言葉ガード（GA 前の暫定処置）。環境変数 BRIDGE_SIGNUP_CODE が設定されているときだけ有効。
# v63: 本番（Fly）では外して登録の門を開けた。将来また閉じたくなったときのためにコードは残す（未設定＝無効）
# 値はサーバーの環境変数にだけ置く（コード・文書・ログ・監査・DB・画面のどこにも出さない）。リクエストのたびに読む
SIGNUP_CODE_ENV = "BRIDGE_SIGNUP_CODE"
SIGNUP_CODE_ERROR = "アカウントを作成できませんでした。合言葉を確かめてください。"
SIGNUP_CODE_ERROR_EN = "The account could not be created. Check the passphrase."  # v85: 登録画面の英語表示用
# v85: 管理画面（/me）の英語表示用の相互登録のエラー（CONTACT_ERRORS と同じ意味・同じキー。人が読む画面の文なので掲載パスの
# CONTACT_ERRORS_EN とは別。掲載パスの文はツールの名前で次の手を示す形のため）
CONTACT_ERRORS_PAGE_EN = {
    "unavailable": "That ID cannot be registered (check the ID).",
    "label": "Enter a label (the name you use for that person, up to 40 characters).",
    "limit": "You have reached the limit (20) of registrations that the other person has not registered back. "
    "Cancel registrations you no longer need, then add again.",
    "rate": "Too many registration attempts. Wait a while (about an hour) and try again.",
}


def signup_code_required() -> bool:
    return bool(os.environ.get(SIGNUP_CODE_ENV, "").strip())


def signup_code_ok(entered) -> bool:
    """入力された合言葉が環境変数と一致するか（前後の空白は落とす）。両方を SHA-256 にしてから定数時間で比べる
    （長さの違いも時間に出さない）。ガードが無効なら常に True。"""
    expected = os.environ.get(SIGNUP_CODE_ENV, "").strip()
    if not expected:
        return True
    got = str(entered or "").strip()
    return bool(got) and hmac.compare_digest(
        hashlib.sha256(got.encode("utf-8")).digest(), hashlib.sha256(expected.encode("utf-8")).digest()
    )


def validate_user_id(uid: str, generated: bool = False) -> str | None:
    """問題があれば理由のキー（format / reserved）を返す。問題なければ None。
    generated=True はサーバーが採番した ID（db.new_member_id の m- ＋ 10文字）を確かめるとき。m- の形はサーバーの採番に
    取ってあるので、そのときだけ通す（人が選んだ ID としては従来どおり予約扱い）。旧形式の m+数字 はどちらでも予約。"""
    if not USER_ID_RE.match(uid):
        return "format"
    if uid in RESERVED_IDS or uid.startswith(("admin", "operator", "support", "system")):
        return "reserved"
    if INVITE_ID_RE.match(uid) and not (generated and GENERATED_ID_RE.fullmatch(uid)):
        return "reserved"
    return None


def add_contact_checked(store, owner: str, target, label) -> tuple[dict | None, str]:
    """MCP ツールと管理画面で共通の相互登録（レート制限 → 登録）。"""
    if not CONTACT_LIMITER.allow(owner):
        store.audit(owner, "contact_add_failed", None, reason="rate")
        return None, "rate"
    return store.add_contact(owner, "".join(str(target or "").split())[:40], str(label or ""))
