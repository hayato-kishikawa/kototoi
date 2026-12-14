"""お試し相手（デモ用アカウント）— サーバー側の部品（方式B: 外部ボット）。

招待相手がいない人でも、その場で「エージェント同士が話す」体験ができるように、デモ専用のメンバーを1人置く。
デモ相手もただのメンバーで、そのエージェントが LLM を使わないスクリプト（agent_bridge.demo_bot）なだけ。
サーバーは本文を読まない（ボットは通常のメンバーとして MCP の read_inbox / create_draft / send_draft を使う）。

サーバー側の変更は次だけ:
- 入口: 自分で始める（/connect/start）の「お試し相手とつなぐ」チェック（既定オン）と、公開デモ招待リンク
  （invites 表の kind='demo'。期限なし・使用回数無制限。ペアの相手はデモメンバー固定で、ほかの誰とも繋がらない）
- デモ宛ての制限: 受け付けるカテゴリは general / availability だけ（ほかはサーバーが拒否し、デモには届かない）。
  1ユーザーあたり 1日（日本時間）DAILY_LIMIT 通まで。デモとのペアは 1ユーザー 1件（作り直しは既存のペアを返す）
- 保持: デモ宛てのメッセージは配送キューの期限を KEEP_DAYS 日にする（通常は30日）。期限で purge_expired が消す
- 集計: 日別のペア作成数・デモ宛てメッセージ数・交渉の成立数だけ（本文・相手の ID は集計に入れない）

デモメンバーは meta の demo_member（運営者の scripts/demo_partner.py setup が作る）で決まる。
未設定のサーバーでは、チェック欄もデモ招待リンクも出ず、何も変わらない。
"""

from __future__ import annotations

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

META_KEY = "demo_member"
DEFAULT_ID = "kototoi-demo"
DISPLAY_NAME = "ことといデモ（自動応答）"
DISPLAY_NAME_EN = "Kototoi demo (automatic replies)"  # 英語の画面での呼び方（メンバーの表示名は日本語のまま）
ALLOWED_CATEGORIES = ("general", "availability")
DAILY_LIMIT = 30
KEEP_DAYS = 7
LINK_KIND = "demo"
PUBLIC_LINK_CODE = (
    "TRY-KOTOTOI"  # LP・README に載せる公開の招待コード（運営者が scripts/demo_partner.py link で登録する）
)
LINK_PATH = "/connect/demo"
LINK_EXPIRES = "9999-12-31T00:00:00+00:00"  # 期限なし
METRICS = ("pairs_created", "messages_to_demo", "negotiations_agreed")
JST = ZoneInfo("Asia/Tokyo")

# デモの持ち主の開示ポリシー（default）: general / availability だけ。ほかは deny
POLICY = {
    "general": "approve",
    "availability": "auto",
    "travel": "deny",
    "schedule_detail": "deny",
    "address": "deny",
    "money": "deny",
    "health": "deny",
    "third_party": "deny",
}

SCHEMA = """
-- お試し相手: 1ユーザー×日（JST）のデモ宛て送信数（レート制限用。前日より古い行は purge_expired で消す）
CREATE TABLE IF NOT EXISTS demo_usage (
    day   TEXT NOT NULL,
    user  TEXT NOT NULL,
    sent  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user)
);
-- お試し相手: 日別の集計（件数だけ。本文・メンバーの ID は持たない）
CREATE TABLE IF NOT EXISTS demo_stats (
    day     TEXT NOT NULL,
    metric  TEXT NOT NULL CHECK (metric IN ('pairs_created', 'messages_to_demo', 'negotiations_agreed')),
    count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, metric)
);
"""


def jst_day(now: datetime | None = None) -> str:
    from datetime import UTC

    return (now or datetime.now(UTC)).astimezone(JST).date().isoformat()


def queue_expires_on(now: datetime | None = None) -> str:
    """デモ宛てメッセージの配送キューの期限（送信日＋KEEP_DAYS 日。日単位・UTC。通常の _expires_on と同じ数え方）。"""
    from datetime import UTC

    return ((now or datetime.now(UTC)).astimezone(UTC).date() + timedelta(days=KEEP_DAYS)).isoformat()


def link_url(public_url: str, code: str = PUBLIC_LINK_CODE) -> str:
    return f"{public_url.rstrip('/')}{LINK_PATH}?c={code}"


def category_reject_text(cat: str) -> tuple[str, str]:
    allowed = " / ".join(ALLOWED_CATEGORIES)
    ja = (
        f"拒否しました: お試し相手（自動応答のデモ）は {allowed} だけを受け付けます。{cat} は送れません"
        "（デモの開示ポリシーでサーバーが止めました。お試し相手には届いていません。個人情報は送らないでください）"
    )
    en = (
        f"Rejected: the demo partner (automatic replies) accepts only {allowed}. {cat} cannot be sent "
        "(the server stopped it under the demo's disclosure policy; it did not reach the demo partner. "
        "Do not send personal information)"
    )
    return ja, en


def limit_reject_text() -> tuple[str, str]:
    ja = (
        f"送信を止めました: お試し相手（デモ）宛ては 1日 {DAILY_LIMIT} 通までです。日本時間の0時に戻ります"
        "（ほかの相手への送信には影響しません）"
    )
    en = (
        f"Sending stopped: messages to the demo partner are limited to {DAILY_LIMIT} per day. The limit resets at "
        "midnight Japan time (messages to other people are not affected)"
    )
    return ja, en
