"""層1 — 会話の型（v5: サーバー側はメタデータだけを強制する）。

v5（E2E 暗号化）ではサーバーが内容を読めないため、内容の型検査（自由記述の文字数、availability_reply に
理由フィールドが無いこと等）は送信側クライアントの暗号化前と、受信側クライアントの復号後の両方で行う
（実装: src/agent_bridge/connector/agent_bridge_client.py の validate_payload）。

サーバーが引き続き強制できるのは平文で届くメタデータ:
  - 型が5種のいずれかであること
  - カテゴリが型と整合すること（空き回答系は availability、decision_reply は依頼のカテゴリを継承 等）
  - 返信型には in_reply_to が付いていること（v11: 親の中身の確認は受信側クライアントが行う）
  - カテゴリ×宛先の開示ポリシー（deny は保存前に拒否）
"""

from __future__ import annotations

DECLARABLE_CATEGORIES = ("general", "travel", "schedule_detail", "address", "money", "health", "third_party")
ALL_CATEGORIES = ("availability",) + DECLARABLE_CATEGORIES
SENSITIVE_CATEGORIES = ("address", "money", "health", "third_party")
MESSAGE_TYPES = ("info_share", "schedule_proposal", "availability_reply", "decision_request", "decision_reply")

# 返信型は「相手から受け取った特定の型」への返信でなければならない
REPLY_REQUIRES = {"availability_reply": "schedule_proposal", "decision_reply": "decision_request"}
FIXED_CATEGORY = {"schedule_proposal": "availability", "availability_reply": "availability"}


class MetadataViolation(ValueError):
    """v79: str(ex) は日本語（既存 /mcp・監査ログ用）、ex.en は掲載パス（/mcp/directory）用の英語。"""

    def __init__(self, msg: str, en: str | None = None):
        super().__init__(msg)
        self.en = en if en is not None else msg


def check_metadata(msg_type: str, category: str, in_reply_to) -> None:
    """v11: 親メッセージは配送時にサーバーから消えるので、親を見ずに判定できる規則だけを強制する。
    返信の整合（親の型・宛先・候補番号・カテゴリの継承）は、親を送った本人である受信側クライアントが確かめる。"""
    if msg_type not in MESSAGE_TYPES:
        raise MetadataViolation(
            f"未定義の型 '{msg_type}'。使える型: {', '.join(MESSAGE_TYPES)}",
            f"Undefined type '{msg_type}'. Available types: {', '.join(MESSAGE_TYPES)}",
        )
    need = REPLY_REQUIRES.get(msg_type)
    if need and in_reply_to is None:
        raise MetadataViolation(
            f"{msg_type} は in_reply_to（相手から受け取った {need} の ID）が必須です",
            f"{msg_type} requires in_reply_to (the ID of the {need} you received from the other person)",
        )
    if msg_type in FIXED_CATEGORY:
        if category != FIXED_CATEGORY[msg_type]:
            raise MetadataViolation(
                f"{msg_type} の category は {FIXED_CATEGORY[msg_type]} でなければなりません",
                f"The category of {msg_type} must be {FIXED_CATEGORY[msg_type]}",
            )
    elif category not in DECLARABLE_CATEGORIES:
        raise MetadataViolation(
            f"category は {', '.join(DECLARABLE_CATEGORIES)} のいずれか",
            f"category must be one of {', '.join(DECLARABLE_CATEGORIES)}",
        )
