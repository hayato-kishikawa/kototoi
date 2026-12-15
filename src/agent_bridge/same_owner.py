"""自分のアカウント同士の紐付け（same-owner link・Spec 1.3.0）。

同じ持ち主の2つ以上のメンバーアカウント（例: Muse の席と claude.ai の席、家と職場のエージェント）を
「持ち主グループ」として紐付ける。同じグループのアカウントのあいだでは:

- 開示ポリシー: 全カテゴリ素通し（相手は自分なので、開示先は自分）。保存してあるポリシーは書き換えず、上から重ねるだけ
  （解除すると、紐付け前のポリシーがそのまま効く）。
- 送信承認: エージェントは下書きを持ち主に見せずにそのまま送ってよい（エージェントの振る舞いの規定。確認コードの2段階はそのまま）。
- 自律調整: 相手×目的の自律設定を mandate 済みとして扱う（同じく上から重ねるだけ）。
- レート制限: 同じグループ内の交渉は、通常の上限の SAME_OWNER_RATE_FACTOR 倍（グループ外の枠とは別に数える）。

素通しにしないもの: 型付きメッセージ・受信側の命令分離（届いた本文は外部データ）・監査ログ・送信取り消し・ブロック／解除。

成立には両側の確認が必須: A が link_own_account で短命コード（10分・1回限り）を発行し、B が confirm_own_account に
そのコードを渡して初めて成立する。片側だけでは何も変わらない。解除（unlink_own_account）はどちら側からでも即時。
紐付け・解除は、関係するすべてのアカウントに通知（whoami の own_accounts.notices）し、監査ログに残す。
お試し相手（デモ）は紐付けできない。
"""

from __future__ import annotations

import secrets

from .request_page import RateLimiter

LINK_CODE_TTL = 600  # 紐付けコードの有効時間（秒）＝10分
LINK_CODE_PREFIX = "OWN"
_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"  # 紛らわしい 0/O/1/I/L を除く（確認コードと同じ）
LINK_CODE_LEN = 12  # 31^12 ≒ 7.9e17 通り
SAME_OWNER_RATE_FACTOR = 10  # 同じ持ち主グループ内のレート制限は通常の10倍
NOTICE_KEEP_DAYS = 30  # 紐付け・解除の通知の保持（監査ログと同じ30日）
MAX_GROUP_SIZE = 20  # 1つの持ち主グループに入れられるアカウントの数（誤用・乗っ取り時の被害の上限）

# 総当たり対策（既存のレート制限の仕組み request_page.RateLimiter に乗せる。メモリ上だけで持ち、保存しない）
ISSUE_LIMITER = RateLimiter(10, 3600)  # コードの発行: 1アカウント1時間10回
CONFIRM_LIMITER = RateLimiter(10, 3600)  # コードの入力: 1アカウント1時間10回（成功・失敗を問わない）


def new_link_code() -> str:
    c = "".join(secrets.choice(_ALPHABET) for _ in range(LINK_CODE_LEN))
    return f"{LINK_CODE_PREFIX}-{c[:4]}-{c[4:8]}-{c[8:]}"


def normalize_code(code) -> str:
    """入力のゆれ（小文字・空白・ハイフンの有無）を吸収して正規の形にする。形が合わなければ空文字。"""
    s = "".join(ch for ch in str(code or "").upper() if ch.isalnum())
    s = s.removeprefix(LINK_CODE_PREFIX)
    if len(s) != LINK_CODE_LEN or any(ch not in _ALPHABET for ch in s):
        return ""
    return f"{LINK_CODE_PREFIX}-{s[:4]}-{s[4:8]}-{s[8:]}"


# confirm_own_account の失敗理由（db.confirm_own_link の reason）→ 文言
CONFIRM_ERRORS = {
    "invalid": "紐付けコードが違います（コードを確かめてください。発行したアカウントの link_own_account が返したコードをそのまま渡します）",
    "expired": "紐付けコードの有効期限（10分）が切れています。もう一方のアカウントで link_own_account をやり直してください",
    "used": "この紐付けコードはすでに使われています（コードは1回限り）。もう一方のアカウントで link_own_account をやり直してください",
    "self": "自分自身が発行したコードです。紐付けは、コードを発行したのとは別のアカウントで確認します",
    "demo": "お試し相手（ことといデモ）は紐付けできません",
    "unavailable": "コードを発行したアカウントが使えなくなっています（無効化・削除）",
    "already": "このアカウントは、コードを発行したアカウントとすでに紐付いています",
    "group_full": f"1つの持ち主グループに紐付けられるアカウントは{MAX_GROUP_SIZE}個までです",
    "rate": "紐付けコードの入力が多すぎます。1時間ほど待ってから試してください",
}
