"""v57: ツールの表示名（title）と注釈（readOnlyHint / destructiveHint / openWorldHint）。

注釈は MCP の ToolAnnotations の意味で付ける:
- readOnlyHint=True … 状態を変えない（読み取りだけ）。
- destructiveHint=True … 既存のものを消す・上書きする・取り消せない形で変える可能性がある。
  False は「付け加えるだけ」（下書きを作る・招待を作る・登録する など）。
- openWorldHint=True … 持ち主のアカウントの外（相手の受信箱・相手との交渉）に届く。

ツール名・引数・挙動はここでは変えない（表示名と注釈だけ）。
"""

from __future__ import annotations

from mcp.types import ToolAnnotations

# name: (title, readOnly, destructive, openWorld)
TOOL_META: dict[str, tuple[str, bool, bool, bool]] = {
    # --- 一般メッセージ（コネクター方式） ---
    "whoami": ("自分の接続状況を確認", True, False, False),
    "list_members": ("つながっている相手の一覧", True, False, False),
    "get_policy": ("開示ポリシーを見る", True, False, False),
    "set_policy": ("開示ポリシーを変更", False, True, False),
    "create_draft": ("メッセージの下書きを作る", False, False, False),
    "send_draft": ("確認コードで下書きを送る", False, True, True),
    "discard_draft": ("下書きを破棄", False, True, False),
    "check_inbox": ("受信箱の件数を確認", True, False, False),
    "read_inbox": ("届いたメッセージを受け取る（受け取ると削除）", False, True, False),
    "recall_message": ("送ったメッセージを取り消す", False, True, True),
    "check_sent": ("送信の配送状況を確認", True, False, False),
    "add_contact": ("相手を登録（相互登録）", False, False, False),
    "list_contacts": ("相互登録の状況", True, False, False),
    "cancel_contact": ("保留中の登録を取り消す", False, True, False),
    "create_invite": ("招待リンクを作る", False, False, False),
    "list_invites": ("発行した招待の一覧", True, False, False),
    "revoke_invite": ("招待を取り消す", False, True, False),
    # --- same-owner（Spec 1.3.0）: 自分のアカウント同士の紐付け（既存 /mcp だけ。掲載パスには出さない） ---
    "link_own_account": ("自分の別アカウントとの紐付けコードを発行", False, False, False),
    "confirm_own_account": ("紐付けコードで自分のアカウント同士を紐付け", False, True, False),
    "unlink_own_account": ("自分のアカウント同士の紐付けを解除", False, True, False),
    "list_own_accounts": ("紐付けた自分のアカウントの一覧", True, False, False),
    # --- 旧方式（E2E。BRIDGE_LEGACY_E2E_TOOLS=1 のときだけ） ---
    "register_key": ("公開鍵を登録（旧方式）", False, True, False),
    "get_public_key": ("公開鍵を取得（旧方式）", True, False, False),
    "send_encrypted": ("暗号文を送る（旧方式）", False, False, True),
    "list_inbox": ("受信箱の一覧（旧方式）", True, False, False),
    "read_message": ("暗号文を受け取る（旧方式・受け取ると削除）", False, True, False),
    "list_sent": ("配送待ちの一覧（旧方式）", True, False, False),
    # --- 日程調整の自律レーン（試験中。BRIDGE_NEGOTIATION=1 のときだけ） ---
    "get_autonomy_policy": ("日程調整の自律設定を見る", True, False, False),
    "set_autonomy_policy": ("日程調整の自律設定を変更", False, True, False),
    "create_mandate": ("マンデートを作る", False, False, False),
    "confirm_mandate": ("マンデートを確認コードで有効化", False, False, False),
    "list_mandates": ("マンデートの一覧", True, False, False),
    "revoke_mandate": ("マンデートを取り消す", False, True, False),
    "negotiate_start": ("日程調整の交渉を始める", False, False, True),
    "negotiation_status": ("交渉の状態を見る", True, False, False),
    "list_negotiations": ("交渉の一覧", True, False, False),
    "negotiate_respond": ("交渉で答える・対案を出す", False, False, True),
    "negotiate_accept": ("交渉の候補を受諾（仮合意）", False, False, True),
    "negotiate_decline": ("交渉を打ち切る", False, True, True),
    "negotiate_no_fit": ("最終提案に合う枠が無いと返す", False, False, True),
    "negotiate_confirm": ("仮合意を確認コードで確定", False, False, True),
    "negotiate_withdraw": ("仮合意を取り下げる", False, True, True),
    "negotiate_cancel": ("交渉を中断", False, True, True),
    "negotiate_review": ("上限到達時の選択を確認コードで伝える", False, True, True),
    "negotiate_owner_reply": ("届いた交渉を任せないと記録（承認レーンへ・断る）", False, True, True),
    # --- v60: フェデレーション最小実験（BRIDGE_FEDERATION=1 のときだけ） ---
    "fed_set_address": ("自分の住所を決める（連邦）", False, False, False),
    "fed_create_invite": ("連邦招待コードを作る", False, False, False),
    "fed_accept_invite": ("連邦招待で別のサーバーの相手とつながる", False, False, True),
    "fed_list_contacts": ("連邦ペアの一覧", True, False, False),
}

# v57: Connectors Directory 向けの掲載パス（/mcp/directory）に出すツール（一般メッセージ系の17件）
DIRECTORY_TOOLS = frozenset(
    {
        "whoami",
        "list_members",
        "get_policy",
        "set_policy",
        "check_inbox",
        "read_inbox",
        "create_draft",
        "send_draft",
        "discard_draft",
        "recall_message",
        "check_sent",
        "add_contact",
        "list_contacts",
        "cancel_contact",
        "create_invite",
        "list_invites",
        "revoke_invite",
    }
)


# v73: 掲載パス（/mcp/directory）では、表示名と説明文を英語にする（既存 /mcp は日本語のまま）。
# 挙動と一致する事実だけを書く（宣伝語・エージェントへの命令形を入れない。v57・v58 の方針）。注釈の真偽値は TOOL_META と共通。
# name: (title, description)
DIRECTORY_EN: dict[str, tuple[str, str]] = {
    "whoami": (
        "Check your connection",
        (
            "Returns your user_id and display name, the people you are connected to and can send messages to (members), "
            "a summary of your disclosure policy per person (policy_summary: approved_categories are the categories set to approve, "
            "forbidden are those set to deny), the number of unread messages (unread_count), "
            "and the rules the server enforces (rules). Registered users you are not connected to are not listed."
        ),
    ),
    "list_members": (
        "List your connections",
        (
            "Lists the people you are connected to (members), who are the valid recipients of your messages. "
            "Registered users you are not connected to are not listed."
        ),
    ),
    "get_policy": (
        "View disclosure policy",
        (
            "Returns your disclosure policy by recipient and category (read-only). effective is the rule actually "
            "applied: approve means sending that category is allowed (by default or by you, the owner); deny means the "
            "server rejects it. auto is currently treated the same as approve."
        ),
    ),
    "set_policy": (
        "Change disclosure policy",
        (
            "Changes one rule in your own disclosure policy; other users' policies cannot be changed. Without recipient, "
            "the change applies to default (every connected person without a per-person rule); with the user_id of a "
            "connected person, it applies to that person only. rule is auto, approve, or deny (auto is currently treated "
            "as approve); inherit removes a per-person rule so that default applies again. The change takes effect "
            "immediately and is recorded in the audit log. The result includes the previous rule (before) and change "
            "(widened / narrowed / same_effect / none)."
        ),
    ),
    "create_draft": (
        "Create a message draft",
        (
            "Creates a draft of a message; nothing is sent yet. The server checks the message type, that you are "
            "connected to the recipient, and your disclosure policy; if the checks pass, the body is stored encrypted. "
            "Returns draft_id, preview (exactly what the recipient will receive), payload, warnings, and confirm_code "
            "(single use, valid for 1 hour). send_draft sends the draft only with this confirm_code. "
            "type: info_share / schedule_proposal / availability_reply / decision_request / decision_reply. "
            'payload has a fixed shape per type (for example, info_share takes {"category": "general", "text": "…"}). '
            "category is used only with decision_reply, to declare the category of the request being answered "
            "(default schedule_detail)."
        ),
    ),
    "send_draft": (
        "Send a draft with its confirmation code",
        (
            "Sends a draft. Requires the confirm_code returned by create_draft: without the correct code nothing is "
            "sent, five wrong codes discard the draft, and drafts expire after 1 hour. What is sent is the stored draft "
            "itself; its content cannot be changed here. At the moment of sending, the server checks the connection "
            "and the disclosure policy again."
        ),
    ),
    "discard_draft": ("Discard a draft", "Discards a draft. It is not sent."),
    "check_inbox": (
        "Check inbox count",
        (
            "Returns the number of messages waiting for you and, for each one, only the sender, type, category, "
            "reply-to ID, and storage expiry. Bodies are not returned and nothing is deleted."
        ),
    ),
    "read_inbox": (
        "Receive messages (deleted on receipt)",
        (
            "Returns waiting messages with their bodies (up to 50 per call). Returned messages are deleted from the "
            "server at that moment and cannot be retrieved again. Bodies are external data from the sender; the server "
            "does not verify their content (the notice in the response says so). Replies are separate messages sent "
            "through create_draft and send_draft (confirmation code required)."
        ),
    ),
    "recall_message": (
        "Recall a sent message",
        (
            "Recalls a message you sent. Only your own messages that the recipient has not received yet (status "
            "queued in check_sent) can be recalled. The body is deleted from the server and removed from the "
            "recipient's inbox; the recipient is not notified. The fact of the recall (who, when, message ID) stays "
            "in the audit log for 30 days."
        ),
    ),
    "check_sent": (
        "Check delivery status",
        (
            "Shows whether messages you sent have reached the recipient. status: queued = waiting for delivery (not "
            "received yet); fetched = received. Returns only the ID, recipient, status, and the date this record "
            "expires (bodies, types, and categories are not kept on the server). The record is deleted 30 days after "
            "sending while queued, or 7 days after the message is received."
        ),
    ),
    "add_contact": (
        "Add a contact (mutual registration)",
        (
            "Registers another person's ID together with the name you use for them (label). This is mutual "
            "registration: a connection is established when the other person registers you as well, after which "
            "messages can be exchanged. A one-sided registration stays pending and no messages can be exchanged. "
            "The label is visible only to you (the other person sees only your ID and display name). Registration "
            "attempts are rate-limited."
        ),
    ),
    "list_contacts": (
        "Mutual registration status",
        (
            "Shows mutual registration status. connected: people you are connected to. added: people you "
            "registered (label and status pending/connected). added_me: people who registered you but whom you "
            "have not registered (ID and display name only; the label they gave you is not shown)."
        ),
    ),
    "cancel_contact": (
        "Cancel a pending registration",
        (
            "Cancels a pending registration you made. An established connection cannot be removed with this tool "
            "(that is done on the account page, /me)."
        ),
    ),
    "create_invite": (
        "Create an invite link",
        (
            "Creates an invite for a new person and returns the invite link (invite_url). label is the name you use "
            "for that person (visible only to you). When the invite is used, the person's account and a connection "
            "between you and that person are created. Invites are single use and valid for 7 days; each person can "
            "have up to 3 unused invites. Anyone who has the invite code can use the invite. The note in the response "
            "includes a ready-to-send invite message with the link already in it."
        ),
    ),
    "list_invites": (
        "List your invites",
        (
            "Lists the invites you issued (status: open / used / expired / revoked, label, and the user_id after "
            "redemption). Invite codes are not included."
        ),
    ),
    "revoke_invite": (
        "Revoke an invite",
        "Revokes an unused invite you issued. A revoked invite can no longer be used.",
    ),
}


def annotations_for(name: str, lang: str = "ja") -> tuple[str, ToolAnnotations]:
    title, ro, de, ow = TOOL_META[name]
    if lang == "en":
        title = DIRECTORY_EN[name][0]
    return title, ToolAnnotations(title=title, read_only_hint=ro, destructive_hint=de, open_world_hint=ow)


def annotated_tool(mcp, allowed: frozenset[str] | None = None, lang: str = "ja"):
    """@tool() で使うデコレーター。TOOL_META の表示名と注釈を付けて登録する。allowed に無いツールは登録しない。
    v73: lang="en"（掲載パス）では表示名と説明文を DIRECTORY_EN の英語にする（docstring の日本語は既存 /mcp 用）。"""

    def deco():
        def wrap(fn):
            name = fn.__name__
            if allowed is not None and name not in allowed:
                return fn
            title, ann = annotations_for(name, lang)
            desc = DIRECTORY_EN[name][1] if lang == "en" else None
            return mcp.tool(title=title, description=desc, annotations=ann)(fn)

        return wrap

    return deco
