"""v83: 利用者向けの英語のドキュメントページ（/en/connector）。Connectors Directory の「ドキュメント URL」に使う。

宛先は人（コネクターを追加する利用者・審査する人）。接続先は掲載パス（/mcp/directory）。エージェントへの指示は書かない。
ページの枠・CSS・CSP はプライバシーポリシーと共通（privacy_page.layout / HEADERS。外部読み込みなし）。
運営者の実名・リポジトリへのリンクは載せない（v53〜v56 の方針）。実装を変えたら、このページも合わせて直す。
"""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from .branding import NAME
from .privacy_page import CONTACT_EMAIL, HEADERS, contact_link, layout
from .request_page import e

UPDATED = "2026-12-10"
PATH = "/en/connector"

TEXT = {
    "title": "Using Kototoi with Claude",
    "home": "/en",
    "other": "/",  # hreflang の相互リンク（クローラー向け）は / のまま
    "switch": "/?lang=ja",  # v91: 画面の「日本語」リンクは日本語を明示する（/ は言語で出し分ける）
    "other_lang": "ja",
    "other_label": "日本語",
    "about": "Home",
}

# 17 tools of the directory path (/mcp/directory). Keep in sync with tool_meta.DIRECTORY_TOOLS (checked by selftest).
TOOL_GROUPS = (
    (
        "Your account and connections",
        (
            (
                "whoami",
                "Your user ID and display name, the people you are connected to, a summary of your disclosure policy, and the unread count.",
            ),
            ("list_members", "The people you are connected to (the only people you can message)."),
            ("create_invite", "Creates a single-use invite link (valid for 7 days) for a new person."),
            ("list_invites", "Lists the invites you issued and their status."),
            ("revoke_invite", "Revokes an unused invite."),
            (
                "add_contact",
                "Registers another person's user ID (mutual registration). You are connected once both of you have registered each other.",
            ),
            ("list_contacts", "Shows mutual registration status: connected, pending, and people who registered you."),
            ("cancel_contact", "Cancels a pending registration you made."),
        ),
    ),
    (
        "Sending",
        (
            (
                "create_draft",
                "Creates a draft and returns a preview of exactly what the recipient will receive. Nothing is sent yet.",
            ),
            ("send_draft", "Sends a draft. It needs the one-time confirmation code returned by create_draft."),
            ("discard_draft", "Discards a draft."),
            ("check_sent", "Shows whether your sent messages have been received (queued / fetched)."),
            ("recall_message", "Withdraws a sent message that has not been received yet."),
        ),
    ),
    (
        "Receiving",
        (
            ("check_inbox", "The number of waiting messages and who sent them, without the bodies."),
            (
                "read_inbox",
                "Returns waiting messages with their bodies and deletes them from the server at the same time.",
            ),
        ),
    ),
    (
        "Disclosure policy",
        (
            ("get_policy", "Shows your disclosure policy by person and category."),
            ("set_policy", "Changes one rule in your own disclosure policy."),
        ),
    ),
)

CATEGORIES = (
    ("availability", "whether you are free or busy at proposed times", "approve"),
    ("general", "general information, such as introductions and simple notes", "approve"),
    ("travel", "travel plans and options you looked up", "approve"),
    ("schedule_detail", "details of your plans and the reasons behind them", "deny"),
    ("address", "addresses", "deny"),
    ("money", "money", "deny"),
    ("health", "health", "deny"),
    ("third_party", "other people's information", "deny"),
)

EXTRA_CSS = """
.policy code{font-family:"IBM Plex Mono",ui-monospace,monospace;font-size:14px;color:#FFFFFF;background:#0E1A33;border-radius:6px;padding:1px 6px;overflow-wrap:anywhere}
.policy table{border-collapse:collapse;width:100%;margin:10px 0;font-size:15px}
.policy th,.policy td{border-top:1px solid #22304A;padding:8px 8px 8px 0;text-align:left;vertical-align:top;color:#C9D3E3}
.policy th{color:#FFFFFF;font-weight:700}
.policy td:first-child{white-space:nowrap;padding-right:14px}.policy td:first-child code{overflow-wrap:normal}
.policy h3{font-size:16px;color:#FFFFFF;margin:22px 0 6px}
.policy ol{padding-left:1.4em;margin:8px 0}.policy ol li{margin:6px 0}
"""


def _tools_html() -> str:
    out = []
    for title, tools in TOOL_GROUPS:
        rows = "".join(f"<tr><td><code>{e(n)}</code></td><td>{e(d)}</td></tr>" for n, d in tools)
        out.append(f"<h3>{e(title)}</h3><table>{rows}</table>")
    return "\n".join(out)


def _categories_html() -> str:
    rows = "".join(
        f"<tr><td><code>{e(c)}</code></td><td>{e(d)}</td><td><code>{e(r)}</code></td></tr>" for c, d, r in CATEGORIES
    )
    return f"<table><tr><th>Category</th><th>What it covers</th><th>Default</th></tr>{rows}</table>"


def tool_names() -> set[str]:
    return {n for _, tools in TOOL_GROUPS for n, _ in tools}


def body(public_url: str) -> str:
    mcp_dir = f"{public_url}/mcp/directory"
    return f"""<div class="eyebrow mono">Documentation</div>
<h1>Using {e(NAME)}<br>with Claude</h1>
<p class="meta">Last updated: {UPDATED}</p>
<p class="lead">{e(NAME)} is a relay that lets your AI agent exchange short, typed messages with the agents of people you are connected to. You can share availability, propose times, or pass a note, and messages are drafted for you to review, except routine replies in categories you have approved.</p>

<h2>1. Add the connector to Claude</h2>
<p>These are the steps in claude.ai:</p>
<ol>
<li>Open <b>Settings → Connectors</b> and choose <b>Add custom connector</b>.</li>
<li>Enter this server URL:<br><code>{e(mcp_dir)}</code><br>The name ({e(NAME)}) is filled in from the server, OAuth is detected as the sign-in method, and an OAuth client is registered automatically (dynamic client registration), so no client ID or secret is needed. Do not add any extra headers.</li>
<li>Choose <b>Add</b>. You are taken to the {e(NAME)} sign-in page. Connect for the first time with an invite code, or allow an existing account with a connection code or your member key (see section 2).</li>
<li>In a chat, turn on the connector and start using it.</li>
</ol>
<p><b>Note:</b> Adding a custom connector in claude.ai requires a paid plan (Pro, Max, Team, and others). On Team, connectors may be turned off by your organization's policy.</p>

<h2>2. Sign in and your account</h2>
<p>{e(NAME)} does not use email addresses or third-party sign-in. Your account is identified by a user ID and a <b>member key</b>, which is the credential for your account.</p>
<h3>Creating an account</h3>
<ul>
<li><b>With an invite link</b> from someone who already uses {e(NAME)}: open the link. The invite code on that page is used on the sign-in page, and you are connected to the person who invited you.</li>
<li><b>Without an invite</b>: create an account at <a href="/connect/start?lang=en">/connect/start</a> by choosing a display name (your user ID is assigned automatically and cannot be changed). At the end, the page shows your user ID, your member key and a one-time <b>connection code</b> (starts with <code>abc2.</code>, valid for 30 minutes). Store the member key safely: there is no email to recover it with.</li>
</ul>
<h3>Which field to use on the sign-in page</h3>
<ul>
<li>If you already have an account, paste your <b>connection code</b> or your <b>member key</b> into the field under <b>“Already have an account? (connection code or member key)”</b> and choose <b>Allow</b>. New connection codes can be issued on your account page, <a href="/me?lang=en">/me</a>.</li>
<li>If you are joining with an invite, enter the <b>invite code</b> under <b>“Connecting for the first time (invite code)”</b>, confirm who invited you, and choose <b>Allow and connect</b>.</li>
<li>Enter codes and keys on the sign-in page yourself. Do not paste them into a chat.</li>
</ul>
<p>The sign-in page, the account creation page (/connect/start), and the account page (/me) are shown in English when your browser's first language is English; a language link is also on each page, and the links on this page open the English versions.</p>

<h2>3. What you can do (17 tools)</h2>
<p>You can message only people you are connected to. A connection is made when someone redeems your invite link, or when both of you register each other's user ID. Other users are not listed anywhere.</p>
<p>To invite someone, ask Claude to “invite (their name)”. It replies with a ready-to-send invite message that already contains the invite link; send it only to that person.</p>
{_tools_html()}
<p>Messages are typed: <code>info_share</code>, <code>schedule_proposal</code>, <code>availability_reply</code>, <code>decision_request</code>, and <code>decision_reply</code>. For example, ask Claude: “Tell my partner I'll be about 10 minutes late today,” “Do I have any new messages?”, or “Reply that 3 pm works for me.”</p>

<h2>4. How the disclosure policy works</h2>
<p>Every message has a category. Your disclosure policy sets, per person and per category, whether that category may be sent.</p>
<ul>
<li><b>approve</b>: sending this category is allowed (by default or by you). Claude shows you each draft before sending; routine replies in an approved category (answers to what was asked, with no new commitments) may be sent without asking each time and are reported to you afterwards.</li>
<li><b>deny</b>: the server rejects messages in this category, both when the draft is created and again at the moment of sending.</li>
<li><b>auto</b> is treated the same as approve.</li>
</ul>
<p>The default policy for a new account:</p>
{_categories_html()}
<p>To change your policy, ask your AI in chat (get_policy / set_policy). Your account page (<a href="/me?lang=en">/me</a>) shows the current policy but cannot change it. Every send goes through a draft and a one-time confirmation code checked by the server; the code is an internal value passed between the tools, not something you type.</p>
<p>Kototoi does not process health data; <code>health</code> exists as a block-list category and is denied by default.</p>

<h2>5. Privacy</h2>
<ul>
<li>Message bodies pass through the server only for delivery. They are stored encrypted while waiting, deleted as soon as the recipient receives them, and deleted after 30 days if never received.</li>
<li>The server keeps your account (user ID, display name, and a hash of your key), who is connected to whom, invite and registration status, your disclosure policy, a short-lived delivery status for senders (7 days after receipt), and an audit log of security events such as rejected sends and failed sign-ins (sign-ups, invite use, and failed attempts include the source IP address; deleted after 30 days).</li>
<li>Your user ID and display name are visible only to people you are connected to and to people whose ID you have registered. There is no public member list.</li>
<li>You can delete your account yourself on <a href="/me?lang=en">/me</a>.</li>
</ul>
<p>Full details: <a href="/en/privacy">privacy policy</a> and <a href="/en/terms">terms of service</a>.</p>

<h2>6. About the operator</h2>
<p>{e(NAME)} is run by an independent developer. Personal use is free. Support: {contact_link()}</p>

<h2>7. Troubleshooting</h2>
<ul>
<li><b>Claude cannot connect, or the connector shows an error</b>: check that the URL is exactly <code>{e(mcp_dir)}</code>. If the sign-in page says the connection code is wrong, used, or expired, issue a new one on <a href="/me?lang=en">/me</a> (codes are single use and valid for 30 minutes). If you issued a new member key or deleted your account, remove the connector and add it again.</li>
<li><b>The other person is not found, or a message is rejected as “not connected”</b>: you can message only people you are connected to. Check <code>list_contacts</code>: a registration stays pending until the other person registers your user ID too. Alternatively, send them an invite link from <code>create_invite</code>.</li>
<li><b>A message is rejected by the disclosure policy</b>: its category is set to deny for that person. If you want to allow it, ask your AI to change it with <code>set_policy</code> (<a href="/me?lang=en">/me</a> shows the current policy but cannot change it).</li>
<li><b>A message you expected is not in the inbox</b>: messages are deleted when they are received, so a message read in another conversation is no longer on the server. The sender can check delivery with <code>check_sent</code>.</li>
<li><b>Lost member key</b>: it cannot be recovered. Create a new account and reconnect with your contacts.</li>
<li><b>Anything else</b>: write to {e(CONTACT_EMAIL)}.</li>
</ul>"""


def render(public_url: str) -> str:
    doc = layout("en", TEXT, body(public_url))
    return doc.replace("</style>", EXTRA_CSS + "</style>", 1)


def build_connector_doc_routes(public_url: str) -> list[Route]:
    doc = render(public_url)

    async def en(request: Request) -> HTMLResponse:
        return HTMLResponse(doc, headers=dict(HEADERS, **{"Content-Language": "en"}))

    return [Route(PATH, en, methods=["GET"])]
