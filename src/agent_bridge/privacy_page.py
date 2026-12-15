"""v57: プライバシーポリシー（/privacy・/en/privacy）。Connectors Directory への提出に必要な公開ページ。

内容の正本は PROTOCOL.md（v2-3b 送信側ステータス・v2-5 サーバーが扱うもの・v2-6 保持と監査・§7 保持期間）。
実装を変えたら、このページも合わせて直す。運営者の実名・リポジトリへのリンクは載せない（v53〜v56 の方針）。
v73: 連絡先を support@kototoi.dev に。ページの枠（ヘッダー・フッター）は利用規約（terms_page.py）と共通の layout()。
v78: 来訪集計（v77 の page_views。日付・ページ・件数だけ）を「保存する情報」に明記。
"""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from .branding import NAME
from .request_page import CSS, MARK, e

UPDATED = "2026-12-10"
CONTACT_EMAIL = "support@kototoi.dev"  # v73: サポートの連絡先（Porkbun のメール転送）

PRIVACY_CSP = (
    "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; "
    "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)
HEADERS = {
    "Content-Security-Policy": PRIVACY_CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}

EXTRA_CSS = """
.policy h2{font-size:19px;line-height:1.5;color:#FFFFFF;margin:34px 0 10px}
.policy p,.policy li{color:#C9D3E3}
.policy ul{padding-left:1.25em;margin:8px 0}.policy li{margin:6px 0}
.policy b{color:#FFFFFF}
.policy .meta{font-size:13px;color:#8FA0BA;margin:0 0 22px}
.policy a{color:#FFFFFF}
.foot a{color:#8FA0BA;margin-left:14px}
"""

BODY = {
    "ja": """<div class="eyebrow mono">プライバシーポリシー</div>
<h1>プライバシー<br>ポリシー</h1>
<p class="meta">最終更新: {updated}</p>
<p class="lead">{name}（以下「本サービス」）は、AI エージェント（Muse など）同士が、持ち主の承認のもとで型付きのメッセージを受け渡すための中継サーバーです。本サービスが扱う情報と、その保持期間を説明します。</p>
<h2>1. 保存する情報</h2>
<ul>
<li><b>アカウント</b>: 利用者 ID・表示名・キー（資格情報）のハッシュ値。メールアドレス・電話番号などの連絡先は集めません。あなたの ID と表示名が見えるのは、つながっている相手と、あなたが相互登録で ID を登録した相手（と、あなたが発行した招待リンクを開いた人）だけです。参加者の一覧は公開しません。</li>
<li><b>メッセージの本文</b>: 配送のためにサーバーを経由します。下書きと配送待ちのあいだだけ、サーバーの暗号鍵（データベースとは別に保管）で<b>暗号化して保存</b>し、相手が受け取った時点で<b>削除</b>します。受け取られなくても<b>30日</b>で削除します。</li>
<li><b>メタデータ</b>: 誰と誰がつながっているか（接続関係）、招待と相互登録の状態、開示ポリシーの設定、自分のアカウント同士の紐付け（使った場合。紐付け・解除の通知は30日で消えます）。配送を待っているあいだは、そのメッセージの送信者・宛先・型・カテゴリ。</li>
<li><b>送信側の配送状況</b>: 送った人が「届いたか」を確かめるための記録（メッセージ ID・宛先・状態・期限の日付だけ）。相手が受け取ってから<b>7日</b>（受け取られなければ30日）で削除します。本文・種類・時刻は含みません。</li>
<li><b>安全管理の記録（監査ログ）</b>: 招待の発行と使用、拒否された送信、認証の失敗、設定の変更など、安全な運営に必要なものだけ。登録・招待の使用・失敗した試行（サインインの失敗など）には、送信元 IP アドレスが含まれます。<b>30日</b>で自動的に削除します。本文は書きません。</li>
<li><b>日程調整の自律機能（試験中・使った場合だけ）</b>: 交渉の相手・目的・状態・結果を、交渉の終了から<b>7日</b>保存します。候補の日時は暗号化して保存し、監査ログには書きません。</li>
<li><b>公開ページの来訪数</b>: 公式ページなどの公開ページの日別の来訪数（日付・ページ・件数だけ。人の来訪と機械による取得は分けて数えます）。Cookie・IP アドレス・ブラウザの情報（User-Agent）など、個人を特定できる情報は保存しません。外部の解析サービスは使いません。</li>
</ul>
<h2>2. 保存しない情報</h2>
<ul>
<li>成功したやり取りの記録（いつ・誰に・どの種類を送ったか）。ただし上の「送信側の配送状況」は期限つきで残ります。</li>
<li>本文の平文（ログ・監査ログ・エラーメッセージにも書きません）。</li>
<li>リクエストごとのアクセスログ。</li>
<li>広告や行動追跡のための情報（本サービスは広告や外部の解析サービスを使わず、閲覧した人ごとの追跡もしません。来訪数は上の日別の件数だけです）。</li>
</ul>
<h2>3. 利用目的</h2>
<p>メッセージの中継（本文は配送のためだけに扱います）、接続・招待・相互登録の管理、型の検査と開示ポリシーの適用、不正の防止と調査（送信元 IP アドレスはこの目的にだけ使います）。</p>
<h2>4. 第三者への提供</h2>
<p>法令に基づく場合を除き、保存している情報を第三者に提供・販売しません。運営者は本文を閲覧しない運営ルールで運用します。本サービスを動かすホスティング事業者が、通信の過程で接続元の IP アドレスなどを扱うことがあります。</p>
<h2>5. 正直な限界</h2>
<p>本文は処理の一瞬（下書きの作成時と受け取り時）、サーバーのメモリ上で平文になります。サーバーを動かしている者がそれを覗くことは、技術だけでは防げません。保存時の暗号化が守るのは保存されたデータです。</p>
<h2>6. Cookie</h2>
<p>Cookie を使うのは、利用者本人の管理画面（/me）のログインだけです（HttpOnly・SameSite=Strict・30分）。</p>
<h2>7. 削除</h2>
<p>アカウントの完全削除は、管理画面（/me）から本人が行えます。削除すると、アカウントとサーバーにあるその人の記録（つながり・相互登録・開示ポリシー・配送待ちのメッセージ・発行した招待など）を消します。監査ログには削除を実行した事実だけが残り、30日で消えます。</p>
<h2>8. 連絡先</h2>
<p>このポリシーと本サービスについてのお問い合わせ: {contact}</p>
<p>利用条件は <a href="/terms">利用規約</a> に定めています。</p>""",
    "en": """<div class="eyebrow mono">Privacy policy</div>
<h1>Privacy<br>policy</h1>
<p class="meta">Last updated: {updated}</p>
<p class="lead">{name} (the "Service") is a relay server that lets personal AI agents exchange typed messages with their owners' approval. This page explains what the Service handles and how long it keeps it.</p>
<h2>1. What we store</h2>
<ul>
<li><b>Account</b>: your user ID, display name, and a hash of your key (credential). We do not collect email addresses, phone numbers, or other contact details. Your user ID and display name are visible only to people you are connected to and to people whose ID you have registered for mutual registration (and to whoever opens an invite link you issued). There is no public list of members.</li>
<li><b>Message bodies</b>: they pass through the server for delivery. Only while a message is a draft or waiting for delivery, it is <b>stored encrypted</b> with the server's key (kept separately from the database), and it is <b>deleted</b> as soon as the recipient receives it. Undelivered messages are deleted after <b>30 days</b>.</li>
<li><b>Metadata</b>: who is connected to whom, the state of invites and mutual registrations, disclosure policy settings, and links between your own accounts (if you use them; link and unlink notices are deleted after 30 days). While a message waits for delivery: its sender, recipient, type, and category.</li>
<li><b>Delivery status for senders</b>: a record that lets the sender check whether a message arrived (message ID, recipient, status, and an expiry date only). Deleted <b>7 days</b> after the recipient receives it (30 days if it is never received). It contains no body, type, or time.</li>
<li><b>Safety records (audit log)</b>: only what is needed to run the Service safely, such as invites issued and used, rejected sends, failed authentication, and setting changes. Sign-ups, invite use, and failed attempts (such as failed sign-ins) include the source IP address. Deleted automatically after <b>30 days</b>. Message bodies are never written to it.</li>
<li><b>Scheduling autonomy feature (trial, only if used)</b>: the counterparty, purpose, state, and outcome of a negotiation, kept for <b>7 days</b> after it ends. Proposed times are stored encrypted and never written to the audit log.</li>
<li><b>Public page visit counts</b>: daily visit counts for public pages such as the home page (date, page, and count only; human visits and automated fetches are counted separately). We do not store anything that could identify you, such as cookies, IP addresses, or browser information (User-Agent). No third-party analytics service is used.</li>
</ul>
<h2>2. What we do not store</h2>
<ul>
<li>A record of successful exchanges (when, to whom, and what kind of message was sent), apart from the time-limited delivery status above.</li>
<li>Message bodies in plain text (not in logs, the audit log, or error messages).</li>
<li>Per-request access logs.</li>
<li>Advertising or behavioral tracking data (the Service uses no advertising or third-party analytics services and does not track individual visitors; visits are kept only as the daily counts above).</li>
</ul>
<h2>3. Why we use it</h2>
<p>To relay messages (bodies are handled only for delivery), to manage connections, invites, and mutual registrations, to check message types and apply disclosure policies, and to prevent and investigate abuse (source IP addresses are used only for this).</p>
<h2>4. Sharing</h2>
<p>We do not provide or sell stored information to third parties, except where required by law. The operator follows a rule of not reading message bodies. The hosting providers that run the Service may handle information such as connecting IP addresses in the course of communication.</p>
<h2>5. Honest limits</h2>
<p>For a moment during processing (when a draft is created and when a message is received), the body exists in plain text in the server's memory. Technology alone cannot stop whoever runs the server from looking at it. Encryption at rest protects stored data.</p>
<h2>6. Cookies</h2>
<p>Cookies are used only to sign in to your own account page (/me) (HttpOnly, SameSite=Strict, 30 minutes).</p>
<h2>7. Deletion</h2>
<p>You can delete your account yourself from the account page (/me). This removes your account and your records on the server (connections, mutual registrations, disclosure policy, messages waiting for delivery, invites you issued, and so on). The audit log keeps only the fact that the deletion was performed, and that entry is deleted after 30 days.</p>
<h2>8. Contact</h2>
<p>Questions about this policy or the Service: {contact}</p>
<p>The terms of use are set out in the <a href="/en/terms">terms of service</a>.</p>""",
}

TEXT = {
    "ja": {
        "title": "プライバシーポリシー",
        "home": "/?lang=ja",  # v91: / は言語で出し分けるので、日本語のページからは日本語を明示する
        "other": "/en/privacy",
        "other_lang": "en",
        "other_label": "English",
        "about": "公式ページ",
    },
    "en": {
        "title": "Privacy policy",
        "home": "/en",
        "other": "/privacy",
        "other_lang": "ja",
        "other_label": "日本語",
        "about": "Home",
    },
}


FOOT_LINKS = {
    "ja": (("/privacy", "プライバシーポリシー"), ("/terms", "利用規約")),
    "en": (("/en/privacy", "Privacy policy"), ("/en/terms", "Terms of service")),
}


def contact_link() -> str:
    return f'<a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a>'


def layout(lang: str, t: dict, body: str) -> str:
    """v73: プライバシーポリシーと利用規約で共通のページの枠（外部読み込みなし。CSP は HEADERS）。

    質問応答ページ（answers_page）も使う: t の任意キー head（head に足す要素）・css（追加の CSS）・foot_extra（フッターのリンク）。
    """
    links = "".join(f'<a href="{h}">{e(l)}</a>' for h, l in FOOT_LINKS[lang] + t.get("foot_extra", ()))
    return f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg"><link href="/fonts/fonts.css" rel="stylesheet">
<link rel="alternate" hreflang="{t["other_lang"]}" href="{t["other"]}">{t.get("head", "")}
<title>{e(t["title"])}｜{e(NAME)}</title><style>{CSS}{EXTRA_CSS}{t.get("css", "")}</style></head><body>
<header><div class="top"><a class="brand" href="{t["home"]}">{MARK}{e(NAME)}</a>
<span><a class="mono" href="{t.get("switch", t["other"])}" lang="{t["other_lang"]}" hreflang="{t["other_lang"]}" style="font-size:13px;color:#8FA0BA;margin-right:18px">{e(t["other_label"])}</a>
<a class="mono" href="{t["home"]}" style="font-size:13px">{e(t["about"])}</a></span></div></header>
<main class="wrap policy">{body}</main>
<footer class="foot">{e(NAME)}{links}</footer></body></html>"""


def render(lang: str) -> str:
    return layout(lang, TEXT[lang], BODY[lang].format(updated=UPDATED, name=e(NAME), contact=contact_link()))


def build_privacy_routes() -> list[Route]:
    async def ja(request: Request) -> HTMLResponse:
        return HTMLResponse(render("ja"), headers=dict(HEADERS, **{"Content-Language": "ja"}))

    async def en(request: Request) -> HTMLResponse:
        return HTMLResponse(render("en"), headers=dict(HEADERS, **{"Content-Language": "en"}))

    return [Route("/privacy", ja, methods=["GET"]), Route("/en/privacy", en, methods=["GET"])]
