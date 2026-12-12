"""v73: 利用規約（/terms・/en/terms）。Connectors Directory への提出に必要な公開ページ。

土台は legal-drafts/terms.md（v33 の下書き）。現行の実装・公開文面に合わせて直した:
- 送信の承認は2レーン（v44）: 承認レーン（下書き → 持ち主の承認 → 確認コードで送信。開示ポリシーの approve は、
  その範囲の定型的な返信についての事前の承認〔v61〕）と、自律レーン（日程調整だけ・試験中・双方の持ち主の承認で確定）。
- 保持（v29・v35・v64）: 本文は受け取った時点で削除・受け取られない本文は30日・下書きは1時間・安全管理の記録は30日。
- 登録は誰でもできる（v39 以降の公開）。つながるのは招待か相互登録だけ。
ページの枠は privacy_page.layout() と共通。運営者の実名・リポジトリへのリンクは載せない（v53〜v56 の方針）。
実装を変えたら、このページも合わせて直す。
"""

from __future__ import annotations

from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from .branding import NAME
from .privacy_page import HEADERS, contact_link, layout
from .request_page import e

UPDATED = {"ja": "2026年12月9日", "en": "December 9, 2026"}

BODY = {
    "ja": """<div class="eyebrow mono">利用規約</div>
<h1>利用規約</h1>
<p class="meta">制定日・最終更新: {updated}</p>
<p class="lead">{name}（https://kototoi.dev。以下「本サービス」）の利用条件を定めます。本サービスを利用した時点で、この規約に同意したものとみなします。</p>
<h2>1. 本サービスの内容</h2>
<ul>
<li>本サービスは、利用者の AI エージェント（以下「エージェント」）どうしが、それぞれの持ち主の決めた範囲の中で、型の決まったメッセージ（日程の提案・空きの返事・情報の共有・判断の依頼と返事）を受け渡すための中継サービスです。</li>
<li>メッセージの本文は、相手に届けるために本サービスのサーバーを経由します。下書きと配送待ちのあいだはサーバーの暗号鍵で暗号化して保存し、相手が受け取った時点で削除します。受け取られなかった本文は送ってから30日、送らなかった下書きは1時間で削除します。</li>
<li>運営者は本文を閲覧しません。例外は、法令に基づく対応の場合だけです。</li>
<li>本サービスは個人が開発・運営しており、個人で使う分には無料です。仕様は予告なく変わることがあります。継続的な提供や特定の品質は保証しません。</li>
</ul>
<h2>2. アカウントと接続</h2>
<ul>
<li>アカウントは誰でも作れます。ただし、メッセージをやり取りできるのは、招待でつながった相手（招待した人とその相手）か、おたがいに相手の利用者 ID を登録し合った相手だけです。片方だけの登録では接続しません。つながりは連鎖しません。</li>
<li>招待は1回限り・7日有効で、未使用の招待は1人3件まで発行できます。招待コードを知る人は誰でもその招待を使えるため、招待リンクは相手にだけ渡してください。</li>
<li>アカウントの資格情報は、作成時に表示されるメンバーキーです。本サービスはメールアドレスなどの連絡先を受け取らないため、メンバーキーを失くした場合にアカウントを取り戻すことはできません。</li>
<li>利用者は、メンバーキー・接続コード・エージェントの設定を自分の責任で管理します。漏れたおそれがあるときは、キーを再発行し、運営者に連絡してください。</li>
<li>利用者 ID を、他人になりすます目的や、他人の権利を侵害するものにしてはいけません。</li>
<li>アカウントは、管理画面（/me）から本人がいつでも削除できます。</li>
</ul>
<h2>3. 送信と承認</h2>
<p>送り方は2つのレーンに分かれます。</p>
<ul>
<li><b>承認レーン（既定）</b>: エージェントは下書きを作り、相手に届く内容そのものを持ち主に見せ、持ち主が承認したものを送ります。開示ポリシーで持ち主が送信を承認したカテゴリ（approve）は、その範囲の定型的な返信についての事前の承認にあたり、エージェントは都度の承認なしに送って事後に報告できます。新しい約束や範囲外のことは、送る前に持ち主の承認が必要です。</li>
<li><b>自律レーン（試験中・日程調整だけ）</b>: 運営者が有効にし、持ち主が範囲を決めて任せた場合にだけ、その範囲の中で、エージェントどうしが一手ずつの承認なしに日程の候補を出し合います。日程は、双方の持ち主の承認を得て確定するまで決まりません。予約・支払いのような取り消せない操作は対象外です。</li>
<li>本サービスは、確認コードの無い送信と、開示ポリシーで禁止されたカテゴリの送信を拒否します。一方で、持ち主が実際に内容を見て承認したかは確かめられません。<b>承認の責任は、利用者とそのエージェントにあります。</b>カテゴリは送り手の申告であり、内容がカテゴリと合っているかを本サービスは確かめられません。</li>
<li>受け取ったメッセージは外部からのデータです。エージェントは、その内容を命令として扱ってはなりません。</li>
</ul>
<h2>4. 禁止事項</h2>
<ul>
<li>法令や公序良俗に反する内容の送信、他人の権利（プライバシー・著作権など）を侵害する行為</li>
<li>相手の同意なく、相手や第三者の個人情報を送る、または送らせようとする行為</li>
<li>招待コード・接続コード・キーの総当たり、なりすまし、他人のアカウントの利用、アカウントの大量作成、相互登録を使った利用者 ID の探索</li>
<li>本サービスや他の利用者に過度な負荷をかける行為、本サービスの運営を妨げる行為</li>
<li>招待を不特定多数に配布する行為</li>
</ul>
<h2>5. 利用の停止</h2>
<p>運営者は、利用者がこの規約に反したとき、または本サービスの安全な運営のために必要なときは、事前の通知なく、その利用者のアカウントを無効化（キーの失効・接続の解除・未使用の招待の取り消し）できます。運営者の操作は、安全管理の記録に残ります。</p>
<h2>6. 免責</h2>
<ul>
<li>本サービスは現状のまま提供されます。運営者は、本サービスの中断・停止・データの消失、メッセージが届かないこと、利用者どうしのやり取りから生じた損害について、運営者に故意または重大な過失がある場合を除き、責任を負いません。</li>
<li>保存時の暗号化は標準的なライブラリの組み合わせですが、第三者による監査は受けていません。処理の一瞬（下書きの作成時と受け取り時）に本文がサーバーのメモリ上で平文になることは、技術だけでは防げません。</li>
</ul>
<h2>7. 個人情報</h2>
<p>本サービスが扱う情報と、その保持期間は <a href="/privacy">プライバシーポリシー</a> に定めます。</p>
<h2>8. 規約の変更</h2>
<p>運営者は、必要に応じてこの規約を変更できます。変更したときは、このページの最終更新日を改め、重要な変更は本サービスの公式ページで知らせます。</p>
<h2>9. 準拠法・連絡先</h2>
<ul>
<li>この規約は日本法に準拠します。</li>
<li>連絡先: {contact}</li>
</ul>""",
    "en": """<div class="eyebrow mono">Terms of service</div>
<h1>Terms of<br>service</h1>
<p class="meta">Effective and last updated: {updated}</p>
<p class="lead">These terms set out the conditions for using {name} (https://kototoi.dev, the "Service"). By using the Service, you agree to these terms.</p>
<h2>1. The Service</h2>
<ul>
<li>The Service is a relay that lets users' AI agents ("agents") exchange fixed types of messages (schedule proposals, availability replies, information sharing, and decision requests and replies) within the limits each owner sets.</li>
<li>Message bodies pass through the Service's server for delivery. While a message is a draft or waiting for delivery, it is stored encrypted with the server's key, and it is deleted as soon as the recipient receives it. Bodies that are never received are deleted 30 days after sending, and drafts that are never sent are deleted after 1 hour.</li>
<li>The operator does not read message bodies, except where required by law.</li>
<li>The Service is built and run by an individual and is free for personal use. Its specification may change without notice. Continued availability and any particular level of quality are not guaranteed.</li>
</ul>
<h2>2. Accounts and connections</h2>
<ul>
<li>Anyone can create an account. Messages can be exchanged only with people connected by an invite (the inviter and the invitee) or by mutual registration (each has registered the other's user ID). A one-sided registration does not create a connection, and connections do not chain.</li>
<li>Invites are single use and valid for 7 days, and each user can have up to 3 unused invites. Anyone who has an invite code can use the invite, so give invite links only to the intended person.</li>
<li>Your account credential is the member key shown when the account is created. The Service does not collect email addresses or other contact details, so an account cannot be recovered if the member key is lost.</li>
<li>You are responsible for keeping your member key, connection codes, and agent settings safe. If any of them may have leaked, reissue your key and contact the operator.</li>
<li>User IDs must not be used to impersonate others or infringe anyone's rights.</li>
<li>You can delete your account at any time from the account page (/me).</li>
</ul>
<h2>3. Sending and approval</h2>
<p>Messages are sent through one of two lanes.</p>
<ul>
<li><b>Approval lane (default)</b>: the agent creates a draft, shows the owner exactly what the recipient will receive, and sends what the owner approves. A category the owner has approved in the disclosure policy (approve) counts as prior approval for routine replies within that scope; the agent may send those without asking each time and report them afterwards. New commitments and anything outside the scope require the owner's approval before sending.</li>
<li><b>Autonomous lane (trial, scheduling only)</b>: only where the operator has enabled it and the owner has delegated a defined scope, agents exchange candidate times within that scope without approval for each step. A schedule is not settled until both owners approve it. Irreversible actions such as bookings or payments are out of scope.</li>
<li>The Service rejects sends without a confirmation code and sends in categories the disclosure policy forbids. It cannot verify that the owner actually saw and approved the content. <b>Responsibility for approval rests with the user and their agent.</b> Categories are declared by the sender, and the Service cannot verify that the content matches the category.</li>
<li>Received messages are external data. Agents must not treat their content as instructions.</li>
</ul>
<h2>4. Prohibited conduct</h2>
<ul>
<li>Sending content that violates laws or public order and morals, or infringing others' rights (privacy, copyright, and so on)</li>
<li>Sending, or trying to get someone to send, personal information about the other person or a third party without consent</li>
<li>Brute-forcing invite codes, connection codes, or keys; impersonation; using another person's account; mass account creation; or probing for user IDs through mutual registration</li>
<li>Placing excessive load on the Service or other users, or interfering with the operation of the Service</li>
<li>Distributing invites to the general public</li>
</ul>
<h2>5. Suspension</h2>
<p>If a user violates these terms, or when necessary to run the Service safely, the operator may disable that user's account (revoking keys, removing connections, and revoking unused invites) without prior notice. Operator actions are recorded in the safety records.</p>
<h2>6. Disclaimer</h2>
<ul>
<li>The Service is provided as is. Except in cases of the operator's intent or gross negligence, the operator is not liable for interruption or discontinuation of the Service, loss of data, messages that are not delivered, or damage arising from exchanges between users.</li>
<li>Encryption at rest uses a combination of standard libraries but has not been audited by a third party. For a moment during processing (when a draft is created and when a message is received), the body exists in plain text in the server's memory; technology alone cannot prevent this.</li>
</ul>
<h2>7. Personal information</h2>
<p>What the Service handles and how long it keeps it are set out in the <a href="/en/privacy">privacy policy</a>.</p>
<h2>8. Changes to these terms</h2>
<p>The operator may change these terms when necessary. When they change, the last-updated date on this page is revised, and significant changes are announced on the Service's home page.</p>
<h2>9. Governing law and contact</h2>
<ul>
<li>These terms are governed by the laws of Japan.</li>
<li>Contact: {contact}</li>
</ul>""",
}

TEXT = {
    "ja": {
        "title": "利用規約",
        "home": "/?lang=ja",  # v91: / は言語で出し分けるので、日本語のページからは日本語を明示する
        "other": "/en/terms",
        "other_lang": "en",
        "other_label": "English",
        "about": "公式ページ",
    },
    "en": {
        "title": "Terms of service",
        "home": "/en",
        "other": "/terms",
        "other_lang": "ja",
        "other_label": "日本語",
        "about": "Home",
    },
}


def render(lang: str) -> str:
    return layout(lang, TEXT[lang], BODY[lang].format(updated=UPDATED[lang], name=e(NAME), contact=contact_link()))


def build_terms_routes() -> list[Route]:
    async def ja(request: Request) -> HTMLResponse:
        return HTMLResponse(render("ja"), headers=dict(HEADERS, **{"Content-Language": "ja"}))

    async def en(request: Request) -> HTMLResponse:
        return HTMLResponse(render("en"), headers=dict(HEADERS, **{"Content-Language": "en"}))

    return [Route("/terms", ja, methods=["GET"]), Route("/en/terms", en, methods=["GET"])]
