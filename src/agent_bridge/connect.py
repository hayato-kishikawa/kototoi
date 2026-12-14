"""v12 — 接続の入口: ホストされた接続ページ（/connect）と OAuth 2.1 認可サーバー（MCP の認可モデル）。

- /connect                 … サービスの説明と開示の要点。招待コードを入れる → 招待した人と開示の要点を確認 → 接続すると、
                             MCP エンドポイント URL と API キー（メンバートークン）を一度だけ表示する
- /connect/rotate          … 既存メンバーが今のキーを入れてキーを再発行する（旧キーは即失効）
- /authorize /token /register /revoke /.well-known/oauth-authorization-server
                           … 公式 MCP SDK の認可サーバー部品（PKCE S256 必須、Dynamic Client Registration、失効）
- /connect/authorize?req=… … OAuth の同意画面（接続ページと同じ説明＋招待コード、または既存メンバーのキー）
- /.well-known/oauth-protected-resource[/mcp] … 保護リソースメタデータ（RFC 9728）

OAuth で発行するアクセストークンは、招待で発行するメンバートークンと同じもの（abr_…、agent_tokens にハッシュで保存）。
MCP エンドポイントは同一の検証経路（BearerAuthMiddleware → store.authenticate）で受け付ける。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import quote, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import create_auth_routes, create_protected_resource_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from . import accounts, discovery
from . import demo as demo_mod
from .answers_page import build_answers_routes
from .branding import LOGO_SVG, NAME, NAME_BOTH, NAME_JA, TAGLINE_EN, TAGLINE_JA
from .config import hash_token, new_token
from .connector_doc_page import build_connector_doc_routes
from .db import CONNECT_CLAIM_TTL, Store
from .netutil import is_same_origin, request_ip
from .onboarding import ERROR_MESSAGES, FailureLimiter, invite_code_hash
from .privacy_page import build_privacy_routes
from .request_page import build_request_routes
from .terms_page import build_terms_routes


def muse_message(public_url: str, connect_code: str | None = None) -> str:
    """v29: 完了画面の『Muse への伝言』。コネクターの追加を頼む文（接続コードは入れない。コードは持ち主がサインイン画面に
    自分で入れるので、チャットには出さない）。connect_code 引数は互換のため残している（使わない）。"""
    return (
        f"カスタムコネクターを追加して。名前は {NAME_BOTH}、接続先は {public_url}/mcp 。"
        f"サインイン画面が出たら、私が自分で接続コードを入れます。"
        f"{WATCH_REQUEST}"
    )


def invite_muse_message(public_url: str) -> str:
    """v46: 招待ページの『Muse へ送る文面』。v50: 1段だけ（タイマーチェック／パッシブチェックは、接続した Muse が CONNECTOR §1b と
    サーバーの instructions から標準動作として拾う）。v51: 招待コードは入れない（コードは同意画面で本人が入れるもの。CONNECTOR §1 の
    「コードをチャットで受け取らない」と揃える）。コードは招待ページに人向けの表示として別に出す。
    v59: 接続リンク発行時に OAuth の動的クライアント登録を使うよう、エンドポイントを明示する（ボス確定の文面）。"""
    return (
        f"カスタムコネクターを追加して。名前は {NAME}、URL は {public_url}/mcp。\n"
        f"接続リンクを発行するときは、OAuth の動的クライアント登録を使って、次の設定で出して：\n"
        f"・登録先 {public_url}/register\n"
        f"・認可 {public_url}/authorize\n"
        f"・トークン {public_url}/token（方式は client_secret_post）\n"
        f"・resource {public_url}/mcp\n"
        f"タップで進める接続用のカード（リンク）を出して。"
    )


# v80: 相手のエージェント別の接続文面。Muse 向けは v59 の正本（invite_muse_message）のまま。ほかの文面は接続カードを作れない
# エージェント向けに、手動の追加手順の案内を頼む形にする。どの文面にも招待コードは入れない（コードはページに人向けに別表示）
INVITE_CODE_NOTE = (
    "接続の途中で招待コードを求められたら、私が自分で入力します（コードはこのページに別に表示されています）。"
)
# v81: LP ではコードがページに表示されないため、Muse 以外の3文面の末尾をこの文に差し替える（招待ページは INVITE_CODE_NOTE のまま）
# v82: 文面は利用者が AI に送るものなので、招待ページ側と同じ一人称にする（「あなた自身で入力」は AI への指示に読めたため）
# v87: 自分で登録した人の完了画面に出るのは接続コード（招待コードではない）。REVIEW4 §8-12 の文
LP_CODE_NOTE = (
    "接続の途中で招待コードや接続コードを求められたら、私が自分で入力します"
    "（招待コードは招待ページ、接続コードは登録の完了画面に表示されています）。"
)
# v87: 英語版 LP（/en）のステップ1のタブ用。LP_CODE_NOTE の英訳
LP_CODE_NOTE_EN = (
    "If I'm asked for an invite code or a connect code while connecting, I'll enter it myself "
    "(the invite code is on the invite page; the connect code is shown on the sign-up completion screen)."
)


def invite_muse_message_en(public_url: str) -> str:
    """v87: invite_muse_message の英訳（英語版 LP のステップ1の Muse タブ）。DCR の設定と接続カードの依頼も同じ内容で含める。"""
    return (
        f"Add a custom connector. Name: {NAME}, URL: {public_url}/mcp.\n"
        f"When you issue the connection link, use OAuth dynamic client registration with these settings:\n"
        f"- Registration: {public_url}/register\n"
        f"- Authorization: {public_url}/authorize\n"
        f"- Token: {public_url}/token (method: client_secret_post)\n"
        f"- resource: {public_url}/mcp\n"
        f"Show me a connection card (link) I can tap to continue."
    )


def agent_messages_en(public_url: str, code_note: str = LP_CODE_NOTE_EN) -> list[tuple[str, str, str]]:
    """v87: agent_messages の英訳（英語版 LP のステップ1）。キー・並び・内容は日本語版と同じ"""
    mcp = f"{public_url}/mcp"
    duet = (
        f"I'd like to connect to a service called {NAME}.\n\n"
        f"You can't create a connection card, so please guide me through these steps.\n"
        f'1. Tell me to open "Add custom connector" at the bottom of Settings > Plugins '
        f"(if the menu is somewhere else, adapt this to the screen I'm on).\n"
        f"2. Tell me to enter the following URL as the server address.\n"
        f"{mcp}\n"
        f"3. Once it's added, check whether the connection works and tell me the result.\n\n"
        f"{code_note}"
    )
    chatgpt = (
        f"I'd like to connect to a service called {NAME}.\n\n"
        f"Please guide me to add the following server as a custom connector in the connector settings.\n"
        f"- Server URL: {mcp}\n"
        f"- Authentication: OAuth 2.0 (dynamic client registration is supported: registration {public_url}/register, "
        f"authorization {public_url}/authorize, token {public_url}/token, method client_secret_post, resource {mcp})\n\n"
        f"Once it's added, check whether the connection works and tell me the result.\n"
        f"{code_note}"
    )
    other = (
        f"I'd like to connect to a service called {NAME}.\n\n"
        f"If you support adding a custom connector (MCP server), please guide me to add the following server.\n"
        f"- Server URL: {mcp}\n"
        f"- Authentication: OAuth 2.0 (dynamic client registration is supported)\n\n"
        f"If you don't support it, tell me so clearly.\n"
        f"Once it's added, check whether the connection works and tell me the result.\n"
        f"{code_note}"
    )
    return [
        ("muse", "Muse", invite_muse_message_en(public_url)),
        ("duet", "Duet", duet),
        ("chatgpt", "ChatGPT", chatgpt),
        ("other", "Other AIs", other),
    ]


def agent_messages(public_url: str, code_note: str = INVITE_CODE_NOTE) -> list[tuple[str, str, str]]:
    """v80: (キー, タブの名前, 文面) の一覧。先頭（Muse）が既定。招待ページと LP のステップ1で共有する。
    v81: code_note は Muse 以外の3文面の末尾の文（招待ページは INVITE_CODE_NOTE、LP は LP_CODE_NOTE）。Muse 向けはどちらでも同じ"""
    mcp = f"{public_url}/mcp"
    duet = (
        f"{NAME} というサービスに接続したいです。\n\n"
        f"あなたは接続用のカードを作れないので、次の手順で案内してください。\n"
        f"1. 設定 > プラグインの一番下にある「カスタムコネクターを追加」を開くよう案内してください（メニューの場所が違う場合は、今の画面に合わせて読み替えてください）。\n"
        f"2. サーバーのアドレスとして、次のURLを入力するよう案内してください。\n"
        f"{mcp}\n"
        f"3. 追加が終わったら、接続できたかを確認して、結果を教えてください。\n\n"
        f"{code_note}"
    )
    chatgpt = (
        f"{NAME} というサービスに接続したいです。\n\n"
        f"設定のコネクター追加（カスタムコネクター）で、次のサーバーを追加するよう案内してください。\n"
        f"・サーバーURL: {mcp}\n"
        f"・認証: OAuth 2.0（動的クライアント登録に対応しています。登録先 {public_url}/register、認可 {public_url}/authorize、"
        f"トークン {public_url}/token、方式は client_secret_post、resource は {mcp}）\n\n"
        f"追加が終わったら、接続できたかを確認して、結果を教えてください。\n"
        f"{code_note}"
    )
    other = (
        f"{NAME} というサービスに接続したいです。\n\n"
        f"カスタムコネクター（MCPサーバー）の追加に対応している場合は、次のサーバーを追加するよう案内してください。\n"
        f"・サーバーURL: {mcp}\n"
        f"・認証: OAuth 2.0（動的クライアント登録に対応しています）\n\n"
        f"対応していない場合は、その旨をはっきり伝えてください。\n"
        f"追加が終わったら、接続できたかを確認して、結果を教えてください。\n"
        f"{code_note}"
    )
    return [
        ("muse", "Muse", invite_muse_message(public_url)),
        ("duet", "Duet", duet),
        ("chatgpt", "ChatGPT", chatgpt),
        ("other", "その他のAI", other),
    ]


# v80: エージェント別タブの見た目（招待ページと LP で共有）。切り替えはラジオボタン＋CSS だけ（スクリプト・外部リクエストなし。
# JS が無効でも動く）。色は各ページの変数があればそれを使う
AGENT_TABS_CSS = """
.at-h{margin:14px 0 8px;font-size:14px;font-weight:700;color:var(--at-head,#FFFFFF)}
.at-r{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap;margin:0}
.at-tabs{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 10px}
.at-tabs label{display:inline-flex;align-items:center;min-height:40px;margin:0;padding:0 16px;border-radius:999px;border:1.5px solid var(--at-line,#8FB4FF);
color:var(--at-head,#FFFFFF);font-size:14px;font-weight:700;cursor:pointer;background:transparent;line-height:1.2}
.at-p{display:none}
#at-muse:checked~.at-tabs label[for=at-muse],#at-claude:checked~.at-tabs label[for=at-claude],#at-duet:checked~.at-tabs label[for=at-duet],
#at-chatgpt:checked~.at-tabs label[for=at-chatgpt],#at-other:checked~.at-tabs label[for=at-other]{background:var(--at-head,#FFFFFF);border-color:var(--at-head,#FFFFFF);color:var(--at-ink,#070B14)}
#at-muse:focus-visible~.at-tabs label[for=at-muse],#at-claude:focus-visible~.at-tabs label[for=at-claude],#at-duet:focus-visible~.at-tabs label[for=at-duet],
#at-chatgpt:focus-visible~.at-tabs label[for=at-chatgpt],#at-other:focus-visible~.at-tabs label[for=at-other]{outline:3px solid var(--at-head,#FFFFFF);outline-offset:3px}
#at-muse:checked~#at-p-muse,#at-claude:checked~#at-p-claude,#at-duet:checked~#at-p-duet,#at-chatgpt:checked~#at-p-chatgpt,#at-other:checked~#at-p-other{display:block}
.at-lead{margin:0 0 10px;font-size:15px}
details.at-d{margin:10px 0 0}
details.at-d>summary{cursor:pointer;font-size:14px;font-weight:700;min-height:40px;display:flex;align-items:center}
details.at-d>pre{margin-top:8px!important}
"""


INVITE_PRE_IDS = {
    "muse": "invite-muse-msg",
    "duet": "invite-duet-msg",
    "chatgpt": "invite-chatgpt-msg",
    "other": "invite-other-msg",
}
LP_PRE_IDS = {"muse": "lp-muse-msg", "duet": "lp-duet-msg", "chatgpt": "lp-chatgpt-msg", "other": "lp-other-msg"}


def agent_tabs_html(
    public_url: str,
    *,
    pre_id: dict[str, str],
    pre_attrs: str,
    button,
    code_note: str = INVITE_CODE_NOTE,
    lang: str = "ja",
    claude_panel: str | None = None,
    fold: bool = False,
) -> str:
    """v80: エージェント別の文面タブ（見出し・タブ・文面ごとのコピーボタン）。pre_id はキー→文面の pre の id、
    pre_attrs は pre の class/style、button(key, pre_id) は文面ごとのコピーボタンの HTML。
    v87: lang="en" は英語版 LP 用（文面は agent_messages_en、code_note は使わない）。
    lp-launch: claude_panel を渡すと、Muse の次に Claude のタブ（中身は渡した HTML。claude.ai の設定画面での追加手順）を入れる（LP だけ）。
    fold=True は、AI に送る文面（OAuth の設定などの技術的な文を含む）を折りたたみ（details）に入れ、コピーボタンを先に見せる（LP だけ）。"""
    en = lang == "en"
    msgs = agent_messages_en(public_url) if en else agent_messages(public_url, code_note)
    keys = [(k, label) for k, label, _ in msgs]
    if claude_panel is not None:
        keys.insert(1, ("claude", "Claude"))
    radios = "".join(
        f'<input type="radio" class="at-r" name="agent-tab" id="at-{k}"{" checked" if i == 0 else ""}>'
        for i, (k, _) in enumerate(keys)
    )
    tabs = "".join(f'<label for="at-{k}">{e(label)}</label>' for k, label in keys)

    def panel(k: str, label: str, text: str) -> str:
        pre = (
            f'<pre id="{e(pre_id[k])}" {pre_attrs} aria-label="{e(f"Setup example for {label}" if en else f"{label} 向けの設定例")}">'
            f"<code>{e(text)}</code></pre>"
        )
        if not fold:
            return f'<div class="at-p" id="at-p-{k}">{pre}{button(k, pre_id[k])}</div>'
        lead = (
            "Copy this text and send it to your AI. That's all."
            if en
            else "この文をコピーして、あなたのAIに送るだけです。"
        )
        summary = "See the text (includes technical settings)" if en else "送る文を見る（技術的な設定を含みます）"
        return (
            f'<div class="at-p" id="at-p-{k}"><p class="at-lead">{lead}</p>{button(k, pre_id[k])}'
            f'<details class="at-d"><summary>{summary}</summary>{pre}</details></div>'
        )

    texts = {k: (label, text) for k, label, text in msgs}
    panels = "".join(
        f'<div class="at-p" id="at-p-claude">{claude_panel}</div>' if k == "claude" else panel(k, *texts[k])
        for k, _ in keys
    )
    heading = "Choose the one for your AI" if en else "あなたの AI に合わせて選んでください"
    return (
        f'<div class="at" role="group" aria-labelledby="at-h"><p class="at-h" id="at-h">{heading}</p>'
        f'{radios}<div class="at-tabs">{tabs}</div>{panels}</div>'
    )


# v35: 接続直後に Muse へ渡す頼み。v47: 呼び名を「パッシブチェック」（会話の始めに受信箱を確かめる。接続したら自動で入る基本動作）と
# v48: 30分ごとの方は「タイマーチェック」（時間がきっかけ。接続のセットアップで Muse の環境に作る）に統一
WATCH_REQUEST = (
    "つながったら、タイマーチェックも設定して（30分ごとに受信箱を確認し、届いていたら誰から何が来たかを私に伝える。"
    "何も無ければ黙っていてよい）。会話を始めたら最初に受信箱を確かめて新着を伝えるパッシブチェックは、いつもの基本の動きとしてお願い。"
)
SECURITY_HEADERS = {
    # v33: 同一オリジンの favicon（/favicon.svg）だけは画像として読み込めるようにする（それまではコンソールに CSP 違反が出ていた）
    # v37: LP と同じ書体を使うため、同一オリジンのフォント（/fonts/）とその CSS（/fonts/fonts.css）だけを追加で許可する（外部は不許可のまま）
    "Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; form-action 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # v19: 他サイトへは送らない（招待コード入りの URL を漏らさない）。同一オリジンの POST に正しい Origin を付けさせる
    "Cache-Control": "no-store",
}


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


# v37: 接続ページ・同意画面・アカウント作成・管理画面の見た目を、公式ページ（LP, assets/landing.html）に合わせる。
# 色・書体・部品の形は LP の CSS とインラインのスタイルからそのまま採る（LP 本体は変えない）:
#   背景 #070B14 ／ 本文 #C9D5E8 ／ 見出し #FFFFFF ／ 補足 #8FA0BA ／ リンク #6BA6FF（hover #A9CBFF）／ 青 #3D8BFF ／ 朱 #FF3B00
#   カード #0E1626・枠 #22304A（区切り #1A2540）／ 入力欄 #070B14・枠 #2A3A5A（フォーカス #3D8BFF）
#   書体: 見出し Dela Gothic One・本文 Noto Sans JP・コードと小見出し IBM Plex Mono（/fonts/ から自前配信）
#   ボタン: 角丸 999px のピル。主ボタン（大）は朱地に濃紺の文字（LP の「URLをコピー」）、ふつうの操作は白地（LP ヘッダーの「接続する」）、
#           取り消せない削除は赤、閉じる・コピーは枠線
# ページ本体（フォームの項目・送信先・文言）は変えず、共通の枠（page）とこの CSS だけを差し替えている
PAGE_CSS = """
:root{--bg:#070B14;--card:#0E1626;--card2:#0B1322;--text:#C9D5E8;--head:#FFFFFF;--muted:#8FA0BA;--border:#22304A;--line:#1A2540;
--blue:#3D8BFF;--link:#6BA6FF;--accent:#FF3B00;--ink:#070B14;--field:#070B14;--fieldline:#2A3A5A;--err:#E5484D;--ok:#FFFFFF;
--secret:#0D2350;color-scheme:dark}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font-family:'Noto Sans JP',system-ui,sans-serif;font-size:16px;line-height:1.8;
word-break:auto-phrase;text-wrap:pretty;overflow-x:clip}
a{color:var(--link)}a:hover{color:#A9CBFF}
.top{border-bottom:1px solid var(--line)}
.top>div{max-width:1200px;margin:0 auto;padding:14px 24px;display:flex;flex-wrap:wrap;gap:6px 18px;align-items:center;justify-content:space-between}
.brand{display:flex;align-items:center;gap:10px;color:var(--head);text-decoration:none;font-weight:700;font-size:16px;min-height:44px}
.brand:hover{color:var(--head)}
.brand svg{flex:none}
.sub{font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace;font-size:12px;color:var(--muted);letter-spacing:.04em;line-height:1.6}
.sub .name{color:var(--text)}
.sub .name+.tag::before{content:" ／ "}
.grid{background-image:radial-gradient(#1C2942 1.5px,transparent 1.5px);background-size:32px 32px}
.wrap{max-width:640px;margin:0 auto;padding:clamp(28px,6vw,64px) 16px clamp(40px,8vw,88px)}
.card{background:var(--card);border:1.5px solid var(--border);border-radius:24px;padding:clamp(22px,5vw,36px)}
.card>:first-child{margin-top:0}
h1,h2,h3{color:var(--head);word-break:auto-phrase;text-wrap:balance}
h1,h2{font-family:'Dela Gothic One','Noto Sans JP',sans-serif;font-weight:900;font-synthesis:none;letter-spacing:.01em}
h1{font-size:clamp(26px,6.4vw,38px);line-height:1.3;margin:0 0 18px}
h2{font-size:clamp(19px,4.6vw,23px);line-height:1.4;margin:36px 0 12px}
h3{font-size:17px;margin:26px 0 8px}
p{margin:12px 0} ul{padding-left:1.25em;margin:12px 0} li{margin:6px 0}
b{color:var(--head);font-weight:700}
small{color:var(--muted);font-size:13.5px;line-height:1.75}
code,.secret,textarea.code{font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace}
code{font-size:.9em;color:var(--head)}
.who{font-size:19px;line-height:1.6;color:var(--head)}
.box{background:var(--card2);border:1px solid var(--line);border-radius:16px;padding:16px 18px;margin:18px 0;word-break:break-word}
.box ul{margin:6px 0}
.secret{font-size:.92em;background:var(--secret);color:var(--head);padding:.15em .45em;border-radius:6px;word-break:break-all}
.err{background:#2A0E08;border:1px solid var(--accent);color:#FFD2C4;border-radius:12px;padding:12px 14px;font-weight:600}
.warn{color:#FFB38A}
.ok{font-family:'Dela Gothic One','Noto Sans JP',sans-serif;font-weight:900;font-synthesis:none;font-size:clamp(24px,6vw,32px);
color:var(--ok);line-height:1.35;margin:0 0 14px}
label{display:block;margin:16px 0 6px;font-size:15px;font-weight:700;color:var(--head)}
input[type=text],input[type=password]{display:block;width:100%;font:inherit;font-weight:400;font-size:16px;color:var(--head);
background:var(--field);border:1.5px solid var(--fieldline);border-radius:12px;padding:12px 14px;margin-top:8px}
input:focus,textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px rgba(61,139,255,.25)}
button{font:inherit;font-size:15px;font-weight:900;min-height:48px;padding:0 24px;margin-top:14px;border-radius:999px;cursor:pointer;
border:0;background:var(--head);color:var(--ink);transition:transform .2s ease}
button:hover{transform:translateY(-2px)} button:active{transform:scale(.97)}
button:focus-visible{outline:3px solid var(--head);outline-offset:3px}
button.big{display:block;width:100%;font-size:18px;min-height:60px;margin:28px 0 16px;background:var(--accent);animation:pulse 2.4s ease-in-out infinite}
button[style*="--err"]{color:#FFFFFF}
form:has(input[name=action][value=logout]) button{background:transparent;color:var(--head);border:1.5px solid #5A6C8F}
button.copy{flex:none;font-size:13px;min-height:36px;padding:0 16px;margin:0;border:1.5px solid #5A6C8F;background:transparent;color:var(--head);font-weight:700}
.box button.copy{min-height:30px;padding:0 12px;font-size:12px;vertical-align:middle}
button.copy.copied{border-color:var(--head);background:var(--head);color:var(--ink)}
button[hidden]{display:none}
section.primary{border:1.5px solid var(--accent);border-radius:18px;padding:18px 18px 6px;margin:22px 0 8px;background:var(--card2)}
section.primary h2{margin:4px 0 8px}
section.primary .tag{display:inline-block;margin:0;font-size:12px;font-weight:700;letter-spacing:.06em;color:#FFFFFF;background:var(--accent);border-radius:999px;padding:3px 12px;line-height:1.6}
button.copy.primary{display:block;width:100%;min-height:56px;margin:4px 0 6px;font-size:17px;font-weight:900;border:0;background:var(--accent);color:#FFFFFF}
button.copy.primary.copied{background:var(--head);color:var(--ink)}
.at pre.code{word-break:normal;overflow-wrap:anywhere;min-height:5em}
.at{--at-head:var(--head);--at-ink:var(--ink);--at-line:#5A6C8F}
p.ex-h{margin:14px 0 0;font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace;font-size:13px;font-weight:700;color:var(--muted);letter-spacing:.04em}
pre.code{display:block;font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace;font-size:14px;line-height:1.7;padding:14px;margin:6px 0 12px;
border:1.5px solid var(--blue);border-radius:14px;background:var(--field);color:var(--head);white-space:pre-wrap;user-select:all}
pre.code code{font-size:inherit;color:inherit}
.invite-code-box{border-top:1px solid var(--line);margin:18px 0 4px;padding-top:4px}
p.invite-code{font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace;font-size:clamp(17px,4.6vw,21px);letter-spacing:.06em;color:var(--head);
background:var(--secret);border-radius:12px;padding:12px 16px;margin:8px 0;word-break:break-all;user-select:all}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
textarea.code{display:block;width:100%;font-size:14px;line-height:1.6;padding:14px;margin:12px 0;border:1.5px solid var(--blue);
border-radius:14px;background:var(--field);color:var(--head);resize:vertical;word-break:break-all;min-height:9.5em;field-sizing:content}
textarea.msg{font-family:'Noto Sans JP',system-ui,sans-serif;font-size:15px;line-height:1.75;min-height:12em}
.copyrow{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin-top:18px}
.copyrow label{margin:0 0 4px}
details{margin:20px 0;border-top:1px solid var(--line);padding-top:14px}
summary{cursor:pointer;color:var(--muted);font-size:14px;font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace}
summary:hover{color:var(--head)}
hr{border:0;border-top:1px solid var(--line)}
details.ap{margin:14px 0;border:1.5px solid var(--border);border-radius:16px;padding:0;background:var(--card2)}
details.ap>summary{list-style:none;padding:14px 18px;color:var(--text);font-family:'Noto Sans JP',system-ui,sans-serif;font-size:15px;line-height:1.7}
details.ap>summary::-webkit-details-marker{display:none}
details.ap>summary::after{content:"変更する ▾";float:right;font-family:'IBM Plex Mono','Noto Sans JP',monospace;font-size:12px;color:var(--link);margin-top:4px}
details.ap[open]>summary::after{content:"閉じる ▴"}
html[lang="en"] details.ap>summary::after{content:"Change ▾"}
html[lang="en"] details.ap[open]>summary::after{content:"Close ▴"}
details.ap>form{padding:0 18px 16px}
details.ap>form+form{padding-top:0}
.pill{display:inline-block;font-size:12px;font-weight:700;line-height:1;padding:5px 10px;border-radius:999px;border:1.5px solid #5A6C8F;color:var(--head);margin-right:6px}
.pill.on{background:var(--blue);border-color:var(--blue);color:#FFFFFF}
fieldset{border:1px solid var(--line);border-radius:14px;padding:6px 14px 12px;margin:16px 0;min-width:0}
legend{color:var(--head);font-weight:700;font-size:15px;padding:0 6px}
label.opt{display:flex;align-items:flex-start;gap:10px;font-weight:400;color:var(--text);margin:10px 0;cursor:pointer}
.opts{display:flex;flex-wrap:wrap;gap:0 14px}.opts label.opt{margin:6px 0;min-height:32px;align-items:center}
label.opt input{flex:none;width:20px;height:20px;margin:3px 0 0;accent-color:var(--blue)}
.opts label.opt input{margin:0}
p.lbl{margin:14px 0 2px;font-size:14px;font-weight:700;color:var(--head)}
label.num{font-size:14px}
label.num span{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-weight:400;color:var(--text);margin-top:6px}
input[type=number],input[type=time]{font:inherit;font-size:16px;color:var(--head);background:var(--field);border:1.5px solid var(--fieldline);
border-radius:12px;padding:8px 10px;min-height:44px;color-scheme:dark}
input[type=number]{width:5.5em}
.row{display:flex;flex-wrap:wrap;gap:0 18px}
input:disabled{opacity:.55;cursor:not-allowed}
label.opt input:disabled{opacity:.35}label.opt input:disabled:checked{opacity:1}
label.opt:has(input:disabled){cursor:default}
label.opt:has(input:disabled:not(:checked)){color:var(--muted)}
label.opt:has(input:disabled:checked){color:var(--head);font-weight:700}
button.ghost{background:transparent;color:var(--head);border:1.5px solid #5A6C8F}
.foot{max-width:1200px;margin:0 auto;padding:0 24px 40px;color:var(--muted);font-size:13px;text-align:center}
@keyframes pulse{0%,100%{box-shadow:0 0 0 0 rgba(255,59,0,.55)} 50%{box-shadow:0 0 0 12px rgba(255,59,0,0)}}
@media (max-width:420px){.top>div{padding:12px 16px}.card{border-radius:20px}.copyrow{flex-wrap:wrap}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
"""
PAGE_CSS += AGENT_TABS_CSS  # v80: エージェント別の文面タブ（LP と共有）

# LP のヘッダーと同じ図形（2つの円を点線で結ぶ）。外部読み込みなし
MARK_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" width="34" height="20" viewBox="0 0 34 20" fill="none">'
    '<circle cx="7" cy="10" r="6" stroke="#3D8BFF" stroke-width="2"/><circle cx="27" cy="10" r="6" fill="#FF3B00"/>'
    '<path d="M13 10h8" stroke="#FFFFFF" stroke-width="2" stroke-dasharray="2 2"/></svg>'
)


COPY_JS_PATH = "/connect/copy.js"
COPY_JS = (Path(__file__).resolve().parent / "assets" / "copy.js").read_text(encoding="utf-8")


# v25: 公式ページ（ランディングページ）。サーバーのルート / で配信する。{{MCP_URL}} を自インスタンスの /mcp に置き換える
LANDING_HTML = (Path(__file__).resolve().parent / "assets" / "landing.html").read_text(encoding="utf-8")
LANDING_EN_HTML = (Path(__file__).resolve().parent / "assets" / "landing_en.html").read_text(
    encoding="utf-8"
)  # v32: 英語版（/en）


def _inline_script_hashes(doc: str) -> list[str]:
    """ページ内のインラインスクリプトの SHA-256（CSP の script-src に載せる。'unsafe-inline' を使わないため）。"""
    import re

    return [
        "'sha256-" + base64.b64encode(hashlib.sha256(m.encode("utf-8")).digest()).decode() + "'"
        for m in re.findall(r"<script>(.*?)</script>", doc, re.DOTALL)
    ]


# / だけの CSP: インラインのデモ・コピー用スクリプトはハッシュで許可。v26: フォントは自前配信（/fonts/）にしたので外部は一切許可しない。
# ほかのルートの CSP は変えない
def landing_csp(doc: str) -> str:
    """v30: ページ内のスクリプトに自インスタンスの URL が入るので、ハッシュは置換後のページから計算する。"""
    return (
        "default-src 'none'; script-src " + " ".join(_inline_script_hashes(doc)) + "; "
        "style-src 'self' 'unsafe-inline'; font-src 'self'; img-src data:; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


# v26/v30: 公式ページのフォント（Dela Gothic One・Noto Sans JP・IBM Plex Mono。OFL）を自前で配信する。外部（Google Fonts）には訪問者を送らない
FONTS_DIR = Path(__file__).resolve().parent / "assets" / "fonts"
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8", ".txt": "text/plain; charset=utf-8"}
FONT_FILES = (
    {f.name for f in FONTS_DIR.iterdir() if f.is_file() and f.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
)


# lp-launch: LP の og:image（日英。1200×630 の PNG）。ルート → ファイル
OG_IMAGES = {
    "/og-ja.png": Path(__file__).resolve().parent / "assets" / "og-ja.png",
    "/og-en.png": Path(__file__).resolve().parent / "assets" / "og-en.png",
}


LP_PRE_ATTRS = (
    'class="mono" style="margin: 0 0 12px; font-size: 14px; line-height: 1.7; background: #003F99; border-radius: 12px; '
    'padding: 12px; user-select: all; white-space: pre-wrap; overflow-wrap: anywhere"'
)


def _lp_copy_button(key: str, pre_id: str, label: str = "文をコピー") -> str:
    """v80: LP のコピーボタン（ページ内のインラインスクリプトが扱う）。Muse 向けは従来の copyPhrase（コピー用の文の変数）のまま"""
    act = 'data-act="copyPhrase"' if key == "muse" else f'data-act="copyVariant" data-copy-target="{e(pre_id)}"'
    return (
        f'<button type="button" class="btn" {act} style="min-height: 46px; padding: 0 20px; border-radius: 999px; border: 0; '
        f'background: #FFFFFF; color: #070B14; font-size: 14px; font-weight: 700">{e(label)}</button>'
    )


def _lp_copy_button_en(key: str, pre_id: str) -> str:
    """v87: 英語版 LP のコピーボタン（表示は Copy text）"""
    return _lp_copy_button(key, pre_id, "Copy text")


CLAUDE_TAB_START, CLAUDE_TAB_END = "<!-- CLAUDE_TAB -->", "<!-- /CLAUDE_TAB -->"


def render_landing(public_url: str, template: str | None = None) -> str:
    # v64: サービス名も差し込みにする（新名称が決まったら branding.NAME を変えるだけで LP 日英に反映される）
    # v87: 英語版（<html lang="en">）にもステップ1のタブを出す（文面は agent_messages_en）
    template = template or LANDING_HTML
    en = '<html lang="en">' in template
    # lp-launch: claude.ai の追加手順はテンプレートの CLAUDE_TAB の印のあいだに書き、ステップ1の Claude タブの中身にする
    claude_panel = None
    if CLAUDE_TAB_START in template:
        i_ = template.index(CLAUDE_TAB_START)
        j_ = template.index(CLAUDE_TAB_END, i_)
        claude_panel = template[i_ + len(CLAUDE_TAB_START) : j_].strip()
        template = template[:i_] + template[j_ + len(CLAUDE_TAB_END) :]
    tabs = agent_tabs_html(
        public_url,
        pre_id=LP_PRE_IDS,
        pre_attrs=LP_PRE_ATTRS,
        button=_lp_copy_button_en if en else _lp_copy_button,
        code_note=LP_CODE_NOTE,
        lang="en" if en else "ja",
        claude_panel=claude_panel,
        fold=True,
    )
    doc = (
        # v80: ステップ1のエージェント別の文面タブ（招待ページと同じ部品）。v87: 英語版にも入れた
        # lp-launch: Claude タブの中身（テンプレート由来）にも差し込み記号があるので、タブを先に入れてから置き換える
        template.replace("{{AGENT_TABS_CSS}}", AGENT_TABS_CSS.strip())
        .replace("{{AGENT_TABS}}", tabs)
        .replace("{{MCP_URL}}", html.escape(f"{public_url}/mcp", quote=True))
        .replace("{{PUBLIC_URL}}", html.escape(public_url, quote=True))
        .replace("{{SERVICE_NAME}}", html.escape(NAME, quote=True))
    )
    # v71: head の JSON-LD（SoftwareApplication・FAQPage）は、置換後のページの定義文と FAQ から組み立てる（表示と一致させる）
    return discovery.fill_json_ld(doc, public_url)


def copy_button(target_id: str, label: str | None = None, lang: str = "ja") -> str:
    """v21: コピーボタン。HTML では hidden で、copy.js が動いたときだけ表示する（JS 無効でもテキストは手でコピーできる）。
    v85: lang="en" のときの既定の表示は Copy。"""
    label = label or ("Copy" if lang == "en" else "コピー")
    return f'<button type="button" class="copy" data-copy-target="{e(target_id)}" hidden>{e(label)}</button>'


def request_lang(request: Request, form=None) -> str:
    """v83: 同意画面の言語。明示（?lang= またはフォームの lang）が優先。無ければ Accept-Language の第一言語が英語なら en。
    v85: 登録画面（/connect/start）と管理画面（/me）も同じ方式で使う（モジュールの関数に移した）。
    フォームの送信（POST）で lang が無いときは日本語（英語の画面のフォームには hidden の lang=en を入れる）。"""
    explicit = str((form.get("lang") if form is not None else None) or request.query_params.get("lang") or "").lower()
    if explicit in ("en", "ja"):
        return explicit
    if form is not None:
        return "ja"
    first = (request.headers.get("accept-language") or "").split(",")[0].split(";")[0].strip().lower()
    return "en" if first.startswith("en") else "ja"


def lang_switch(path: str, en: bool, query: str = "") -> str:
    """v83/v85: 画面上部の言語の切り替えリンク（英語の画面には「日本語」、日本語の画面には「English」）。
    query は lang の前に付ける既存のクエリ（エスケープ済み・& で終わる）。"""
    to = "ja" if en else "en"
    return (
        f'<p><small><a href="{path}?{query}lang={to}" lang="{to}" hreflang="{to}">'
        f"{'日本語' if en else 'English'}</a></small></p>"
    )


def lang_hidden(en: bool) -> str:
    """v85: 英語の画面のフォームに入れる hidden の lang（POST の応答も英語にするため）。日本語の画面では何も入れない。"""
    return '<input type="hidden" name="lang" value="en">' if en else ""


def page(
    title: str, body: str, status: int = 200, consent: bool = False, script: bool = False, lang: str = "ja"
) -> HTMLResponse:
    """v37: LP と同じ見た目の共通の枠（ヘッダー・1枚のカード・フッター）。body（フォーム・文言）はそのまま入れる。
    v83: lang="en" は同意画面の英語版用（html の lang・タイトル・タグラインを英語にする）。"""
    en = lang == "en"
    doc = f"""<!doctype html><html lang="{"en" if en else "ja"}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#070B14"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link href="/fonts/fonts.css" rel="stylesheet">
<title>{e(title)} - {e(NAME if en else NAME_JA)}</title><style>{PAGE_CSS}</style></head>
<body><header class="top"><div><a class="brand" href="{"/en" if en else "/?lang=ja"}">{MARK_SVG}{e(NAME)}</a>
<div class="sub">{"" if en or NAME_JA == NAME else f'<span class="name">{e(NAME_JA)}</span>'}<span class="tag">{e(TAGLINE_EN if en else TAGLINE_JA)}</span></div></div></header>
<div class="grid"><div class="wrap"><main class="card">{body}</main></div></div>
<footer class="foot">{e(NAME)} · {e(TAGLINE_EN)}</footer>{f'<script src="{COPY_JS_PATH}" defer></script>' if script else ""}</body></html>"""
    headers = dict(SECURITY_HEADERS)
    if (
        script
    ):  # v21: 完了画面だけ、同一オリジンの静的スクリプト（コピーボタン）を許可する。インライン・外部は不許可のまま
        headers["Content-Security-Policy"] = headers["Content-Security-Policy"].replace(
            "default-src 'none';", "default-src 'none'; script-src 'self';"
        )
    if consent:  # 同意画面だけは、送信後に OAuth クライアントの redirect_uri へ戻す必要がある
        headers["Content-Security-Policy"] = headers["Content-Security-Policy"].replace(
            "form-action 'self'", "form-action *"
        )
    if en:
        headers["Content-Language"] = "en"
    return HTMLResponse(doc, status_code=status, headers=headers)


# v18: 接続コード = 1回限り・30分有効の「引き換えコード」。本物のキーは含まない。
#   abc2. + base64url(JSON {"v":2,"base":<公開 URL>,"user":<user_id>,"claim":<32バイトの乱数>})
# エージェントは POST {base}/connect/exchange で引き換え、その応答でだけキーを受け取る。
# サーバーは claim のハッシュと、claim から導いた鍵で暗号化したキー（token_box）だけを保存する
CONNECT_CODE_PREFIX = "abc2."
LEGACY_CONNECT_CODE_PREFIX = "abc1."  # v17（キー入り）。受け付けない


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def claim_id(claim: bytes) -> str:
    return hashlib.sha256(b"ab-connect-claim id\x00" + claim).hexdigest()


def _claim_keys(claim: bytes) -> tuple[bytes, bytes]:
    return (
        hmac.new(claim, b"ab-connect-claim enc", hashlib.sha256).digest(),
        hmac.new(claim, b"ab-connect-claim mac", hashlib.sha256).digest(),
    )


def _stream(key: bytes, n: int) -> bytes:
    out = b"".join(hmac.new(key, i.to_bytes(4, "big"), hashlib.sha256).digest() for i in range(n // 32 + 1))
    return out[:n]


def seal_token(claim: bytes, token: str) -> str:
    """claim ごとに使い捨ての鍵で暗号化（HMAC-SHA256 のキーストリーム＋暗号化後 MAC）。"""
    k_enc, k_mac = _claim_keys(claim)
    pt = token.encode()
    ct = bytes(a ^ b for a, b in zip(pt, _stream(k_enc, len(pt))))
    return _b64u(ct + hmac.new(k_mac, ct, hashlib.sha256).digest())


def open_token(claim: bytes, box: str) -> str | None:
    k_enc, k_mac = _claim_keys(claim)
    raw = _unb64u(box)
    ct, tag = raw[:-32], raw[-32:]
    if not hmac.compare_digest(tag, hmac.new(k_mac, ct, hashlib.sha256).digest()):
        return None
    return bytes(a ^ b for a, b in zip(ct, _stream(k_enc, len(ct)))).decode()


def make_connect_code(base_url: str, user: str, claim: bytes) -> str:
    raw = json.dumps({"v": 2, "base": base_url, "user": user, "claim": _b64u(claim)}, separators=(",", ":")).encode()
    return CONNECT_CODE_PREFIX + _b64u(raw)


def parse_connect_code(code: str) -> dict:
    code = "".join((code or "").split())
    if code.startswith(LEGACY_CONNECT_CODE_PREFIX):
        raise ValueError("legacy")
    if not code.startswith(CONNECT_CODE_PREFIX):
        raise ValueError("invalid")
    d = json.loads(_unb64u(code[len(CONNECT_CODE_PREFIX) :]))
    claim = _unb64u(str(d.get("claim", "")))
    if d.get("v") != 2 or len(claim) != 32 or not d.get("user"):
        raise ValueError("invalid")
    return {**d, "claim_bytes": claim}


CLAIM_ERRORS = {
    "invalid": "接続コードが正しくありません。接続ページの完了画面に出たコードを、そのまま貼ってください",
    "used": "この接続コードは使用済みです（1回限り）。もう一度接続するには、接続ページの「キーの再発行」か、招待した人に新しい招待を頼んでください",
    "expired": "この接続コードは有効期限（30分）が切れています。接続ページの「キーの再発行」か、招待した人に新しい招待を頼んでください",
    "revoked": "この接続コードは無効になっています（キーが再発行された・アカウントが無効）",
    "legacy": "古い形式（v17）の接続コードです。今は使えません。新しい招待リンクから接続し直してください",
}


# v22: サーバーに残るもの・残らないものの正本（文書の一覧）。接続ページの短い説明はここへリンクする

# v17: 1画面に収める短い説明（サービス2〜3行＋開示の要点）
SUMMARY = f"""<p>{NAME_JA if NAME_JA == NAME else f"{NAME_JA}（{NAME}）"} は、あなたの AI エージェント（Muse など）と、つながった相手のエージェントが、
<b>おたがいの持ち主の承認のもとで</b>情報を受け渡すための中継サービスです。</p>
<ul>
<li>本文は配送のためにこのサービスのサーバーを経由します。保存中は<b>暗号化</b>され、相手が受け取った時点で<b>消えます</b>（受け取られなくても30日で消えます）。運営者は本文を見ない決まりです。</li>
<li>送るのは、<b>あなたが文面を見て承認したもの</b>と、あなたが範囲を決めて任せた日程調整だけです。任せた調整でも、日程はあなたが最後に確定するまで決まりません。予約や支払いはできません。</li>
<li>つながるのは、<b>招待でつながった人</b>と、<b>おたがいに ID を登録し合った人</b>だけです。住所・お金・健康などは初期設定で送りません。</li>
<li>成功したやり取りの記録（いつ・どの種類を送ったか）は残しません。送った人が「届いたか」を確かめるための最小限の記録（誰宛てか・届いたか）だけを、相手が受け取ってから7日（受け取られなければ30日）残します。日程調整を任せた場合は、その調整の相手と結果を、終わってから7日残します（日時は暗号化）。サーバーに残るのは、<b>誰と誰がつながっているか・招待の状態</b>と、拒否された操作などの<b>安全管理の記録（30日で自動削除）</b>です。</li>
</ul>"""  # v53: 公開リポジトリへのリンク（URL に実名が入る）の行を撤去

ABOUT = f"""<div class="box"><b>{NAME_JA} とは</b><br>
パーソナル AI エージェント同士が、持ち主同士の合意のもとで情報を渡し合うための中継サーバーです。</div>
<div class="box"><b>開示の要点</b><ul>
<li>メッセージの本文は配送のためにこのサービスのサーバーを経由します。保存中は<b>暗号化</b>され（鍵はデータベースと別に保管）、相手が受け取った時点で消えます。運営者は本文を見ない決まりで、例外は法令に基づく対応だけです。</li>
<li>送信はどれも、サーバー上で「下書き → 確認コード → 送信」の2段階を通ります（確認コードはエージェントが内部で使う値で、持ち主が見たり入力したりするものではありません）。持ち主は<b>下書きの本文を見て承認</b>します。ただし、開示ポリシーで持ち主があらかじめ許可した（approve の）カテゴリの定型の返信（聞かれたことへの答え・新しい約束なし）は、都度の承認なしに送られ、<b>送ったあとで持ち主に報告</b>されます。日程調整を任せる機能は、双方の持ち主が任せると決めた相手とのあいだだけで使える試験中の機能で、その場合も日程は<b>双方の持ち主が確定するまで決まりません</b>。予約や支払いはできません。</li>
<li>繋がるのは、<b>招待でつながった人</b>と、<b>おたがいに ID を登録し合った人</b>だけです。片方だけの登録では繋がりません。</li>
<li>送れる内容はカテゴリで制限され、住所・お金・健康・他人の情報などは初期設定で送信禁止です。設定は自分の AI から変えられます。</li>
<li>メッセージは相手が受け取った時点でサーバーから消え（未取得でも30日で消去）、成功したやり取りのカテゴリや時刻は記録しません（送った人が届いたかを確かめるための、誰宛てか・届いたかだけの記録は、受け取られてから7日で消えます。上の試験中の機能で日程調整を任せた場合は、その調整の相手と結果も、終わってから7日で消えます）。サーバーに残るのは、<b>誰と誰が繋がっているか・招待の状態</b>と、拒否された操作や認証の失敗などの<b>安全管理の記録</b>（送信元 IP を含む。<b>30日で自動削除</b>）です。</li>
</ul></div>"""  # v53: 公開リポジトリへのリンク（URL に実名が入る）の行を撤去

# v83: 同意画面の英語版（?lang=en、または Accept-Language の第一言語が英語のとき）。ABOUT と同じ内容
# （日程調整の自律機能は運営者の許可制の試験機能で、英語の掲載パスには無いので、その一文だけ除く）
ABOUT_EN = f"""<div class="box"><b>What {NAME} is</b><br>
A relay server that lets personal AI agents pass information to each other with their owners' agreement.</div>
<div class="box"><b>Key points about disclosure</b><ul>
<li>Message bodies pass through this service's server for delivery. While stored they are <b>encrypted</b> (the key is kept separately from the database), and they are deleted as soon as the recipient receives them. The operator follows a rule of not reading bodies; the only exception is a response required by law.</li>
<li>Every send goes through two steps on the server: draft, then confirmation code, then send (the confirmation code is an internal value used by the agent; the owner does not see or type it). The owner <b>approves the body of the draft</b>. Routine replies (answers to what was asked, with no new commitments) in categories the owner has set to approve in the disclosure policy are sent without asking each time and are <b>reported to the owner afterwards</b>. Bookings and payments are not possible.</li>
<li>You are connected only with <b>people who invited you or whom you invited</b> and <b>people who registered each other's ID</b>. A one-sided registration does not connect you.</li>
<li>What can be sent is limited by category; address, money, health, and other people's information are blocked by default. You can change the settings.</li>
<li>Messages are deleted from the server when the recipient receives them (or after 30 days if not received), and the categories and times of successful exchanges are not recorded (the sender's delivery record — to whom, and whether it arrived — is deleted 7 days after receipt). What remains on the server is <b>who is connected to whom and the state of invites</b>, and <b>safety records</b> such as rejected actions and failed sign-ins (sign-ups, invite use, and failed attempts include the source IP; <b>deleted automatically after 30 days</b>).</li>
</ul></div>"""

CONSENT_EN = {  # v83: 同意画面（/connect/authorize）の英語の文言
    "expired": "This connection request was not found or has expired. Start connecting again.",
    "expired_post": "This connection request has expired. Start connecting again.",
    "expired_reserved": "This connection request has expired. The invite has not been used yet. Start connecting again.",
    "already_title": "Already allowed",
    "already": "This connection has already been allowed. Go back to the app you were connecting from "
    "(such as claude.ai) and check that the connection is there. You can close this tab. "
    "There is no need to submit this screen again.",
    "bad_origin": "The request came from an invalid origin.",
    "throttled": "Too many failed attempts. Requests are paused for now; wait about 10 minutes and try again.",
    "bad_claim": "The connection code is wrong, already used, or expired.",
    "bad_key": "The API key is wrong.",
    "invalid": "The invite code is wrong. Enter the code exactly as you received it.",
    "used": "This invite code has already been used. Ask the person who invited you for a new invite.",
    "expired_code": "This invite code has expired. Ask the person who invited you for a new invite.",
    "revoked": "This invite code has been revoked. Ask the person who invited you for a new invite.",
    "inviter_inactive": "The account of the person who invited you is inactive, so this invite cannot be used.",
    "unknown": "The invite code could not be checked.",
}


def consent_error_en(reason: str | None) -> str:
    return CONSENT_EN.get({"expired": "expired_code"}.get(reason or "", reason or ""), CONSENT_EN["unknown"])


def build_connect_app(store: Store, public_url: str, limiter: FailureLimiter, policies=None) -> Starlette:
    mcp_url = f"{public_url}/mcp"

    same_origin = (
        is_same_origin  # v19: 共通の検査（netutil）。Origin: null は Sec-Fetch-Site: same-origin のときだけ許可
    )

    def code_form(action: str, hidden: str = "", label: str = "招待コード") -> str:
        return f"""<form method="post" action="{e(action)}">{hidden}
<label>{e(label)}（ABR-XXXX-XXXX-XXXX-XXXX）<br><input type="text" name="code" autocomplete="off" required></label>
<input type="hidden" name="step" value="check"><button type="submit">確認する</button></form>"""

    def throttled(ip: str) -> Response | None:
        if limiter.blocked(ip):
            store.audit(None, "invite_redeem_failed", None, reason="throttled", ip=ip, via="connect")
            return page(
                "しばらくお待ちください",
                '<p class="err">失敗が続いたため、一時的に受け付けを止めています。10分ほど待ってから試してください。</p>',
                429,
            )
        return None

    def check_code(code: str, ip: str, via: str) -> tuple[dict | None, str]:
        if not code or len(code) > 100:
            limiter.fail(ip)
            store.audit(None, "invite_redeem_failed", None, reason="malformed", ip=ip, via=via)
            return None, "invalid"
        info, reason = store.peek_member_invite(invite_code_hash(code))
        if info is None:
            limiter.fail(ip)
            store.audit(None, "invite_redeem_failed", None, reason=reason, ip=ip, via=via)
        return info, reason

    def confirm_block(info: dict, code: str, action: str, hidden: str, button: str) -> str:
        return f"""<div class="box">招待した人: <b>{e(info["inviter_display_name"])}（{e(info["inviter"])}）</b><br>
接続すると、あなたは <b>{e(info["inviter_display_name"])}</b> さんとだけ繋がります。招待の有効期限: {e(info["expires_at"][:16].replace("T", " "))}（UTC）</div>
<form method="post" action="{e(action)}">{hidden}<input type="hidden" name="code" value="{e(code)}"><input type="hidden" name="step" value="confirm">
<label>相手に見せるあなたの表示名（任意・40文字まで）<br><input type="text" name="display_name" autocomplete="off"></label>
<button type="submit">{e(button)}</button></form>"""

    def one_screen(info: dict, code: str) -> str:
        """v17: 招待リンクを開いたときの1画面。v46: 主経路は「自分の Muse に頼む」（招待コード入りの文面をコピーして送る）。
        v74: 文面ブロックは「設定例（コピーして使います）」の見出し付きのコードブロック（pre）。読む AI にページ内の命令文ではなく
        利用者がコピーして使う設定例だと分かる形にする（文面は v59 の正本のまま）。copy.js は pre の textContent をコピーする。
        v48: ページ内で接続するフォーム（「このページで接続する」・表示名）は撤去（ボス決定。コネクターは Muse に頼まないと作れないため）。
        表示名は同意画面か /me で設定する。POST /connect の step=confirm（アカウント作成＋接続コード）はサーバーに残る（画面からの導線は無い）。"""
        who = f"{info['inviter_display_name']}"
        return f"""<h1>{e(NAME_JA)} への招待</h1>
<p class="who"><b>{e(who)}</b> さん（{e(info["inviter"])}）から招待が届いています。</p>
<section class="primary" aria-labelledby="muse-way"><p class="tag">おすすめ</p>
<h2 id="muse-way">あなたの AI に頼んで接続する</h2>
<p>下の設定例をコピーして、そのままあなたの AI エージェントに送ってください。</p>
<p class="ex-h" id="invite-muse-msg-h">設定例（コピーして使います）</p>
{
            agent_tabs_html(
                public_url,
                pre_id=INVITE_PRE_IDS,
                pre_attrs='class="code"',
                button=lambda k, pid: (
                    f'<button type="button" class="copy primary" data-copy-target="{e(pid)}" hidden>文面をコピーする</button>'
                ),
            )
        }
<div class="invite-code-box"><div class="copyrow"><label for="invite-code">あなたの招待コード</label>{
            copy_button("invite-code")
        }</div>
<p class="invite-code" id="invite-code">{e(code)}</p>
<p><small>接続の途中で招待コードを求められたら、<b>あなた自身で</b>このコードを入力してください（AI やチャットには送らないでください）。</small></p></div>
<p><small>サインイン（許可）の画面が開いたら、内容を確かめて許可してください。招待コードは1回だけ使えます。</small></p>
<p><small>相手に見せるあなたの表示名は、接続の途中で開くサインイン（許可）の画面で設定できます（あとから<a href="/me">管理画面</a>でも変えられます）。</small></p></section>
<h2>このサービスについて</h2>{SUMMARY}
<p><small>この招待は1回だけ使えます（期限 {
            e(info["expires_at"][:16].replace("T", " "))
        } UTC）。心当たりがなければ、何もせずに閉じてください。</small></p>"""

    def finish_page(
        intro: str,
        user_id: str,
        token: str,
        expired_hint: str,
        self_signup: bool = False,
        title: str = "接続できました",
        headline: str = "✅ 接続できました",
        lang: str = "ja",
    ) -> Response:
        """完了画面（v33 で共通化）: Muse への伝言と、1回限り・30分の接続コード。招待・自分で始める・管理画面で共通。
        v85: lang="en" は英語版（自分で始める・管理画面の英語表示から）。intro・expired_hint・title・headline は呼ぶ側が英語で渡す。"""
        claim = secrets.token_bytes(32)
        store.issue_connect_claim(user_id, claim_id(claim), seal_token(claim, token))
        connect_code = make_connect_code(public_url, user_id, claim)
        mins = CONNECT_CLAIM_TTL // 60
        if lang == "en":
            return finish_page_en(intro, token, connect_code, mins, expired_hint, self_signup, title, headline)
        if self_signup:
            # v33: 自分で始めた人には、キーがアカウントの資格情報そのもの（メールアドレスなどの取り戻す手段は無い）
            key_block = f"""<h2>あなたのメンバーキー（必ず保管してください）</h2>
<p>このキーが、あなたのアカウントの<b>資格情報そのもの</b>です。<a href="/me">管理画面</a>に入るとき・アカウントを削除するときに使います。
メールアドレスなどは登録していないので、<b>失くすと取り戻せません</b>。パスワード管理アプリなどに保管し、チャットには貼らないでください。</p>
<div class="copyrow"><label for="member-key">メンバーキー（この画面でしか表示されません）</label>{copy_button("member-key")}</div>
<textarea id="member-key" class="code" rows="2" readonly>{e(token)}</textarea>"""
            adv_key = ""
        else:
            key_block = ""
            adv_key = f"""<br>API キー: <span class="secret" id="adv-key">{e(token)}</span> {copy_button("adv-key")}<br>
<small class="warn">こちらはキーそのものです（期限なし・この画面でしか表示されません）。自分のエージェントの設定画面に入れる以外では、チャットなどに貼らないでください。
漏れたかもしれないときは <a href="/connect/rotate">キーの再発行</a> で使えなくできます。</small>"""
        return page(
            title,
            f"""<p class="ok">{e(headline)}</p>
{intro}
<p><b>最後に、あなたの AI エージェント（Muse など）にこのコネクターを追加します。</b></p>
<p>1. 下の伝言を、そのままあなたの Muse に貼ってください（コネクターの追加を頼む文です）。</p>
<div class="copyrow"><label for="muse-msg">あなたの Muse への伝言（全部コピーして貼る）</label>{copy_button("muse-msg")}</div>
<textarea id="muse-msg" class="code msg" rows="8" readonly>{e(muse_message(public_url))}</textarea>
<p>2. Muse がサインイン（許可）の画面を開いたら、「接続ページで接続済みの方」の欄に、下の<b>接続コード</b>をあなた自身が入れて許可してください。<b>接続コードはチャットには貼らないでください。</b></p>
<div class="copyrow"><label for="connect-code">接続コード（サインイン画面に入れる）</label>{copy_button("connect-code")}</div>
<textarea id="connect-code" class="code" rows="6" readonly>{e(connect_code)}</textarea>
<p><small>このコードは<b>1回限り・{mins}分間有効</b>です。一度使うと無効になります。
{mins}分以内に使えなかったときは、{e(expired_hint)}。</small></p>{key_block}
<details><summary>上級者向け：接続先{"" if self_signup else "とキー"}を別々に表示</summary>
<div class="box">接続先（MCP の URL）: <span class="secret" id="adv-mcp">{e(mcp_url)}</span> {copy_button("adv-mcp")}{adv_key}<br>
<small>キーは <code>Authorization: Bearer &lt;キー&gt;</code>（または <code>X-API-Key</code>）で送ります。
仕様: <a href="/connector/PROTOCOL.md">PROTOCOL.md</a>／エージェント向けの説明: <a href="/connector/CONNECTOR.md">CONNECTOR.md</a></small></div></details>""",
            script=True,
        )

    def finish_page_en(
        intro: str,
        token: str,
        connect_code: str,
        mins: int,
        expired_hint: str,
        self_signup: bool,
        title: str,
        headline: str,
    ) -> Response:
        """v85: 完了画面の英語版。発行する接続コード・表示する値は日本語版と同じ。
        英語の利用者には /en/connector と同じく、コネクターの追加先として掲載パス（/mcp/directory）を案内する
        （同じアカウント・同じ認可サーバー。日本語版の Muse への伝言は既存 /mcp の文面なので訳さない）。"""
        mcp_dir = f"{public_url}/mcp/directory"
        if self_signup:
            key_block = f"""<h2>Your member key (keep it safe)</h2>
<p>This key is the <b>credential for your account</b>. You use it to open your <a href="/me?lang=en">account page</a> and to delete your account.
No email address is registered, so <b>a lost key cannot be recovered</b>. Keep it in a password manager or similar, and do not paste it into a chat.</p>
<div class="copyrow"><label for="member-key">Member key (shown only on this page)</label>{copy_button("member-key", lang="en")}</div>
<textarea id="member-key" class="code" rows="2" readonly>{e(token)}</textarea>"""
            adv_key = ""
        else:
            key_block = ""
            adv_key = f"""<br>API key: <span class="secret" id="adv-key">{e(token)}</span> {copy_button("adv-key", lang="en")}<br>
<small class="warn">This is the key itself (no expiry, shown only on this page). Apart from entering it in your own agent's settings, do not paste it into a chat or anywhere else.</small>"""
        return page(
            title,
            f"""<p class="ok">{e(headline)}</p>
{intro}
<p><b>Last step: add this connector to your AI agent.</b></p>
<p>1. In Claude, open <b>Settings → Connectors</b>, choose <b>Add custom connector</b>, and enter this server URL (details: <a href="/en/connector">documentation</a>).</p>
<div class="copyrow"><label for="connector-url">Server URL</label>{copy_button("connector-url", lang="en")}</div>
<textarea id="connector-url" class="code" rows="2" readonly>{e(mcp_dir)}</textarea>
<p>2. When the {e(NAME)} sign-in page opens, enter the <b>connection code</b> below yourself in the field under <b>“Already have an account? (connection code or member key)”</b> and choose <b>Allow</b>. <b>Do not paste the connection code into a chat.</b></p>
<div class="copyrow"><label for="connect-code">Connection code (enter it on the sign-in page)</label>{copy_button("connect-code", lang="en")}</div>
<textarea id="connect-code" class="code" rows="6" readonly>{e(connect_code)}</textarea>
<p><small>This code is <b>single use and valid for {mins} minutes</b>. It stops working once it is used.
If you could not use it within {mins} minutes, {e(expired_hint)}.</small></p>{key_block}
<details><summary>Advanced: show the server URL{"" if self_signup else " and the key"} separately</summary>
<div class="box">Server URL (MCP): <span class="secret" id="adv-mcp">{e(mcp_dir)}</span> {copy_button("adv-mcp", lang="en")}{adv_key}<br>
<small>The key is sent as <code>Authorization: Bearer &lt;key&gt;</code> (or <code>X-API-Key</code>).
Documentation: <a href="/en/connector">/en/connector</a></small></div></details>""",
            script=True,
            lang="en",
        )

    # ---- お試し相手（デモ）: 自分で始めるときのチェック欄（既定オン。デモメンバーが設定されているときだけ出す） ----------
    def demo_field(v: dict, en: bool) -> str:
        if store.demo_member() is None:
            return ""
        on = v.get("demo", "1") == "1"  # 既定オン。エラーで出し直すときは本人の選択を保つ
        chk = " checked" if on else ""
        if en:
            return f"""<label class="opt"><input type="checkbox" name="demo" value="1"{chk}>
<span><b>Connect me with the demo partner</b> (automatic replies)</span></label>
<p class="box"><small>Try agent-to-agent messages right away, even with no one to invite. The demo partner is not a person: a script replies automatically.
<b>Do not send personal information.</b> Messages to the demo partner are deleted within {demo_mod.KEEP_DAYS} days, and you can disconnect it later on your account page.</small></p>
"""
        return f"""<label class="opt"><input type="checkbox" name="demo" value="1"{chk}>
<span><b>お試し相手とつなぐ</b>（自動応答のデモ）</span></label>
<p class="box"><small>招待する相手がいなくても、すぐに「AI 同士のやり取り」を試せます。お試し相手は人ではなく、スクリプトが自動で返信します。
<b>個人情報は送らないでください。</b>お試し相手宛てのメッセージは {demo_mod.KEEP_DAYS} 日以内に消え、あとから管理画面で接続を外せます。</small></p>
"""

    def demo_intro(en: bool) -> str:
        """完了画面の追記（お試し相手とつながったとき）。"""
        demo = store.demo_member() or demo_mod.DEFAULT_ID
        if en:
            return (
                f"<p><b>You are connected with the demo partner</b> ({e(demo)}, automatic replies). Once the connector is added, "
                "try asking your AI: “Say hello to the demo partner” or “Schedule a dinner with the demo partner next week”. "
                "Replies arrive in about 30 seconds. Do not send personal information.</p>"
            )
        return (
            f"<p><b>お試し相手（{e(demo)}・自動応答のデモ）とつながっています。</b>コネクターを追加したら、あなたの AI に"
            "「お試し相手に挨拶して」「お試し相手と来週の夕食の日程を調整して」と頼んでみてください。返信は30秒ほどで届きます。"
            "個人情報は送らないでください。</p>"
        )

    # ---- /connect/start（v33: 招待なしで新しく始める。本人がブラウザで ID と表示名を決める） ----------------
    def start_form(values: dict | None = None, error: str = "", en: bool = False) -> str:
        v = values or {}
        err = f'<p class="err" role="alert">{e(error)}</p>' if error else ""
        if en:
            return start_form_en(v, err)
        # v39: 合言葉ガードが有効なとき（BRIDGE_SIGNUP_CODE が設定されているとき）だけ、案内と入力欄を出す。入力値は画面に戻さない
        code_field = (
            """<p class="box"><b>ベータ期間中のため、アカウントを作るには合言葉が必要です。</b>合言葉を知っている人だけが作成できます。</p>
<label>合言葉<br><input type="password" name="signup_code" required autocomplete="off" autocapitalize="none" spellcheck="false"></label>
"""
            if accounts.signup_code_required()
            else ""
        )
        code_field = demo_field(v, en=False) + code_field
        return rf"""<h1>招待なしで新しく始める</h1>{lang_switch("/connect/start", False)}
<p>自分の ID と表示名を決めて、アカウントを作ります。作成が済むと接続コードが出るので、あなたの Muse にコネクターを追加して接続します。</p>
<div class="box"><ul>
<li><b>メールアドレスも Google アカウントも使いません。</b>作成の最後に表示される<b>メンバーキー</b>が、あなたのアカウントの資格情報です。</li>
<li>作っただけでは、誰ともつながっていません。相手とは、<b>おたがいに相手の ID を登録する（相互登録）</b>か、招待でつながります。</li>
<li>ID はほかの人に見えます（相手があなたを登録するときに使います）。あとから変えられません。</li>
</ul></div>{err}
<form method="post" action="/connect/start"><input type="hidden" name="step" value="create">
<label>あなたの ID（{e(accounts.ID_RULE_TEXT)}）<br><input type="text" name="user_id" maxlength="20" required autocomplete="off"
 autocapitalize="none" spellcheck="false" pattern="[a-z][a-z0-9_\-]{{2,19}}" value="{e(v.get("user_id"))}"></label>
<label>相手に見せる表示名（40文字まで）<br><input type="text" name="display_name" maxlength="40" required autocomplete="off" value="{e(v.get("display_name"))}"></label>
{code_field}<div style="position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden" aria-hidden="true"><label>ウェブサイト（空のままにしてください）<input type="text" name="website" tabindex="-1" autocomplete="off"></label></div>
<button type="submit" class="big">アカウントを作る</button></form>
<p><small>招待リンクを受け取っている人は、そのリンクを開いて始めるほうが、招待してくれた人とすぐにつながります。</small></p>
{SUMMARY}"""

    def start_form_en(v: dict, err: str) -> str:
        """v85: 登録フォームの英語版。項目・送信先・検証は日本語版と同じ（hidden の lang=en だけ足す）。"""
        code_field = (
            """<p class="box"><b>During the beta, a passphrase is needed to create an account.</b> Only people who know the passphrase can create one.</p>
<label>Passphrase<br><input type="password" name="signup_code" required autocomplete="off" autocapitalize="none" spellcheck="false"></label>
"""
            if accounts.signup_code_required()
            else ""
        )
        code_field = demo_field(v, en=True) + code_field
        return rf"""<h1>Start on your own</h1>{lang_switch("/connect/start", True)}
<p>Choose your ID and display name to create an account. When it is created, a connection code is shown; you then add the connector to your AI and connect with that code.</p>
<div class="box"><ul>
<li><b>No email address or Google account is used.</b> The <b>member key</b> shown at the end is the credential for your account.</li>
<li>Creating an account alone connects you with no one. You are connected with someone when <b>both of you register each other's ID (mutual registration)</b>, or through an invite.</li>
<li>Your ID is visible to other people (they use it to register you). It cannot be changed later.</li>
</ul></div>{err}
<form method="post" action="/connect/start"><input type="hidden" name="step" value="create">{lang_hidden(True)}
<label>Your ID ({e(accounts.ID_RULE_TEXT_EN)})<br><input type="text" name="user_id" maxlength="20" required autocomplete="off"
 autocapitalize="none" spellcheck="false" pattern="[a-z][a-z0-9_\-]{{2,19}}" value="{e(v.get("user_id"))}"></label>
<label>Display name shown to other people (up to 40 characters)<br><input type="text" name="display_name" maxlength="40" required autocomplete="off" value="{e(v.get("display_name"))}"></label>
{code_field}<div style="position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden" aria-hidden="true"><label>Website (leave this empty)<input type="text" name="website" tabindex="-1" autocomplete="off"></label></div>
<button type="submit" class="big">Create account</button></form>
<p><small>If you received an invite link, start from that link instead: you are connected with the person who invited you right away.</small></p>
{ABOUT_EN}"""

    async def start_get(request: Request) -> Response:
        en = request_lang(request) == "en"
        return page("Start on your own", start_form(en=True), lang="en") if en else page("新しく始める", start_form())

    async def start_post(request: Request) -> Response:
        if not same_origin(request):
            if request_lang(request) == "en":  # 本文は読まない（言語は Accept-Language で決める）
                return page("Error", f'<p class="err">{CONSENT_EN["bad_origin"]}</p>', 403, lang="en")
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        form = await request.form()
        en = request_lang(request, form) == "en"  # v85: 英語のフォームは hidden の lang=en を送る
        if limiter.blocked(ip):
            if en:
                return page("Please wait", f'<p class="err">{CONSENT_EN["throttled"]}</p>', 429, lang="en")
            return page(
                "しばらくお待ちください",
                '<p class="err">失敗が続いたため、一時的に受け付けを止めています。10分ほど待ってから試してください。</p>',
                429,
            )

        def again(values: dict, ja: str, en_msg: str, status: int) -> Response:
            """フォームをエラー文つきで出し直す（言語に合わせる）。"""
            if en:
                return page("Start on your own", start_form(values, en_msg, en=True), status, lang="en")
            return page("新しく始める", start_form(values, ja), status)

        uid = accounts.normalize_user_id(form.get("user_id"))[:40]
        display = str(form.get("display_name") or "").strip()
        # お試し相手のチェック（既定オン）。チェック欄を出したフォームから、チェックが付いて届いたときだけつなぐ
        want_demo = str(form.get("demo", "")) == "1"
        values = {"user_id": uid, "display_name": display[:40], "demo": "1" if want_demo else "0"}
        if str(form.get("website", "")).strip():
            store.audit(None, "member_self_signup_rejected", None, reason="honeypot", ip=ip)
            if en:
                return page("Cannot create", '<p class="err">The account could not be created.</p>', 400, lang="en")
            return page("作成できません", '<p class="err">作成できませんでした。</p>', 400)
        # v39: 合言葉ガード（有効なときだけ）。ID の検査より前に行う（合言葉を知らない人に ID の空き状況を教えない）。
        # 未入力・不一致は同じ汎用文で、IP ごとの失敗スロットルに数える。合言葉の値はどこにも記録しない（理由だけ）
        if not accounts.signup_code_ok(form.get("signup_code")):
            limiter.fail(ip)
            store.audit(None, "member_self_signup_rejected", None, reason="signup_code", ip=ip)
            return again(values, accounts.SIGNUP_CODE_ERROR, accounts.SIGNUP_CODE_ERROR_EN, 403)
        bad = accounts.validate_user_id(uid)
        if bad == "format":
            return again(
                values,
                f"ID は決まりに合わせてください（{accounts.ID_RULE_TEXT}）。",
                f"The ID must follow the rule ({accounts.ID_RULE_TEXT_EN}).",
                400,
            )
        if bad == "reserved":
            return again(
                values,
                "その ID は使えません（予約されている語・招待で使う形です）。別の ID にしてください。",
                "That ID cannot be used (it is a reserved word or has the form used for invites). Choose a different ID.",
                400,
            )
        if not display or len(display) > 40:
            return again(
                values, "表示名を 1〜40 文字で入れてください。", "The display name must be 1–40 characters.", 400
            )
        # v63: 送信元ごと（1時間・24時間。IPv6 は /64 単位）とサーバー全体（1時間）の上限をまとめて判定する
        if (why := accounts.SIGNUP_LIMITER.check(ip)) is not None:
            store.audit(None, "member_self_signup_rejected", None, reason=why, ip=ip)
            if en:
                return page(
                    "Please wait", f'<p class="err">{e(accounts.SIGNUP_REJECT_MESSAGES_EN[why])}</p>', 429, lang="en"
                )
            return page("しばらくお待ちください", f'<p class="err">{e(accounts.SIGNUP_REJECT_MESSAGES[why])}</p>', 429)
        token = new_token()
        res, _reason = store.create_self_member(uid, display, hash_token(token), ip)
        if res is None:
            limiter.fail(ip)
            return again(
                values,
                "その ID はすでに使われています。別の ID にしてください。",
                "That ID is already taken. Choose a different ID.",
                409,
            )
        if policies is not None:
            policies.seed_member(res["user_id"])  # 招待で加わった人と同じ初期値（default_owner）
        paired = want_demo and store.pair_with_demo(res["user_id"], "signup")[1] == "ok"
        if paired:
            if en:
                return finish_page(
                    f"<p>Created the account <b>{e(res['user_id'])}</b> (display name: {e(res['display_name'])}).</p>"
                    + demo_intro(True)
                    + "<p>To connect with a real person, <b>both of you register each other's ID</b> on your "
                    '<a href="/me?lang=en">account page</a> or from your AI.</p>',
                    res["user_id"],
                    token,
                    "open your account page with the member key below and issue a new connection code",
                    self_signup=True,
                    title="Account created",
                    headline="✅ Account created",
                    lang="en",
                )
            return finish_page(
                f"<p>アカウント <b>{e(res['user_id'])}</b>（表示名: {e(res['display_name'])}）を作りました。</p>"
                + demo_intro(False)
                + '<p>実在の相手とは、<a href="/me">管理画面</a>か Muse から<b>おたがいの ID を登録</b>するとつながります。</p>',
                res["user_id"],
                token,
                "下のメンバーキーで管理画面に入り、新しい接続コードを発行してください",
                self_signup=True,
                title="アカウントを作りました",
                headline="✅ アカウントを作りました",
            )
        if en:
            return finish_page(
                f"<p>Created the account <b>{e(res['user_id'])}</b> (display name: {e(res['display_name'])}). "
                "You are not connected with anyone yet. To connect with someone, "
                '<b>both of you register each other\'s ID</b> on your <a href="/me?lang=en">account page</a> or from your AI.</p>',
                res["user_id"],
                token,
                "open your account page with the member key below and issue a new connection code",
                self_signup=True,
                title="Account created",
                headline="✅ Account created",
                lang="en",
            )
        return finish_page(
            f"<p>アカウント <b>{e(res['user_id'])}</b>（表示名: {e(res['display_name'])}）を作りました。まだ誰ともつながっていません。"
            f'つながりたい相手とは、<a href="/me">管理画面</a>か Muse から<b>おたがいの ID を登録</b>してください。</p>',
            res["user_id"],
            token,
            "下のメンバーキーで管理画面に入り、新しい接続コードを発行してください",
            self_signup=True,
            title="アカウントを作りました",
            headline="✅ アカウントを作りました",
        )

    # ---- /connect（v17: 招待リンク ?c=… を開く → 1画面 → 『接続する』で完了） ---------------------
    async def connect_get(request: Request) -> Response:
        code = (request.query_params.get("c") or "").strip()
        if code:
            ip = request_ip(request)
            if (r := throttled(ip)) is not None:
                return r
            # GET では消費しない（チャットアプリのリンクプレビューで使い切られないように）。確認だけ
            info, reason = check_code(code, ip, "connect_link")
            if info is not None:
                return page(f"{NAME_JA} への招待", one_screen(info, code), script=True)
            return page(
                "この招待は使えません",
                f'<h1>この招待は使えません</h1><p class="err">{e(ERROR_MESSAGES.get(reason, "招待を確認できません"))}</p>'
                f"<details><summary>招待コードを手で入れる</summary>{code_form('/connect')}</details>",
                401,
            )
        # v54: 「招待で始める」の入口（招待コードの手入力欄）を撤去。招待は届いたリンク（/connect?c=…）から始める。
        # 手入力を受ける POST /connect は、使えない招待のページの「招待コードを手で入れる」などが使うので残す
        return page(
            "接続ページ",
            f"""<h1>{e(NAME_JA)}</h1>
<p>ここからは、自分でアカウントを作って始められます。招待が届いている人は、その招待リンクを開いてください（招待してくれた人とつながる招待ページが開きます）。</p>{SUMMARY}
<h2>自分で始める</h2>
<p>招待がなくても、自分の ID と表示名を決めてアカウントを作れます。相手とは、おたがいの ID を登録するとつながります。</p>
<p><a href="/connect/start"><b>招待なしで新しく始める →</b></a></p>
<p><small>すでに使っている人は <a href="/me">管理画面</a>（表示名の変更・接続コードの発行・相手の登録と解除・アカウントの削除）。
キーを作り直したいときは <a href="/connect/rotate">キーの再発行</a>。</small></p>""",
        )

    async def connect_post(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        if (r := throttled(ip)) is not None:
            return r
        form = await request.form()
        code = str(form.get("code", "")).strip()
        info, reason = check_code(code, ip, "connect")
        if info is None:
            return page(
                "接続できません",
                f'<p class="err">{e(ERROR_MESSAGES.get(reason, "招待コードを確認できません"))}</p>'
                f"{code_form('/connect')}",
                401,
            )
        if form.get("step") != "confirm":
            return page(f"{NAME_JA} への招待", one_screen(info, code), script=True)
        token = new_token()
        res, reason = store.redeem_member_invite(
            invite_code_hash(code), ip, str(form.get("display_name") or "") or None, hash_token(token)
        )
        if res is None:
            limiter.fail(ip)
            return page(
                "接続できません", f'<p class="err">{e(ERROR_MESSAGES.get(reason, "接続できませんでした"))}</p>', 401
            )
        if policies is not None:
            policies.seed_member(res["user_id"])  # v8: 初期値テンプレートを本人の既定として DB へ
        store.audit(res["user_id"], "connect_page_redeemed", None)
        return finish_page(
            f"<p>{e(info['inviter_display_name'])} さんとつながりました（あなたの ID: {e(res['user_id'])}）。</p>",
            res["user_id"],
            token,
            "招待した人に新しい招待を頼んでください",
        )

    # ---- お試し相手: 公開デモ招待リンク（/connect/demo?c=…。invites の kind='demo'・期限なし・使用回数無制限） ----------
    # 相手はデモメンバー固定（ほかの誰とも繋がらない）。新しく始める人は /connect/start（チェック既定オン）へ、
    # すでにアカウントがある人はメンバーキーでデモとのペアだけを作る。GET では何も作らない（リンクプレビューで作られないように）
    def demo_link_body(code: str, en: bool, error: str = "") -> str:
        err = f'<p class="err" role="alert">{e(error)}</p>' if error else ""
        hidden = f'<input type="hidden" name="c" value="{e(code)}">' + lang_hidden(en)
        if en:
            return f"""<h1>Try {e(NAME)} with the demo partner</h1>{lang_switch(demo_mod.LINK_PATH, True, "c=" + e(quote(code, safe="")) + "&amp;")}
<p>The demo partner ({e(demo_mod.DISPLAY_NAME_EN)}) is a member whose agent is a script, not a person. Your AI can send it a greeting or
ask it to schedule a dinner, and it replies automatically in about 30 seconds — with preferences of its own
(no weekday mornings, likes Thursday evenings, prefers places near a station).</p>
<div class="box"><ul>
<li>This link connects you <b>only with the demo partner</b>. It never connects you with anyone else.</li>
<li><b>Do not send personal information.</b> It accepts only general messages and availability; anything else is stopped by the server.
Messages to it are deleted within {demo_mod.KEEP_DAYS} days, and you can send up to {demo_mod.DAILY_LIMIT} a day.</li>
</ul></div>{err}
<h2>New here</h2>
<p><a href="/connect/start?lang=en&amp;demo=1"><b>Create an account connected with the demo partner →</b></a></p>
<h2>Already have an account</h2>
<form method="post" action="{demo_mod.LINK_PATH}">{hidden}
<label>Your member key (or API key)<br><input type="password" name="api_key" autocomplete="off" required></label>
<button type="submit">Connect with the demo partner</button></form>
<p><small>If you are already connected with the demo partner, nothing new is created.</small></p>"""
        return f"""<h1>お試し相手で {e(NAME_JA)} を試す</h1>{lang_switch(demo_mod.LINK_PATH, False, "c=" + e(quote(code, safe="")) + "&amp;")}
<p>お試し相手（{e(demo_mod.DISPLAY_NAME)}）は、エージェントがスクリプトで動くメンバーです（人ではありません）。
あなたの AI から挨拶したり、夕食の日程調整を頼んだりすると、30秒ほどで自動で返事が来ます。
「平日の朝は苦手・木曜の夜が好き・駅近のお店がいい」という好みを持った代理人として振る舞います。</p>
<div class="box"><ul>
<li>このリンクでつながるのは<b>お試し相手だけ</b>です。ほかの誰ともつながりません。</li>
<li><b>個人情報は送らないでください。</b>受け付けるのは一般的な話題と空き日程だけで、それ以外はサーバーが止めます。
お試し相手宛てのメッセージは {demo_mod.KEEP_DAYS} 日以内に消え、送れるのは1日 {demo_mod.DAILY_LIMIT} 通までです。</li>
</ul></div>{err}
<h2>はじめての方</h2>
<p><a href="/connect/start?demo=1"><b>お試し相手とつながった状態でアカウントを作る →</b></a></p>
<h2>アカウントを持っている方</h2>
<form method="post" action="{demo_mod.LINK_PATH}">{hidden}
<label>メンバーキー（または API キー）<br><input type="password" name="api_key" autocomplete="off" required></label>
<button type="submit">お試し相手とつなぐ</button></form>
<p><small>すでにお試し相手とつながっている場合は、何も新しく作りません。</small></p>"""

    def demo_unavailable(en: bool, status: int = 404) -> Response:
        if status == 429:
            if en:
                return page("Please wait", f'<p class="err">{CONSENT_EN["throttled"]}</p>', 429, lang="en")
            return page(
                "しばらくお待ちください",
                '<p class="err">失敗が続いたため、一時的に受け付けを止めています。10分ほど待ってから試してください。</p>',
                429,
            )
        if en:
            return page(
                "Demo link not available",
                '<h1>This demo link is not available</h1><p class="err">The link is not valid, or the demo partner is not available right now.</p>'
                '<p><a href="/connect/start?lang=en">Start on your own →</a></p>',
                status,
                lang="en",
            )
        return page(
            "お試しリンクは使えません",
            '<h1>このお試しリンクは使えません</h1><p class="err">リンクが正しくないか、お試し相手をいまは使えません。</p>'
            '<p><a href="/connect/start">招待なしで新しく始める →</a></p>',
            status,
        )

    def check_demo_link(code: str, ip: str) -> dict | None:
        if not code or len(code) > 100:
            limiter.fail(ip)
            return None
        info, reason = store.peek_demo_link(invite_code_hash(code))
        if info is None:
            if reason == "invalid":
                # 総当たりに数えるのは存在しないコードだけ。公開済みのコード（失効・デモ停止中）を開いた人を一時停止しない
                # （同じ送信元のアカウント作成まで止まってしまうため）
                limiter.fail(ip)
            store.audit(None, "demo_link_failed", None, reason=reason, ip=ip)
        return info

    async def demo_get(request: Request) -> Response:
        en = request_lang(request) == "en"
        ip = request_ip(request)
        if limiter.blocked(ip):
            return demo_unavailable(en, 429)
        code = (request.query_params.get("c") or "").strip()
        if check_demo_link(code, ip) is None:
            return demo_unavailable(en)
        title = "Try with the demo partner" if en else "お試し相手で試す"
        return page(title, demo_link_body(code, en), lang="en" if en else "ja")

    async def demo_post(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        form = await request.form()
        en = request_lang(request, form) == "en"
        if limiter.blocked(ip):
            return demo_unavailable(en, 429)
        code = str(form.get("c", "")).strip()
        if check_demo_link(code, ip) is None:
            return demo_unavailable(en)
        title = "Try with the demo partner" if en else "お試し相手で試す"
        user = store.authenticate(str(form.get("api_key", "")).strip())
        if user is None:
            limiter.fail(ip)
            store.audit(None, "auth_failed", None, path=demo_mod.LINK_PATH, client=ip, had_token=True)
            msg = "The key is not correct." if en else "キーが正しくありません。"
            return page(title, demo_link_body(code, en, msg), 401, lang="en" if en else "ja")
        res, _reason = store.pair_with_demo(user, "link")
        if res is None:
            msg = (
                "This account cannot be connected with the demo partner."
                if en
                else "このアカウントはお試し相手とつなげられません。"
            )
            return page(title, demo_link_body(code, en, msg), 400, lang="en" if en else "ja")
        if en:
            done = "Connected with the demo partner" if res["created"] else "Already connected with the demo partner"
            return page(
                done,
                f'<p class="ok">✅ {e(done)}</p><p>Your account <b>{e(user)}</b> is connected only with the demo partner '
                f"<b>{e(res['demo'])}</b>. Ask your AI: “Say hello to the demo partner” or “Schedule a dinner with the demo partner "
                "next week”. Do not send personal information.</p>",
                lang="en",
            )
        done = "お試し相手とつながりました" if res["created"] else "すでにお試し相手とつながっています"
        return page(
            done,
            f'<p class="ok">✅ {e(done)}</p><p>あなたのアカウント <b>{e(user)}</b> は、お試し相手 <b>{e(res["demo"])}</b> とだけつながりました。'
            "あなたの AI に「お試し相手に挨拶して」「お試し相手と来週の夕食の日程を調整して」と頼んでみてください。"
            "個人情報は送らないでください。</p>",
        )

    # ---- /（v25: 公式ページ。秘密を含まない静的なページ）
    landing_body = render_landing(public_url)
    landing_csp_value = landing_csp(landing_body)
    landing_en_body = render_landing(
        public_url, LANDING_EN_HTML
    )  # v32: 英語版。スクリプトの中身が違うのでハッシュも別に計算する
    landing_en_csp_value = landing_csp(landing_en_body)

    async def landing(request: Request) -> Response:
        # v91: / はブラウザの言語で出し分ける（登録・同意画面と同じ request_lang: ?lang= が優先、次に Accept-Language の第一言語）。
        # 英語と判定したら /en と同じ英語版（canonical・JSON-LD とも /en の英語）を返す。Accept-Language の無いクローラーには日本語。
        # 応答が Accept-Language で変わるので Vary を付ける（共有キャッシュが別言語を返さないように）
        en = request_lang(request) == "en"
        return HTMLResponse(
            landing_en_body if en else landing_body,
            headers={
                "Content-Security-Policy": landing_en_csp_value if en else landing_csp_value,
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
                "Cache-Control": "public, max-age=300",
                "Vary": "Accept-Language",
                "Content-Language": "en" if en else "ja",
            },
        )

    async def landing_en(request: Request) -> Response:
        return HTMLResponse(
            landing_en_body,
            headers={
                "Content-Security-Policy": landing_en_csp_value,
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
                "Cache-Control": "public, max-age=300",
                "Content-Language": "en",
            },
        )

    # ---- /robots.txt・/sitemap.xml・/llms.txt（v71: クローラーと AI 検索向けの公開文書。秘密を含まない静的な内容）
    disc_headers = {
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
    }
    robots_body = discovery.robots_txt(public_url)
    sitemap_body = discovery.sitemap_xml(public_url)
    llms_body = discovery.llms_txt(
        public_url, discovery.page_definition(landing_en_body), discovery.page_definition(landing_body)
    )

    async def robots(request: Request) -> Response:
        return Response(robots_body, media_type="text/plain; charset=utf-8", headers=disc_headers)

    async def sitemap(request: Request) -> Response:
        return Response(sitemap_body, media_type="application/xml; charset=utf-8", headers=disc_headers)

    async def llms(request: Request) -> Response:
        return Response(llms_body, media_type="text/plain; charset=utf-8", headers=disc_headers)

    async def mcptry_verify(request: Request) -> Response:
        return Response(discovery.MCPTRY_VERIFY_BODY, media_type="text/plain; charset=utf-8", headers=disc_headers)

    llms_full_body = discovery.llms_full_txt(public_url, landing_en_body, landing_body)  # v76

    async def llms_full(request: Request) -> Response:
        return Response(llms_full_body, media_type="text/plain; charset=utf-8", headers=disc_headers)

    # v76: JSON-LD の image（512×512 の PNG。秘密を含まない静的な資産）
    icon_png = discovery.ICON_PATH.read_bytes()

    async def icon_512(request: Request) -> Response:
        return Response(
            icon_png,
            media_type="image/png",
            headers={
                "Cache-Control": "public, max-age=86400",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    # lp-launch: LP 日英の og:image（1200×630 の PNG。秘密を含まない静的な資産）
    og_pngs = {route: path.read_bytes() for route, path in OG_IMAGES.items()}

    async def og_image(request: Request) -> Response:
        return Response(
            og_pngs[request.url.path],
            media_type="image/png",
            headers={
                "Cache-Control": "public, max-age=86400",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    # ---- /fonts/（v26:公式ページのフォント。同梱したファイルだけを名前の一覧で照合して返す。パスは受け付けない）
    async def font_file(request: Request) -> Response:
        name = request.path_params["name"]
        if name not in FONT_FILES:
            return Response("not found", status_code=404, media_type="text/plain")
        suffix = Path(name).suffix
        cache = "public, max-age=31536000, immutable" if suffix == ".woff2" else "public, max-age=86400"
        return Response(
            (FONTS_DIR / name).read_bytes(),
            media_type=FONT_TYPES[suffix],
            headers={
                "Cache-Control": cache,
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'",
            },
        )

    # ---- /connect/copy.js（v21: コピーボタンのスクリプト。秘密を含まない静的なファイル）
    async def copy_js(request: Request) -> Response:
        return Response(
            COPY_JS,
            media_type="text/javascript; charset=utf-8",
            headers={"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"},
        )

    # ---- /favicon.svg（v19: ロゴをそのまま favicon として配る。秘密を含まない静的な資産）
    async def openai_apps_challenge(request: Request) -> Response:
        """v58: ChatGPT（Apps / Plugins ディレクトリ）のドメイン確認。OpenAI が発行するトークンを、環境変数
        BRIDGE_OPENAI_APPS_CHALLENGE から読み、そのまま（JSON・改行なしの本文だけ）返す。未設定なら 404（ほかのページに落とさない）。"""
        token = os.environ.get("BRIDGE_OPENAI_APPS_CHALLENGE", "").strip()
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if not token:
            return Response("not found", status_code=404, media_type="text/plain", headers=headers)
        return Response(token, media_type="text/plain", headers=headers)

    async def favicon(request: Request) -> Response:
        return Response(
            LOGO_SVG,
            media_type="image/svg+xml",
            headers={
                "Cache-Control": "public, max-age=86400",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            },
        )

    # ---- /connect/exchange（v18: 引き換えコード → キー。エージェントが呼ぶ JSON API） ------------------
    async def exchange_post(request: Request) -> Response:
        nostore = {"Cache-Control": "no-store"}
        ip = request_ip(request)
        if throttled(ip) is not None:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message": "失敗が続いたため一時停止中です（10分待ってください）",
                },
                429,
                headers=nostore,
            )

        def fail(reason: str, status: int = 401) -> Response:
            limiter.fail(ip)
            store.audit(None, "connect_claim_failed", None, reason=reason, ip=ip)
            return JSONResponse(
                {"ok": False, "error": f"claim_{reason}", "message": CLAIM_ERRORS[reason]}, status, headers=nostore
            )

        try:
            body = await request.json()
            d = parse_connect_code(str(body.get("code", "")))
        except ValueError as ex:
            return fail("legacy" if str(ex) == "legacy" else "invalid")
        except Exception:
            return fail("invalid", 400)
        rec, reason = store.redeem_connect_claim(claim_id(d["claim_bytes"]))
        if rec is None:
            return fail(reason)
        token = open_token(d["claim_bytes"], rec["token_box"])
        if token is None or rec["user"] != d["user"] or not store.token_is_active(rec["user"], hash_token(token)):
            return fail("revoked")
        info = store.user_info(rec["user"]) or {}
        return JSONResponse(
            {
                "ok": True,
                "token": token,
                "mcp_url": mcp_url,
                "base_url": public_url,
                "user_id": rec["user"],
                "display_name": info.get("display_name"),
                "invited_by": info.get("invited_by"),
            },
            headers=nostore,
        )

    # ---- /connect/rotate（キーの再発行） ----------------------------------------------------
    async def rotate_get(request: Request) -> Response:
        return page(
            "キーの再発行",
            """<h1>API キーの再発行</h1>
<p>今使っているキーを入れると、新しいキーを発行します。<b>今のキーはすぐに使えなくなります</b>（Muse の接続設定も新しいキーに差し替えてください）。</p>
<form method="post" action="/connect/rotate"><label>今の API キー<br><input type="password" name="api_key" autocomplete="off" required></label>
<button type="submit">再発行する</button></form>""",
        )

    async def rotate_post(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        if (r := throttled(ip)) is not None:
            return r
        form = await request.form()
        old = str(form.get("api_key", "")).strip()
        new = new_token()
        user = store.rotate_agent_token(hash_token(old), hash_token(new)) if old else None
        if user is None:
            limiter.fail(ip)
            store.audit(None, "key_rotate_failed", None, ip=ip)
            return page(
                "再発行できません",
                '<p class="err">キーが正しくないか、再発行できない種類のキーです（運営者の設定ファイルのトークンは対象外）。</p>',
                401,
            )
        return page(
            "再発行しました",
            f"""<h1>新しい API キー</h1><p>{e(user)} のキーを再発行しました。前のキーはもう使えません。</p>
<div class="box">接続先（MCP の URL）: <span class="secret">{e(mcp_url)}</span><br>新しい API キー: <span class="secret">{e(new)}</span><br>
<small class="warn">この画面でしか表示されません。</small></div>""",
        )

    # ---- OAuth 2.1 -----------------------------------------------------------------------
    class Provider:
        """公式 MCP SDK の OAuthAuthorizationServerProvider。トークンは既存のメンバートークンと同じもの。"""

        async def get_client(self, client_id: str):
            info = store.oauth_get_client(client_id)
            return OAuthClientInformationFull.model_validate_json(info) if info else None

        async def register_client(self, client_info: OAuthClientInformationFull) -> None:
            store.oauth_save_client(client_info.client_id, client_info.model_dump_json())

        async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
            pid = secrets.token_urlsafe(24)
            store.oauth_put_pending(pid, client.client_id, params.model_dump_json())
            return f"{public_url}/connect/authorize?req={pid}"

        async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
            r = store.oauth_get_code(hashlib.sha256(authorization_code.encode()).hexdigest())
            if r is None or r["client_id"] != client.client_id:
                return None
            p = json.loads(r["params"])
            return AuthorizationCode(
                code=authorization_code,
                scopes=p.get("scopes") or [],
                expires_at=time.time() + 60,
                client_id=client.client_id,
                code_challenge=p["code_challenge"],
                redirect_uri=p["redirect_uri"],
                redirect_uri_provided_explicitly=p["redirect_uri_provided_explicitly"],
                resource=p.get("resource"),
                subject=r["user"],
            )

        async def exchange_authorization_code(
            self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
        ):
            token = new_token()
            user = store.oauth_consume_code_and_issue(
                hashlib.sha256(authorization_code.code.encode()).hexdigest(), client.client_id, hash_token(token)
            )
            if user is None:
                raise TokenError(error="invalid_grant", error_description="authorization code already used or expired")
            return OAuthToken(
                access_token=token, token_type="Bearer", scope=" ".join(authorization_code.scopes) or None
            )

        async def load_refresh_token(self, client, refresh_token: str):
            return None  # リフレッシュトークンは発行しない（アクセストークンはメンバートークンと同じく失効まで有効）

        async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes):
            raise TokenError(error="invalid_grant", error_description="refresh tokens are not issued")

        async def load_access_token(self, token: str):
            user = store.authenticate(token)
            return AccessToken(token=token, client_id="agent-bridge", scopes=[], subject=user) if user else None

        async def revoke_token(self, token) -> None:
            store.revoke_agent_token(hash_token(token.token), actor="oauth:revoke")

    provider = Provider()

    # v90: 認可コードは認可要求（同意画面の req）から決める（プロセスごとの秘密鍵での HMAC。DB には保存しない）。
    # 同じ同意画面から2回送られても（ボタンの2度押し・再送信）、2回目に同じ認可応答（同じコードへのリダイレクト）を返せる。
    # 1回目の応答をブラウザが捨てても、クライアントは同じコードで完了でき、1回目のコードを交換中のクライアントの邪魔もしない
    code_key = secrets.token_bytes(32)

    def consent_code(pid: str) -> tuple[str, str]:
        value = _b64u(hmac.new(code_key, b"oauth-code:" + pid.encode(), hashlib.sha256).digest())
        return value, hashlib.sha256(value.encode()).hexdigest()

    def redirect_to_client(params: dict, code_value: str) -> Response:
        return RedirectResponse(
            construct_redirect_uri(params["redirect_uri"], code=code_value, state=params.get("state")),
            status_code=302,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    def resubmitted(pid: str, ip: str, en: bool) -> Response | None:
        """v90: 同意が済んだ認可要求への2回目の送信。認可コードがまだ交換されていなければ同じコードでもう一度リダイレクトし、
        交換済み（またはサーバーの再起動で同じコードを作れない）なら「許可済み」を伝える。同意が済んでいなければ None。"""
        auth = store.oauth_get_authorized(pid)
        if auth is None:
            return None
        code_value, code_hash = consent_code(pid)
        again = auth["code_unused"] and hmac.compare_digest(code_hash, auth["code_sha256"])
        store.audit(None, "oauth_consent_resubmitted", None, redirected=bool(again), ip=ip)
        return redirect_to_client(json.loads(auth["params"]), code_value) if again else already_page(en)

    def already_page(en: bool) -> Response:
        if en:
            t = CONSENT_EN["already_title"]
            return page(t, f"<h1>{t}</h1><p>{CONSENT_EN['already']}</p>", lang="en")
        return page(
            "許可済み",
            "<h1>許可済み</h1><p>この接続はすでに許可されています。接続元（claude.ai など）の画面に戻って、"
            "接続できているか確かめてください。このタブは閉じてかまいません。この画面からもう一度送る必要はありません。</p>",
        )

    consent_lang = request_lang  # v85: モジュールの関数に移した（登録画面・管理画面と共通）

    def code_form_en(action: str, hidden: str = "") -> str:
        return f"""<form method="post" action="{e(action)}">{hidden}
<label>Invite code (ABR-XXXX-XXXX-XXXX-XXXX)<br><input type="text" name="code" autocomplete="off" required></label>
<input type="hidden" name="step" value="check"><button type="submit">Check</button></form>"""

    def confirm_block_en(info: dict, code: str, action: str, hidden: str) -> str:
        return f"""<div class="box">Invited by: <b>{e(info["inviter_display_name"])} ({e(info["inviter"])})</b><br>
If you connect, you will be connected only with <b>{e(info["inviter_display_name"])}</b>. The invite expires: {e(info["expires_at"][:16].replace("T", " "))} (UTC)</div>
<form method="post" action="{e(action)}">{hidden}<input type="hidden" name="code" value="{e(code)}"><input type="hidden" name="step" value="confirm">
<label>Display name shown to the other person (optional, up to 40 characters)<br><input type="text" name="display_name" autocomplete="off"></label>
<button type="submit">Allow and connect</button></form>"""

    async def consent_get(request: Request) -> Response:
        pid = request.query_params.get("req", "")
        lang = consent_lang(request)
        en = lang == "en"
        pend = store.oauth_get_pending(pid)
        if pend is None and store.oauth_get_authorized(pid) is not None:
            # v90: 同意が済んだ画面に戻ってきた（ブラウザの戻る等）。GET ではリダイレクトせず、許可済みであることだけを伝える
            return already_page(en)
        if pend is None:
            return (
                page("Expired", f'<p class="err">{CONSENT_EN["expired"]}</p>', 400, lang="en")
                if en
                else page(
                    "期限切れ",
                    '<p class="err">この接続の要求は見つからないか、期限が切れています。接続をやり直してください。</p>',
                    400,
                )
            )
        client = await provider.get_client(pend["client_id"])
        redirect = json.loads(pend["params"])["redirect_uri"]
        hidden = f'<input type="hidden" name="req" value="{e(pid)}">' + (
            '<input type="hidden" name="lang" value="en">' if en else ""
        )
        client_name = e((client.client_name if client else None) or pend["client_id"])
        back = e(urlparse(redirect).netloc or redirect)
        switch = (
            f'<p><small><a href="/connect/authorize?req={e(pid)}&amp;lang={"ja" if en else "en"}" lang="{"ja" if en else "en"}" '
            f'hreflang="{"ja" if en else "en"}">{"日本語" if en else "English"}</a></small></p>'
        )
        if en:
            return page(
                "Allow the connection",
                f"""<h1>Connect to {e(NAME)}</h1>{switch}
<p><b>{client_name}</b> is asking to connect to {e(NAME)} as you.
If you allow it, you will return to <code>{back}</code> when the connection is done.</p>{ABOUT_EN}
<h2>Already have an account? (connection code or member key)</h2>
<form method="post" action="/connect/authorize">{hidden}<input type="hidden" name="step" value="member">
<label>The connection code from the completion page or the account page (starts with abc2.), or your API key (member key)<br><input type="password" name="api_key" autocomplete="off" required></label><button type="submit">Allow as the owner of this code or key</button></form>
<h2>Connecting for the first time (invite code)</h2>{code_form_en("/connect/authorize", hidden)}
<p><small>No account and no invite yet? You can create an account at <a href="/connect/start?lang=en">/connect/start</a>, then come back here with the connection code it shows.</small></p>""",
                consent=True,
                script=True,  # v90: 送信ボタンの2度押しを防ぐ（copy.js）
                lang="en",
            )
        return page(
            "接続の許可",
            f"""<h1>{e(NAME_JA)} への接続</h1>{switch}
<p><b>{client_name}</b> が、あなたとして {e(NAME_JA)} に接続しようとしています。
許可すると、接続が終わったあと <code>{back}</code> に戻ります。</p>{ABOUT}
<h2>はじめて接続する（招待コード）</h2>{code_form("/connect/authorize", hidden)}
<h2>接続ページで接続済み・アカウントを作った方（接続コード）</h2>
<form method="post" action="/connect/authorize">{hidden}<input type="hidden" name="step" value="member">
<label>完了画面・管理画面に出た接続コード（abc2. で始まる）、または API キー（メンバーキー）<br><input type="password" name="api_key" autocomplete="off" required></label><button type="submit">この接続コードの持ち主として許可する</button></form>""",
            consent=True,
            script=True,  # v90: 送信ボタンの2度押しを防ぐ（copy.js）
        )

    async def consent_post(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        form = await request.form()
        en = consent_lang(request, form) == "en"

        def P(title_ja: str, body_ja: str, title_en: str, body_en: str, status: int, consent: bool = False) -> Response:
            return (
                page(title_en, body_en, status, consent=consent, script=consent, lang="en")
                if en
                else page(title_ja, body_ja, status, consent=consent, script=consent)
            )

        if limiter.blocked(ip):
            store.audit(None, "invite_redeem_failed", None, reason="throttled", ip=ip, via="connect")
            return P(
                "しばらくお待ちください",
                '<p class="err">失敗が続いたため、一時的に受け付けを止めています。10分ほど待ってから試してください。</p>',
                "Please wait",
                f'<p class="err">{CONSENT_EN["throttled"]}</p>',
                429,
            )
        pid = str(form.get("req", ""))
        pend = store.oauth_get_pending(pid)
        if pend is None and (r := resubmitted(pid, ip, en)) is not None:
            return r  # v90: 同じ同意画面からの2回目の送信（ボタンの2度押し・再送信）。「期限切れ」にしない
        if pend is None:
            return P(
                "期限切れ",
                '<p class="err">この接続の要求は期限が切れています。接続をやり直してください。</p>',
                "Expired",
                f'<p class="err">{CONSENT_EN["expired_post"]}</p>',
                400,
            )
        params = json.loads(pend["params"])
        hidden = f'<input type="hidden" name="req" value="{e(pid)}">' + (
            '<input type="hidden" name="lang" value="en">' if en else ""
        )
        step = form.get("step")
        if step == "member":
            secret = str(form.get("api_key", "")).strip()
            if secret.startswith(CONNECT_CODE_PREFIX):
                # v29: 接続ページの完了画面に出た接続コード（1回限り・30分）でも許可できる（生のキーを扱わずに済む）
                user = None
                try:
                    d = parse_connect_code(secret)
                    rec, _reason = store.redeem_connect_claim(claim_id(d["claim_bytes"]))
                    if rec is not None:
                        tok = open_token(d["claim_bytes"], rec["token_box"])
                        if tok and rec["user"] == d["user"] and store.token_is_active(rec["user"], hash_token(tok)):
                            user = rec["user"]
                except (ValueError, KeyError):
                    user = None
                if user is None:
                    limiter.fail(ip)
                    store.audit(None, "connect_claim_failed", None, reason="oauth_consent", ip=ip)
                    return P(
                        "許可できません",
                        '<p class="err">接続コードが正しくないか、使用済み・期限切れです。</p>',
                        "Cannot allow",
                        f'<p class="err">{CONSENT_EN["bad_claim"]}</p>',
                        401,
                    )
            else:
                user = store.authenticate(secret)
            if user is None:
                limiter.fail(ip)
                store.audit(None, "auth_failed", None, path="/connect/authorize", client=ip, had_token=True)
                return P(
                    "許可できません",
                    '<p class="err">API キーが正しくありません。</p>',
                    "Cannot allow",
                    f'<p class="err">{CONSENT_EN["bad_key"]}</p>',
                    401,
                )
        else:
            code = str(form.get("code", "")).strip()
            info, reason = check_code(code, ip, "oauth")
            if info is None:
                return P(
                    "接続できません",
                    f'<p class="err">{e(ERROR_MESSAGES.get(reason, "招待コードを確認できません"))}</p>'
                    f"{code_form('/connect/authorize', hidden)}",
                    "Cannot connect",
                    f'<p class="err">{e(consent_error_en(reason))}</p>{code_form_en("/connect/authorize", hidden)}',
                    401,
                )
            if step != "confirm":
                return P(
                    "接続の確認",
                    f"<h1>接続の確認</h1>{ABOUT}{confirm_block(info, code, '/connect/authorize', hidden, '許可して接続する')}",
                    "Confirm the connection",
                    f"<h1>Confirm the connection</h1>{ABOUT_EN}{confirm_block_en(info, code, '/connect/authorize', hidden)}",
                    200,
                    consent=True,
                )
            # v34: 同意の時点では招待を「保留」にするだけ。確定（used・招待した人との接続）は、この認可コードで
            # トークンを発行できたときに行う（交換に失敗しても招待が焼けない。保留は認可コードの期限で自動的に戻る）
            code_value, code_hash = consent_code(pid)  # v90: 認可要求から決まるコード
            res, reason = store.redeem_member_invite(
                invite_code_hash(code), ip, str(form.get("display_name") or "") or None, None, reserve_code=code_hash
            )
            if res is None:
                limiter.fail(ip)
                return P(
                    "接続できません",
                    f'<p class="err">{e(ERROR_MESSAGES.get(reason, "接続できませんでした"))}</p>',
                    "Cannot connect",
                    f'<p class="err">{e(consent_error_en(reason))}</p>',
                    401,
                )
            user = res["user_id"]
            if policies is not None:
                policies.seed_member(user)
            if store.oauth_issue_code(pid, code_hash, user) is None:
                if (r := resubmitted(pid, ip, en)) is not None:
                    return r  # v90: 並行して届いた同じ画面の1回目がこの認可要求を許可済み（保留はそちらのものなので戻さない）
                store.release_invite_reservation(code_hash, "consent_expired")
                return P(
                    "期限切れ",
                    '<p class="err">この接続の要求は期限が切れています。招待はまだ使われていません。接続をやり直してください。</p>',
                    "Expired",
                    f'<p class="err">{CONSENT_EN["expired_reserved"]}</p>',
                    400,
                )
            return redirect_to_client(params, code_value)
        code_value, code_hash = consent_code(pid)  # v90: 認可要求から決まるコード
        if store.oauth_issue_code(pid, code_hash, user) is None:
            if (r := resubmitted(pid, ip, en)) is not None:
                return r
            return P(
                "期限切れ",
                '<p class="err">この接続の要求は期限が切れています。</p>',
                "Expired",
                f'<p class="err">{CONSENT_EN["expired_post"]}</p>',
                400,
            )
        return redirect_to_client(params, code_value)

    issuer = AnyHttpUrl(public_url)
    routes = create_auth_routes(
        provider,
        issuer_url=issuer,
        # v86: 利用者向けの英語のページに（REVIEW3 §5。以前は日本語の仕様書 PROTOCOL.md）
        service_documentation_url=AnyHttpUrl(f"{public_url}/en/connector"),
        client_registration_options=ClientRegistrationOptions(enabled=True),
        revocation_options=RevocationOptions(enabled=True),
    )
    for r_ in routes:  # v34: /token と /revoke で client_secret_basic（Authorization: Basic）を受け付ける
        if getattr(r_, "path", None) in ("/token", "/revoke"):
            r_.app = ClientAuthNormalizer(r_.app, store)
    # v86: 既存 /mcp の resource_documentation は、Muse など日本語のエージェント向けの経路なので仕様書 PROTOCOL.md のまま
    # （AS メタデータの service_documentation と掲載パス /mcp/directory 側は /en/connector。REVIEW3 §5）
    routes += create_protected_resource_routes(
        resource_url=AnyHttpUrl(mcp_url),
        authorization_servers=[issuer],
        resource_name=NAME,
        resource_documentation=AnyHttpUrl(f"{public_url}/connector/PROTOCOL.md"),
    )
    # v57: Connectors Directory 向けの掲載パス（/mcp/directory）の保護リソースメタデータ。resource は掲載パスの URL と一致させる
    routes += create_protected_resource_routes(
        resource_url=AnyHttpUrl(f"{mcp_url}/directory"),
        authorization_servers=[issuer],
        resource_name=NAME,
        resource_documentation=AnyHttpUrl(f"{public_url}/en/connector"),
    )
    routes += [
        Route("/connect", connect_get, methods=["GET"]),
        Route("/connect", connect_post, methods=["POST"]),
        Route("/connect/exchange", exchange_post, methods=["POST"]),
        Route("/connect/start", start_get, methods=["GET"]),
        Route("/connect/start", start_post, methods=["POST"]),
        Route(demo_mod.LINK_PATH, demo_get, methods=["GET"]),  # お試し相手: 公開デモ招待リンク
        Route(demo_mod.LINK_PATH, demo_post, methods=["POST"]),
        *build_member_routes(store, public_url, limiter, policies, finish_page),
        Route("/", landing, methods=["GET"]),
        Route("/en", landing_en, methods=["GET"]),
        *build_request_routes(store),
        *build_privacy_routes(),  # v57: プライバシーポリシー（/privacy・/en/privacy）
        *build_terms_routes(),  # v73: 利用規約（/terms・/en/terms）
        *build_answers_routes(public_url),  # 質問応答ページ（/answers/{slug}・/en/answers/{slug}）
        *build_connector_doc_routes(public_url),  # v83: 利用者向けの英語のドキュメント（/en/connector）
        Route("/favicon.svg", favicon, methods=["GET"]),
        Route("/robots.txt", robots, methods=["GET"]),  # v71
        Route("/sitemap.xml", sitemap, methods=["GET"]),
        Route("/llms.txt", llms, methods=["GET"]),
        Route("/llms-full.txt", llms_full, methods=["GET"]),  # v76
        Route(discovery.ICON_ROUTE, icon_512, methods=["GET"]),  # v76
        *(Route(r_, og_image, methods=["GET"]) for r_ in OG_IMAGES),  # lp-launch: og:image（日英）
        Route("/.well-known/openai-apps-challenge", openai_apps_challenge, methods=["GET"]),  # v58
        Route(discovery.MCPTRY_VERIFY_ROUTE, mcptry_verify, methods=["GET"]),  # mcptry の所有者証明
        Route("/fonts/{name}", font_file, methods=["GET"]),
        Route(COPY_JS_PATH, copy_js, methods=["GET"]),
        Route("/connect/rotate", rotate_get, methods=["GET"]),
        Route("/connect/rotate", rotate_post, methods=["POST"]),
        Route("/connect/authorize", consent_get, methods=["GET"]),
        Route("/connect/authorize", consent_post, methods=["POST"]),
    ]
    return Starlette(routes=routes)


from .member_page import build_member_routes  # v33: 管理画面。connect.page などを使うので後で読み込む


class ClientAuthNormalizer:
    """v34: トークン（/token）と失効（/revoke）のクライアント認証を、公式 SDK が読める形にそろえる ASGI の薄い層。

    公式 SDK（mcp 2.3.0）の ClientAuthenticator は、client_id を常にフォームの本文から読み、さらに登録時の方式
    （token_endpoint_auth_method）でしかシークレットを探さない。そのため、メタデータで両方式を宣言しているのに、
    client_id を Authorization: Basic ヘッダーだけで送るクライアント（client_secret_basic）は「Missing client_id」で 401 になっていた。

    ここでは:
    1. Authorization: Basic があれば base64 を解き、「client_id:client_secret」を取り出して、それぞれ URL デコードする（RFC 6749 §2.3.1）。
    2. ヘッダーと本文の両方に client_id がある場合は一致しなければ 401 invalid_client。シークレットも、両方にあって食い違えば 401
       （RFC 6749 §2.3: 1つの要求で複数の認証方式を使ってはならない。同じ値が重なっているだけなら受け付ける）。ヘッダーが優先。
    3. ヘッダー・本文のどちらで来ても、本文には常に client_id を入れ、シークレットは「そのクライアントが登録した方式」の場所に置き直してから SDK に渡す
       （client_secret_basic → Basic ヘッダー、client_secret_post → 本文、none → 送らない）。シークレットの照合（定数時間比較・期限）は SDK のまま。
    4. Basic ヘッダーが壊れている（base64 でない・コロンが無い）ときは 401 invalid_client。未知の client_id・誤ったシークレットは SDK が 401 にする。
    """

    def __init__(self, app, store):
        self.app, self.store = app, store

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return
        from urllib.parse import parse_qsl, quote, unquote, urlencode

        chunks, more = [], True
        while more:
            msg = await receive()
            chunks.append(msg.get("body", b""))
            more = msg.get("more_body", False)
        body = b"".join(chunks)
        if len(body) > 1_000_000:
            await self._fail(send, "request body too large", 413)
            return
        headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"authorization"]
        auth = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"authorization"), "")
        ctype = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"content-type"), "")
        if "application/x-www-form-urlencoded" not in ctype.lower():
            await self.app(scope, self._replay(body), send)
            return
        form = parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
        f_id = next((v for k, v in form if k == "client_id"), None)
        f_secret = next((v for k, v in form if k == "client_secret"), None)
        b_id = b_secret = None
        if auth.lower().startswith("basic "):
            try:
                raw = base64.b64decode(auth[6:].strip(), validate=True).decode("utf-8")
                if ":" not in raw:
                    raise ValueError
                b_id, b_secret = (unquote(x) for x in raw.split(":", 1))
                if not b_id:
                    raise ValueError
            except (ValueError, UnicodeDecodeError):
                await self._fail(send, "Invalid Basic authentication header")
                return
            if f_id is not None and f_id != b_id:
                await self._fail(send, "client_id in the Authorization header and in the body do not match")
                return
            if f_secret not in (None, "") and not hmac.compare_digest(f_secret.encode(), b_secret.encode()):
                await self._fail(send, "multiple client authentication methods with different secrets")
                return
        elif auth:
            await self.app(
                scope, self._replay(body), send
            )  # Basic 以外の Authorization はそのまま（SDK の判断に任せる）
            return
        cid = b_id if b_id is not None else f_id
        secret = b_secret if b_id is not None else f_secret
        if not cid:
            await self.app(
                scope, self._replay(body), send
            )  # client_id が無ければ SDK が「Missing client_id」で 401 にする
            return
        info = self.store.oauth_get_client(cid)
        method = json.loads(info).get("token_endpoint_auth_method") if info else None
        form = [(k, v) for k, v in form if k not in ("client_id", "client_secret")] + [("client_id", cid)]
        if method == "client_secret_basic" and secret is not None:
            cred = base64.b64encode(f"{quote(cid, safe='')}:{quote(secret, safe='')}".encode()).decode()
            headers.append((b"authorization", f"Basic {cred}".encode("latin-1")))
        elif method == "client_secret_post" and secret is not None:
            form.append(("client_secret", secret))
        new_body = urlencode(form).encode()
        headers = [(k, v) for k, v in headers if k.lower() != b"content-length"] + [
            (b"content-length", str(len(new_body)).encode())
        ]
        await self.app({**scope, "headers": headers}, self._replay(new_body), send)

    @staticmethod
    def _replay(body: bytes):
        sent = False

        async def receive():
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        return receive

    @staticmethod
    async def _fail(send, description: str, status: int = 401) -> None:
        payload = json.dumps({"error": "invalid_client", "error_description": description}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                    (b"cache-control", b"no-store"),
                    (b"pragma", b"no-cache"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


CONNECT_PATHS = (
    "/favicon.svg",
    "/fonts",
    "/request",
    "/privacy",
    "/terms",
    "/answers",  # 質問応答ページ（/answers/{slug}）
    "/en/answers",  # 同・英語版（/en/answers/{slug}）
    "/me",
    "/connect",
    "/authorize",
    "/token",
    "/register",
    "/revoke",
    "/.well-known/",
)


def is_connect_path(path: str) -> bool:
    if (
        path
        in (
            "/",
            "/en",
            "/en/request",
            "/en/privacy",
            "/en/terms",
            "/en/connector",
            "/robots.txt",
            "/sitemap.xml",
            "/llms.txt",
            "/llms-full.txt",
            "/icon-512.png",
            *OG_IMAGES,
        )
    ):  # v25/v32: 公式ページ（日本語・英語）と英語版のリクエスト（前方一致にはしない）。v71: クローラー向けの公開文書。v76: llms-full.txt・icon-512.png
        return True
    return any(path == p or path.startswith(p + "/") or (p.endswith("/") and path.startswith(p)) for p in CONNECT_PATHS)
