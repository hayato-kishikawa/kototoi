"""v31: 招待リクエストの受け口（/request）。v33 で受付を終了した。

v33 で「招待なしで新しく始める口」（/connect/start）と相互登録ができ、招待リクエストの役目はその上位互換に移った。
/request と /en/request は、GET・POST とも受付終了の案内だけを返す（フォームの中身は読まず、何も保存しない）。
すでに保存されているリクエストは、従来どおり30日で自動削除する（db.purge_expired）。運営者の scripts/invite_requests.py も残す。

RateLimiter と clean は、v33 のアカウント作成（accounts.py）でも使う。
"""

from __future__ import annotations

import html
import time
import unicodedata
from collections import defaultdict, deque

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from .branding import NAME

RATE_LIMIT = 3  # 送信元ごとに、この件数まで
RATE_WINDOW = 3600  # …この秒数のあいだに

REQUEST_CSP = (
    "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src data:; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
HEADERS = {
    "Content-Security-Policy": REQUEST_CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class RateLimiter:
    """送信元ごとの送信回数（成功・失敗を問わない）。メモリ上だけで持ち、保存しない。"""

    def __init__(self, limit: int = RATE_LIMIT, window: float = RATE_WINDOW):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = defaultdict(deque)

    def _prune(self, key: str) -> deque:
        q = self._hits[key]
        now = time.monotonic()
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def has_room(self, key: str) -> bool:
        """v63: 数えずに、あと1回受け付けられるかだけを見る（複数の上限をまとめて判定してから数えるため）。"""
        return len(self._prune(key)) < self.limit

    def hit(self, key: str) -> None:
        self._prune(key).append(time.monotonic())

    def allow(self, key: str) -> bool:
        if not self.has_room(key):
            return False
        self.hit(key)
        return True


def clean(value, limit: int) -> str | None:
    """文字列として受け取り、制御文字を除いて前後の空白を落とす。型違い・長すぎは None。"""
    if not isinstance(value, str):
        return None
    v = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C" or ch in "\n").strip()
    v = "\n".join(line.strip() for line in v.splitlines()).strip()
    if len(v) > limit:
        return None
    return v


e = lambda v: html.escape("" if v is None else str(v), quote=True)

CSS = """
*{box-sizing:border-box}
body{margin:0;background:#070B14;color:#E8EDF5;font-family:'Noto Sans JP',system-ui,sans-serif;font-size:16px;line-height:1.8}
a{color:#6BA6FF}a:hover{color:#A9CBFF}
h1,.dp{font-family:'Dela Gothic One','Noto Sans JP',sans-serif;font-weight:900;font-synthesis:none;word-break:auto-phrase;text-wrap:balance}
.mono{font-family:'IBM Plex Mono','Noto Sans JP',ui-monospace,monospace}
/* v37: ヘッダーとカードを、接続ページ・管理画面と同じ形（LP のヘッダー）にそろえる */
header{border-bottom:1px solid #1A2540}
.top{max-width:1200px;margin:0 auto;padding:14px 24px;display:flex;flex-wrap:wrap;gap:6px 18px;align-items:center;justify-content:space-between}
.top span{white-space:nowrap}
.brand{display:flex;align-items:center;gap:10px;color:#FFFFFF;text-decoration:none;font-weight:700;font-size:16px;min-height:44px;white-space:nowrap}
.wrap{max-width:760px;margin:0 auto;padding:clamp(24px,6vw,72px) 24px clamp(48px,8vw,96px)}
.eyebrow{font-size:13px;color:#8FA0BA}
h1{margin:8px 0 18px;font-size:clamp(30px,5.4vw,56px);line-height:1.25;color:#FFFFFF}
.lead{margin:0 0 26px;color:#C9D3E3}
.note{background:#0E1626;border:1px solid #22304A;border-radius:16px;padding:16px 18px;margin:0 0 26px;font-size:14px;color:#C9D3E3}
.note b{color:#FFFFFF}
form{background:#0B1322;border:1px solid #1A2540;border-radius:20px;padding:clamp(18px,4vw,28px);display:flex;flex-direction:column;gap:18px}
label{display:flex;flex-direction:column;gap:6px;font-weight:700;font-size:15px;color:#FFFFFF}
label small{font-weight:400;color:#8FA0BA;font-size:13px}
input[type=text],textarea{font:inherit;font-weight:400;color:#FFFFFF;background:#070B14;border:1.5px solid #2A3A5A;border-radius:12px;padding:12px 14px;width:100%}
textarea{min-height:110px;resize:vertical}
input:focus,textarea:focus{outline:none;border-color:#3D8BFF;box-shadow:0 0 0 3px rgba(61,139,255,.25)}
.hp{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}
button{font:inherit;cursor:pointer;align-self:flex-start;min-height:50px;padding:0 26px;border-radius:999px;border:0;background:#FF3B00;color:#070B14;font-weight:900;font-size:15px}
button:hover{transform:translateY(-2px)}
.err{background:#2A0E08;border:1px solid #FF3B00;color:#FFD2C4;border-radius:12px;padding:12px 14px;font-size:14px}
.done{background:#0E1626;border:1.5px solid #22304A;border-radius:24px;padding:clamp(22px,5vw,36px)}
.done p{margin:0 0 10px;color:#C9D3E3}
.foot{max-width:760px;margin:0 auto;padding:0 24px 48px;font-size:13px;color:#8FA0BA}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""

MARK = (
    '<svg width="30" height="20" viewBox="0 0 34 20" aria-hidden="true"><circle cx="7" cy="10" r="5" fill="none" stroke="#3D8BFF" '
    'stroke-width="2"/><circle cx="27" cy="10" r="5" fill="#FF3B00"/><path d="M12 10h10" stroke="#FFFFFF" stroke-width="2" '
    'stroke-dasharray="2 2"/></svg>'
)


TEXT = {
    "ja": {
        "home": "/?lang=ja",  # v91: / は言語で出し分けるので、日本語のページからは日本語を明示する
        "self": "/request",
        "other": "/en/request",
        "other_label": "English",
        "other_lang": "en",
        "about": "接続について",
        "foot": "自分で始められます。招待が届いている人は、その招待リンクを開いてください。",
        "title": "招待のリクエスト（受付終了）",
        "eyebrow": "招待のリクエスト",
        "h1": "受付を<br>終了しました。",
        "p1": "招待のリクエストは受付を終了しました。いまは<b>招待がなくても、自分でアカウントを作って始められます</b>。",
        "p2": "相手とは、おたがいの ID を登録し合う（相互登録）とつながります。招待リンクを受け取っている人は、そのリンクを開くと、招待してくれた人とつながれます。",
        "p3": "これまでに送られたリクエストは、受付から30日で自動的に消えます。",
        "start": "自分で始める",
        "back": "公式ページに戻る",
    },
    "en": {
        "home": "/en",
        "self": "/en/request",
        "other": "/request",
        "other_label": "日本語",
        "other_lang": "ja",
        "about": "About connecting",
        "foot": "Start on your own. If you received an invite, just open the invite link.",
        "title": "Invite requests (closed)",
        "eyebrow": "Invite request",
        "h1": "Invite requests<br>are closed.",
        "p1": "We no longer accept invite requests. <b>You can now create an account and start on your own, without an invite.</b>",
        "p2": "You connect with someone when you both register each other's ID (mutual registration). If you received an invite link, open it to connect with the person who invited you.",
        "p3": "Requests sent earlier are deleted automatically 30 days after they were received.",
        "start": "Start on your own",
        "back": "Back to the home page",
    },
}


def page(title: str, body: str, status: int = 200, lang: str = "ja") -> HTMLResponse:
    t = TEXT[lang]
    doc = f"""<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><link rel="icon" href="data:,"><link href="/fonts/fonts.css" rel="stylesheet">
<link rel="alternate" hreflang="{t["other_lang"]}" href="{t["other"]}">
<title>{e(title)}｜{e(NAME)}</title><style>{CSS}</style></head><body>
<header><div class="top"><a class="brand" href="{t["home"]}">{MARK}{e(NAME)}</a>
<span><a class="mono" href="{t["other"]}" lang="{t["other_lang"]}" hreflang="{t["other_lang"]}" style="font-size:13px;color:#8FA0BA;margin-right:18px">{e(t["other_label"])}</a>
<a class="mono" href="{t["home"]}#connect" style="font-size:13px">{e(t["about"])}</a></span></div></header>
<main class="wrap">{body}</main>
<footer class="foot">{e(NAME)} ／ {e(t["foot"])}</footer></body></html>"""
    headers = dict(HEADERS, **{"Content-Language": lang})
    return HTMLResponse(doc, status_code=status, headers=headers)


def closed_body(lang: str = "ja") -> str:
    t = TEXT[lang]
    return f"""<div class="eyebrow mono">{e(t["eyebrow"])}</div>
<h1>{t["h1"]}</h1>
<div class="done"><p>{t["p1"]}</p>
<p>{e(t["p2"])}</p>
<p>{e(t["p3"])}</p>
<p style="margin:0"><a href="/connect/start"><b>{e(t["start"])}</b></a> ／ <a href="{t["home"]}">{e(t["back"])}</a></p></div>"""


def build_request_routes(store=None, limiter: RateLimiter | None = None) -> list[Route]:
    """v33: 受付終了。GET は案内（200）、POST は何も読まずに同じ案内（410）。何も保存せず、記録もしない。"""

    def handlers(lang: str):
        t = TEXT[lang]

        async def get(request: Request) -> Response:
            return page(t["title"], closed_body(lang), lang=lang)

        async def post(request: Request) -> Response:
            return page(t["title"], closed_body(lang), 410, lang=lang)

        return get, post

    ja_get, ja_post = handlers("ja")
    en_get, en_post = handlers("en")
    return [
        Route("/request", ja_get, methods=["GET"]),
        Route("/request", ja_post, methods=["POST"]),
        Route("/en/request", en_get, methods=["GET"]),
        Route("/en/request", en_post, methods=["POST"]),
    ]
