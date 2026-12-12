"""持ち主のページ（/owner）— v5: メタデータと鍵の状態だけを表示する。

E2E 暗号化により、サーバーは内容を読めない。承認は各ユーザーの Muse との会話の中で原文を見て行う
（クライアント側）。v2 のサーバー側承認画面（原文表示・承認ボタン）は廃止した。

このページで見られるもの: 自分の公開鍵の指紋（確認コード）と、接続している相手の鍵の指紋だけ（v11: 送受信のメタデータ一覧は廃止）。
見られないもの: 件名・本文（サーバーに存在しない）。

- ログイン: 持ち主トークン(abo_) または ワンタイムの登録リンク(/owner/link/…)。エージェント用トークン(abr_)では入れない
- セッション Cookie: HttpOnly / SameSite=Lax / Path=/owner（https 公開時は Secure）、POST は CSRF/Origin 検査
"""

from __future__ import annotations

import hashlib
import html
import secrets

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from . import visits as vis
from .branding import NAME_JA
from .db import Store
from .netutil import is_same_origin, request_ip
from .onboarding import owner_link_hash
from .policy import PolicyStore

COOKIE = "ab_owner"
SESSION_TTL = 8 * 3600
LINK_SESSION_TTL = 30 * 24 * 3600

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # v19: 他サイトへは送らない（招待コード入りの URL を漏らさない）。同一オリジンの POST に正しい Origin を付けさせる
    "Cache-Control": "no-store",
}
TYPE_JA = {
    "info_share": "情報共有",
    "schedule_proposal": "日程候補の提示",
    "availability_reply": "空き/埋まりの回答",
    "decision_request": "決めてほしいこと",
    "decision_reply": "選択肢からの回答",
}


def e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>{e(title)} - {e(NAME_JA)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:860px;margin:2em auto;padding:0 1em;line-height:1.6}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.3em .5em;text-align:left}}
code{{font-size:1.1em;background:#f3f3f3;padding:.1em .3em}} .deny{{color:#b00}} .note{{background:#eef6ff;padding:.5em 1em}}
button{{font-size:1.1em;padding:.4em 1.2em}} td.n{{text-align:right}} .bar{{display:inline-block;height:.7em;background:#4a90c2}}</style></head><body>{body}</body></html>"""
    return HTMLResponse(doc, status_code=status, headers=SECURITY_HEADERS)


class Sessions:
    """持ち主セッション。v3 で DB 保存に変更（再起動しても承認画面のログインが切れない）。sid はハッシュのみ保存。"""

    def __init__(self, store: Store) -> None:
        self.store = store

    @staticmethod
    def _h(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()

    def create(self, user: str, ttl: int = SESSION_TTL, source: str = "owner_token") -> str:
        sid = secrets.token_urlsafe(32)
        self.store.create_owner_session(user, self._h(sid), secrets.token_urlsafe(24), ttl, source)
        return sid

    def get(self, sid: str | None) -> dict | None:
        return self.store.get_owner_session(self._h(sid)) if sid else None

    def drop(self, sid: str | None) -> None:
        if sid:
            self.store.drop_owner_session(self._h(sid))


def visits_section(store: Store, today: str | None = None) -> str:
    """v77: 運営者だけに見せる「来訪」節。直近30日の日別合計（人／機械）と、ページ別の内訳。"""
    st = store.visit_stats(today or vis.jst_day(), 30)
    peak = max([d["human"] for d in st["daily"]] + [1])
    rows = "".join(
        f'<tr><td>{e(d["day"])}</td><td class="n">{d["human"]}</td>'
        f'<td><span class="bar" style="width:{round(160 * d["human"] / peak)}px"></span></td><td class="n">{d["machine"]}</td></tr>'
        for d in st["daily"]
    )

    def path_rows(paths, kind):
        return "".join(
            f'<tr><td><code>{e(pth)}</code></td><td class="n">{st["by_path"].get(pth, {}).get(kind, 0)}</td></tr>'
            for pth in paths
        )

    return f"""<h2 id="visits">来訪（運営者だけに表示）</h2>
<p class="note">公開ページの来訪を、JST の日付ごとの件数だけで数えています（クッキー・IP アドレス・User-Agent は保存しません）。
「人の来訪」は対象ページの表示（ボット・クローラー・リンクプレビューなどを除く）、「機械の取得」は llms.txt などの機械向けファイルの取得（クローラーを含む）です。
期間: {e(st["start"])} 〜 {e(st["end"])}（直近30日）</p>
<p>30日の合計: 人の来訪 <b>{st["total"]["human"]}</b> 件／機械の取得 <b>{st["total"]["machine"]}</b> 件</p>
<h3>日別</h3>
<table><tr><th>日付（JST）</th><th>人の来訪</th><th></th><th>機械の取得</th></tr>{rows}</table>
<h3>ページ別（直近30日）</h3>
<table><tr><th>ページ</th><th>人の来訪</th></tr>{path_rows(vis.HUMAN_PATHS, "human")}</table>
<table style="margin-top:.8em"><tr><th>機械向けファイル</th><th>機械の取得</th></tr>{path_rows(vis.MACHINE_PATHS, "machine")}</table>
"""


def build_owner_app(store: Store, policies: PolicyStore, secure_cookies: bool = False) -> Starlette:
    sessions = Sessions(store)

    same_origin = (
        is_same_origin  # v19: 共通の検査（netutil）。Origin: null は Sec-Fetch-Site: same-origin のときだけ許可
    )

    def session(request: Request) -> dict | None:
        return sessions.get(request.cookies.get(COOKIE))

    async def login_form(request: Request) -> Response:
        if session(request):
            return RedirectResponse("/owner", 303)
        return page(
            "ログイン",
            """<h1>持ち主ログイン</h1>
<p>持ち主トークン（abo_ で始まるもの）を入力してください。エージェント用トークン（abr_）では入れません。</p>
<form method="post" action="/owner/login"><input type="password" name="owner_token" size="60" autocomplete="off">
<button type="submit">ログイン</button></form>""",
        )

    async def login(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", "<p>不正なリクエスト元です</p>", 403)
        form = await request.form()
        token = str(form.get("owner_token", "")).strip()
        user = store.authenticate_owner(token) if token else None
        if user is None:
            store.audit(
                None,
                "owner_login_failed",
                None,
                client=request_ip(request),
                agent_token_used=store.authenticate(token) is not None if token else False,
            )
            return page(
                "ログイン失敗",
                '<p class="deny">トークンが正しくありません。</p><p><a href="/owner/login">戻る</a></p>',
                401,
            )
        store.audit(user, "owner_login", None)
        resp = RedirectResponse("/owner", 303)
        resp.set_cookie(
            COOKIE,
            sessions.create(user),
            max_age=SESSION_TTL,
            httponly=True,
            samesite="lax",
            path="/owner",
            secure=secure_cookies,
        )
        return resp

    async def link_confirm(request: Request) -> Response:
        # GET では消費しない（チャットアプリのリンクプレビュー等で使用済みにならないように）
        code = request.path_params["code"]
        return page(
            "承認ページの登録",
            f"""<h1>{e(NAME_JA)} 記録ページの登録</h1>
<p>このブラウザを、あなたの{e(NAME_JA)}の鍵の確認コードと、接続している相手を見るためのページとして登録します（メッセージの内容ややり取りの記録は表示されません。サーバーにもありません）。</p>
<p>このリンクは1回しか使えません。<b>Muse には送らないでください。</b></p>
<form method="post" action="/owner/link/{e(code)}"><button type="submit">このブラウザを登録する</button></form>""",
        )

    async def link_consume(request: Request) -> Response:
        if not same_origin(request):
            return page("エラー", "<p>不正なリクエスト元です</p>", 403)
        code = request.path_params["code"]
        ip = request_ip(request)
        invite, reason = store.consume_invite("owner_link", owner_link_hash(code), ip)
        if invite is None:
            msg = {
                "used": "このリンクは既に使用済みです。",
                "expired": "このリンクは有効期限切れです。",
                "revoked": "このリンクは無効化されています（新しいリンクが発行済み）。",
            }.get(reason, "このリンクは正しくありません。")
            return page(
                "登録できません",
                f'<p class="deny">{e(msg)}</p><p>運営者に新しいリンクを依頼してください。'
                '（既にこのブラウザで登録済みなら、そのまま <a href="/owner">記録</a> を開けます）</p>',
                401,
            )
        user = invite["user"]
        store.audit(user, "owner_login", None, via="owner_link", invite_id=invite["id"])
        resp = RedirectResponse("/owner", 303)
        resp.set_cookie(
            COOKIE,
            sessions.create(user, LINK_SESSION_TTL, source=f"owner_link:{invite['id']}"),
            max_age=LINK_SESSION_TTL,
            httponly=True,
            samesite="lax",
            path="/owner",
            secure=secure_cookies,
        )
        return resp

    async def logout(request: Request) -> Response:
        sessions.drop(request.cookies.get(COOKIE))
        resp = RedirectResponse("/owner/login", 303)
        resp.delete_cookie(COOKIE, path="/owner")
        return resp

    async def dashboard(request: Request) -> Response:
        s = session(request)
        if not s:
            return RedirectResponse("/owner/login", 303)
        me = s["user"]
        k = store.active_key(me)
        members = store.paired_members(me)  # v6: 接続を許可された相手だけ（v92: 相手の行だけ引く）
        fps = "".join(
            f"<tr><td>{e(m['display_name'])}（{e(m['name'])}）</td><td><code>{e((store.active_key(m['name']) or {}).get('fingerprint') or '未登録')}</code></td></tr>"
            for m in members
        )
        return page(
            "記録",
            f"""<h1>{e(me)} さんの{e(NAME_JA)}</h1>
<p class="note">メッセージはエンドツーエンドで暗号化されています。このサーバーは内容を読めません。
内容の確認と送信の承認は、あなたの Muse との会話の中で行います。</p>
<h2>あなたの鍵の確認コード</h2><p><code>{e(k["fingerprint"] if k else "未登録")}</code></p>
<h2>接続している相手の鍵の確認コード</h2><p>あなたが送受信できるのは、運営者が接続を許可した相手だけです。顔を合わせたときに、相手の Muse が表示する確認コードと見比べると、なりすましが無いことを確かめられます。</p>
<table><tr><th>参加者</th><th>確認コード</th></tr>{fps}</table>
<p class="note">成功したやり取りの記録（いつ・どの種類を送ったか）は、サーバーに残しません（送った人が届いたかを確かめるための、誰宛てか・届いたかだけの記録は、受け取られてから7日・未取得なら30日で消えます）。メッセージは相手が受け取った時点でサーバーから消えます（未取得でも30日で消去）。サーバーに残るのは、接続関係・招待の状態と、拒否された操作などの安全管理の記録（30日で自動削除）です。送った内容と受け取った内容の記録は、あなたの Muse の手元にあります。</p>
{visits_section(store) if (store.user_info(me) or {}).get("role") == "operator" else ""}
<form method="post" action="/owner/logout"><button>ログアウト</button></form>""",
        )

    return Starlette(
        routes=[
            Route("/owner", dashboard),
            Route("/owner/login", login_form, methods=["GET"]),
            Route("/owner/login", login, methods=["POST"]),
            Route("/owner/logout", logout, methods=["POST"]),
            Route("/owner/link/{code}", link_confirm, methods=["GET"]),
            Route("/owner/link/{code}", link_consume, methods=["POST"]),
        ]
    )
