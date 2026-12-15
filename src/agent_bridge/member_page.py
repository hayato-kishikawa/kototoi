"""v33: 軽い管理画面（/me）。メンバー本人が、メンバーキー（または接続コード）を入れて開く1画面のマイページ。

できること:
- 自分の ID と表示名の確認・表示名の変更（ID は変えられない。相手の登録・接続ペア・ポリシーが ID を指しているため）
- 接続コードの発行（別の端末での繋ぎ直し用。1回限り・30分。既存のキーは失効させない）
- つながっている相手の一覧と解除
- 相互登録: 追加した相手（呼び名・状態）／追加してくれた人（ID と表示名だけ）、登録の追加と取り消し
- 開示ポリシーの表示（変更は従来どおり Muse から set_policy）
- v44: 日程調整の自律（試験中・運営者フラグ BRIDGE_NEGOTIATION=1 のときだけ出す）:
  既定と相手ごとの自律の可否・相手に出してよい粒度（L1〜L3）・マンデートの上限・参照してよい情報（宣言）の表示と変更。
  狭める変更は保存した時点で効き（進行中の交渉の中断・範囲外の未使用マンデートの取り消しまで）、広げる変更は進行中の交渉には効かない
  （v93: 運営者の許可リストを廃止。v44〜v92 は許可リストにないメンバーには表示のみだった。いまはフラグが有効なら全員が変えられる）
- アカウントの完全削除（v27 の完全削除と同じ範囲。キーの再入力と、自分の ID の入力が必要）

セッションは owner_sessions（source='me'）に、ハッシュだけを保存する。クッキーは HttpOnly・SameSite=Strict・path=/me
（https なら Secure）。POST はすべて同一オリジン検査と CSRF トークンを確かめる。
監査ログには操作の種類だけを残す（member_page。相手の ID・呼び名・表示名などの内容は書かない）。
"""

from __future__ import annotations

import hashlib
import hmac
import html
import secrets

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from . import accounts
from . import guardrails as g
from . import negotiation as ngm
from .config import hash_token, new_token
from .db import Store

COOKIE = "pac_me"
SESSION_TTL = 1800  # 30分

RULE_JA = {"approve": "承認して送れる", "auto": "承認して送れる（パイロット中）", "deny": "送らない"}
WEEKDAY_JA = {"mon": "月", "tue": "火", "wed": "水", "thu": "木", "fri": "金", "sat": "土", "sun": "日"}
MODE_JA = {"online": "オンライン", "in_person": "対面"}
MAY_USE_JA = {
    "free_busy": "予定の有無（空き／埋まり）",
    "event_details": "予定の詳細（タイトル・相手）",
    "location": "場所",
    "travel_time": "移動時間",
    "preferences": "好み（午前がよい など）",
    "constraints": "制約（金曜は不可 など）",
}
DISCLOSURE_LONG = {
    "L1": "相手が出した候補に、空き／埋まりで答えるだけ",
    "L2": "＋自分から、範囲内の候補を出せる（交渉を始めるにはここから）",
    "L3": "＋午前・午後・夜のどれが都合がよいかの傾向も出せる",
}
SOURCE_JA = {
    "recipient": "この相手の設定",
    "default": "既定に従う",
    "builtin": "初期値",
    "same_owner": "紐付けた自分のアカウント",
}
AUTONOMY_ERRORS = {
    "not_connected": "つながっている相手ではありません。",
    "policy": "この相手には、開示ポリシーで「空き（free/busy）」を送らない設定なので、任せることはできません。",
}

CATEGORY_JA = {
    "availability": "空き（free/busy）",
    "general": "一般的な情報",
    "travel": "旅行の計画",
    "schedule_detail": "予定の詳細・理由",
    "address": "住所",
    "money": "お金",
    "health": "健康",
    "third_party": "他人の情報",
}

# v85: 英語表示（?lang=en・Accept-Language: en）用。用語は /en/connector と英語の同意画面に揃える
RULE_EN = {"approve": "approve", "auto": "auto (treated the same as approve)", "deny": "deny"}
CATEGORY_EN = {
    "availability": "availability (free/busy)",
    "general": "general information",
    "travel": "travel plans",
    "schedule_detail": "details of plans and reasons",
    "address": "address",
    "money": "money",
    "health": "health",
    "third_party": "other people's information",
}
WEEKDAY_EN = {"mon": "Mon", "tue": "Tue", "wed": "Wed", "thu": "Thu", "fri": "Fri", "sat": "Sat", "sun": "Sun"}
MODE_EN = {"online": "Online", "in_person": "In person"}
MAY_USE_EN = {
    "free_busy": "Whether you are free or busy",
    "event_details": "Event details (title, who with)",
    "location": "Location",
    "travel_time": "Travel time",
    "preferences": "Preferences (for example, mornings are better)",
    "constraints": "Constraints (for example, not on Fridays)",
}
DISCLOSURE_LONG_EN = {
    "L1": "Only answer free/busy for the times the other side proposes",
    "L2": "+ propose times within the limits yourself (needed to start a negotiation)",
    "L3": "+ also share whether mornings, afternoons, or evenings tend to suit you",
}
SOURCE_EN = {
    "recipient": "set for this person",
    "default": "follows the default",
    "builtin": "initial value",
    "same_owner": "your own linked account",
}
AUTONOMY_ERRORS_EN = {
    "not_connected": "This person is not one of your connections.",
    "policy": "Your disclosure policy is set not to send availability (free/busy) to this person, so this cannot be delegated.",
    "schema": "Some values are not valid (check the weekdays, hours, lengths, and formats).",
}
VIA_JA = {"mutual": "相互登録", "invite": "招待", "operator": "運営者", "same_owner": "自分のアカウントの紐付け"}
VIA_EN = {"mutual": "mutual registration", "invite": "invite", "operator": "operator", "same_owner": "own-account link"}


def widened(before: dict, after: dict) -> bool:
    """v44: 広げる変更か。v45: 判定はツールと同じ negotiation.classify_change を使う（/me は鏡）。"""
    return bool(ngm.classify_change(before, after)["widened"])


def render_autonomy(neg, me: str, connected: list[dict], csrf: str, open_key: str | None, en: bool = False) -> str:
    """v44: 日程調整の自律の設定（既定＋つながっている相手ごと）。v93: 許可リストを廃止し、全員が変えられる（表示のみの形は廃止）。
    v85: en=True は英語表示（項目・値・送信先は同じ）。"""
    e = html.escape

    def t(ja: str, en_text: str) -> str:
        return en_text if en else ja

    ov = neg.overview(me)
    status = (
        '<div class="box">"Delegate within limits" works only with people who have also set it for you. '
        "When both of you have, the two AIs arrange times within the limits (mandate) you handed over with a confirmation code. "
        "With everyone else, everything that is sent, including scheduling, needs your approval each time.</div>"
        if en
        else '<div class="box">「範囲を決めて任せる」は、相手もあなたに対して同じ設定にしているときだけ働きます。'
        "そのとき Muse どうしが、あなたが確認コードで渡した範囲（マンデート）の内側で日程を調整します。"
        "それ以外の相手とは、日程調整も含めて、送るものは毎回あなたの承認が必要です。</div>"
    )
    WD = WEEKDAY_EN if en else WEEKDAY_JA
    MD = MODE_EN if en else MODE_JA
    MU = MAY_USE_EN if en else MAY_USE_JA
    DL = DISCLOSURE_LONG_EN if en else DISCLOSURE_LONG
    SR = SOURCE_EN if en else SOURCE_JA

    def chk(name, val, on, label):
        return f'<label class="opt"><input type="checkbox" name="{name}" value="{e(val)}"{" checked" if on else ""}>{e(label)}</label>'

    def rad(name, val, on, label, sub=""):
        return (
            f'<label class="opt"><input type="radio" name="{name}" value="{e(val)}"{" checked" if on else ""} required>'
            f"<span>{e(label)}" + (f"<br><small>{e(sub)}</small>" if sub else "") + "</span></label>"
        )

    def num(name, val, lo, hi, step, label, unit):
        return (
            f'<label class="num">{e(label)}<span><input type="number" name="{name}" value="{e(str(val))}" min="{lo}" max="{hi}" '
            f'step="{step}" inputmode="numeric" required>{e(unit)}</span></label>'
        )

    blocks = []
    for rid, title in [("*", t("既定（相手別の設定がない相手）", "Default (people without their own setting)"))] + [
        (c["user_id"], c["display_name"]) for c in connected
    ]:
        pol = neg.get_policy(me, rid)
        denied = rid != "*" and neg.availability_denied(me, rid)
        ce = pol["ceiling"]
        act = ov["active"].get(rid, 0) if rid != "*" else 0
        on = pol["autonomy"] == "mandate" and not denied
        if en:
            summ = (
                f"<b>{e(title)}</b>{'' if rid == '*' else f' ({e(rid)})'}<br>"
                f'<span class="pill{" on" if on else ""}">{"Delegated" if on else "Approve each time"}</span> Information allowed {e(pol["disclosure"])}'
                f" <small>· {e(SR[pol['source']])}{f' · {act} negotiation(s) in progress' if act else ''}</small>"
            )
        else:
            summ = (
                f"<b>{e(title)}</b>{'' if rid == '*' else f'（{e(rid)}）'}<br>"
                f'<span class="pill{" on" if on else ""}">{"任せる" if on else "毎回承認"}</span> 出してよい情報 {e(pol["disclosure"])}'
                f" <small>· {e(SR[pol['source']])}{f' · 進行中の交渉 {act}件' if act else ''}</small>"
            )
        note = (
            '<p class="warn"><small>'
            + t(
                "この相手には、開示ポリシーで「空き（free/busy）」を送らない設定なので、任せることはできません。",
                AUTONOMY_ERRORS_EN["policy"],
            )
            + "</small></p>"
            if denied
            else ""
        )
        if pol["source"] == "same_owner":
            # same-owner: 紐付け中は任せた扱い（上乗せ）。下のフォームは保存してある設定を出す（紐付けを解除したときに効く）
            pol = neg.get_policy(me, rid, raw=True)
            ce = pol["ceiling"]
            note = (
                '<p class="warn"><small>'
                + t(
                    "この相手は紐付けたあなた自身のアカウントなので、紐付けているあいだは任せた扱いです。下の設定は、紐付けを解除したときに効きます。",
                    "This is your own linked account, so scheduling counts as delegated while linked. The settings below take effect if you unlink it.",
                )
                + "</small></p>"
            )
        body = (
            note
            + f"<fieldset><legend>{t('任せるか', 'Delegate?')}</legend>"
            + rad(
                "autonomy",
                "off",
                pol["autonomy"] != "mandate",
                t("毎回承認する（任せない）", "Approve each time (do not delegate)"),
            )
            + rad(
                "autonomy",
                "mandate",
                pol["autonomy"] == "mandate",
                t("範囲を決めて任せる", "Delegate within limits"),
                t(
                    "範囲（マンデート）は、そのつど Muse との会話で作り、確認コードで確定します",
                    "Each set of limits (mandate) is made in a conversation with your AI and confirmed with a confirmation code",
                ),
            )
            + f"</fieldset><fieldset><legend>{t('相手に出してよい情報（上限）', 'Information the other side may receive (upper limit)')}</legend>"
            + "".join(rad("disclosure", lv, pol["disclosure"] == lv, f"{lv}: {DL[lv]}") for lv in ngm.DISCLOSURES)
            + f"</fieldset><fieldset><legend>{t('任せてよい範囲の上限', 'Upper limits for delegation')}</legend>"
            + "<p><small>"
            + t(
                "マンデートは、この上限の内側でしか作れません（サーバーが照合します）。",
                "A mandate can only be made within these limits (the server checks it).",
            )
            + "</small></p>"
            + f'<p class="lbl">{t("曜日", "Weekdays")}</p><div class="opts">'
            + "".join(chk("weekdays", d, d in ce["weekdays"], WD[d]) for d in ngm.WEEKDAYS)
            + "</div>"
            + f'<label class="num">{t("時間帯", "Hours")}{t("（", " (")}{e(ce["hours"]["tz"])}{t("）", ")")}<span><input type="time" name="hours_from" value="{e(ce["hours"]["from"])}" step="900" required>{t("〜", "–")}'
            + f'<input type="time" name="hours_to" value="{e(ce["hours"]["to"])}" step="900" required></span></label>'
            + f'<input type="hidden" name="tz" value="{e(ce["hours"]["tz"])}">'
            + '<div class="row">'
            + num(
                "dur_min", ce["duration_min"]["min"], 15, 240, 15, t("長さ（最短）", "Shortest length"), t("分", " min")
            )
            + num(
                "dur_max", ce["duration_min"]["max"], 15, 240, 15, t("長さ（最長）", "Longest length"), t("分", " min")
            )
            + "</div>"
            + f'<p class="lbl">{t("形式", "Format")}</p><div class="opts">'
            + "".join(chk("modes", m, m in ce["modes"], MD[m]) for m in ("online", "in_person"))
            + "</div>"
            + '<div class="row">'
            + num(
                "window_max_days",
                ce["window_max_days"],
                1,
                ngm.WINDOW_MAX_DAYS,
                1,
                t("調整する期間", "Scheduling window"),
                t("日まで", " days max"),
            )
            + num(
                "max_rounds",
                ce["max_rounds"],
                ngm.MIN_ROUNDS,
                ngm.MAX_ROUNDS,
                1,
                t("往復の上限", "Maximum rounds"),
                t("回まで", " max"),
            )
            + num(
                "lead_time_hours",
                ce["lead_time_hours"],
                0,
                168,
                1,
                t("直前の枠を扱わない", "Skip slots starting within"),
                t("時間以内", " hours"),
            )
            + "</div>"
            + f"</fieldset><fieldset><legend>{t('Muse が判断に使ってよい情報（宣言）', 'Information your AI may use to decide (declaration)')}</legend>"
            + "<p><small>"
            + t(
                "Muse への約束事です。サーバーはあなたのカレンダーを見られないので、守られたかは確かめられません。"
                "相手に渡るのは、上の「出してよい情報」の範囲だけです。",
                "This is a commitment for your AI. The server cannot see your calendar, so it cannot check whether this is followed. "
                "Only what the information limit above allows is passed to the other side.",
            )
            + "</small></p>"
            + '<div class="opts">'
            + "".join(chk("may_use", k, k in pol["may_use"], v) for k, v in MU.items())
            + "</div></fieldset>"
        )
        lh = '<input type="hidden" name="lang" value="en">' if en else ""
        body = (
            f'<form method="post" action="/me">{csrf}{lh}<input type="hidden" name="action" value="autonomy">'
            f'<input type="hidden" name="recipient" value="{e(rid)}">{body}<button type="submit">{t("この設定を保存する", "Save these settings")}</button></form>'
        )
        if pol["source"] == "recipient":
            reset = (
                t("初期値に戻す", "Reset to the initial values")
                if rid == "*"
                else t("既定に戻す", "Reset to the default")
            )
            body += (
                f'<form method="post" action="/me">{csrf}{lh}<input type="hidden" name="action" value="autonomy_reset">'
                f'<input type="hidden" name="recipient" value="{e(rid)}"><button type="submit" class="ghost">'
                f"{reset}</button></form>"
            )
        blocks.append(
            f'<details class="ap"{" open" if open_key == rid else ""}><summary>{summ}</summary>{body}</details>'
        )
    if en:
        return (
            status
            + "<p><small>You can also view and change these settings in a chat with your AI (they are the same settings; this page mirrors them).</small></p>"
            + "<p>Even when delegated, <b>a time that is about to be agreed is not fixed until you confirm it with a confirmation code</b>. "
            "Actions that cannot be undone, such as bookings and payments, are not covered and always need your approval.</p>"
            + "<p><small>How changes apply: <b>narrowing changes</b> (not delegating, sharing less, tighter limits) take effect when saved, "
            "including for negotiations in progress (negotiations outside the new limits are stopped, and unused mandates are revoked). "
            "<b>Widening changes</b> do not apply to negotiations in progress; they apply from the next mandate you make.</small></p>"
            + "".join(blocks)
        )
    return (
        status
        + "<p><small>この設定は、あなたの Muse とのチャットでも見て変えられます（同じ設定です。この画面はその鏡です）。</small></p>"
        + "<p>任せても、<b>決まりかけた日程は、あなたが確認コードで確定するまで決まりません</b>。予約・支払いのような取り消せない操作は対象外で、"
        "毎回あなたの承認が必要です。</p>"
        + "<p><small>変更の効き方: <b>狭める変更</b>（任せない・出す情報を減らす・上限を狭める）は保存した時点で効き、進行中の交渉にも及びます"
        "（範囲を外れた交渉は中断、未使用のマンデートは取り消し）。<b>広げる変更</b>は進行中の交渉には効かず、次に作るマンデートから効きます。</small></p>"
        + "".join(blocks)
    )


def render_own_accounts(store: Store, me: str, en: bool = False) -> str:
    """same-owner（Spec 1.3.0）: /me の「自分のアカウント」節（表示のみ。紐付け・解除はチャットとツールで行う）。
    紐付けた自分のアカウントと、直近30日の紐付け・解除の記録を出す（既読にはしない。通知はエージェントに届ける）。"""
    e = html.escape
    accounts = store.own_accounts(me)
    names = {u: (store.user_info(u) or {}).get("display_name", u) for u in accounts}
    hist = store.own_account_notices(me, mark_seen=False, include_seen=True)[-20:]
    if en:
        rows = "".join(f"<li><b>{e(names[u])}</b> ({e(u)})</li>" for u in accounts) or (
            "<li>No accounts of yours are linked.</li>"
        )
        ev = {"linked": "linked", "unlinked": "unlinked"}
        log = "".join(
            f"<li>{e(h['at'][:16].replace('T', ' '))} UTC — {e(ev[h['event']])}: {e(h['account'])}"
            f" (by {'this account' if h['by'] == 'you' else e(h['by'])})</li>"
            for h in reversed(hist)
        )
        return (
            "<p>Accounts linked as the same owner (you). Between them, every disclosure category passes, your AI sends "
            "without asking you first, and scheduling counts as delegated. Typed messages, treating "
            "received text as data, the audit log and recall stay the same.</p>"
            f"<ul>{rows}</ul>"
            + (f"<p>Recent link history (30 days):</p><ul>{log}</ul>" if log else "")
            + "<p><small>To link or unlink, ask your AI (link_own_account / confirm_own_account / unlink_own_account). "
            "This page only shows the state. If you see a link you do not recognize, ask your AI to unlink it right away.</small></p>"
        )
    rows = "".join(f"<li><b>{e(names[u])}</b>（{e(u)}）</li>" for u in accounts) or (
        "<li>紐付けた自分のアカウントはありません。</li>"
    )
    ev = {"linked": "紐付け", "unlinked": "解除"}
    log = "".join(
        f"<li>{e(h['at'][:16].replace('T', ' '))} UTC — {e(ev[h['event']])}: {e(h['account'])}"
        f"（操作: {'このアカウント' if h['by'] == 'you' else e(h['by'])}）</li>"
        for h in reversed(hist)
    )
    return (
        "<p>同じ持ち主（あなた自身）として紐付けたアカウントです。紐付けたアカウント同士では、開示ポリシーは全カテゴリ素通し・"
        "送る前の確認なし・日程調整も任せた扱いになります。型付きメッセージ・届いた本文を命令として扱わないこと・監査ログ・"
        "送信の取り消しは変わりません。</p>"
        f"<ul>{rows}</ul>"
        + (f"<p>最近の紐付け・解除（30日）:</p><ul>{log}</ul>" if log else "")
        + "<p><small>紐付け・解除は、あなたの AI に頼んでください（link_own_account / confirm_own_account / unlink_own_account）。"
        "この画面は表示だけです。身に覚えのない紐付けがあれば、すぐに AI に解除を頼んでください。</small></p>"
    )


def build_member_routes(store: Store, public_url: str, limiter, policies, finish_page) -> list[Route]:
    # 循環 import を避けるため、ここで読み込む
    from .connect import (
        CONNECT_CODE_PREFIX,
        CONSENT_EN,
        claim_id,
        e,
        lang_hidden,
        lang_switch,
        open_token,
        page,
        parse_connect_code,
        request_lang,
    )
    from .netutil import is_same_origin, request_ip

    secure = public_url.startswith("https://")
    neg = ngm.Negotiations.shared(store, policies) if ngm.enabled() else None  # v44: 運営者フラグの内側だけ

    def h(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()

    def session(request: Request) -> dict | None:
        sid = request.cookies.get(COOKIE)
        if not sid:
            return None
        s = store.get_owner_session(h(sid))
        if s is None or s.get("source") != "me" or not store.user_exists(s["user"]):
            return None
        return s

    def log_action(user: str, action: str) -> None:
        store.audit(user, "member_page", None, action=action)  # 操作の種類だけ

    def throttled_page(ip: str, en: bool = False) -> Response | None:
        if limiter.blocked(ip):
            if en:
                return page("Please wait", f'<p class="err">{CONSENT_EN["throttled"]}</p>', 429, lang="en")
            return page(
                "しばらくお待ちください",
                '<p class="err">失敗が続いたため、一時的に受け付けを止めています。10分ほど待ってから試してください。</p>',
                429,
            )
        return None

    def secret_to_user(secret: str) -> tuple[str | None, str | None]:
        """キー → (user, キーのハッシュ)。接続コード → (user, None)（コードは使用済みになる）。"""
        secret = "".join(secret.split())
        if not secret or len(secret) > 2000:
            return None, None
        if secret.startswith(CONNECT_CODE_PREFIX):
            try:
                d = parse_connect_code(secret)
                rec, _ = store.redeem_connect_claim(claim_id(d["claim_bytes"]))
                if rec is None:
                    return None, None
                tok = open_token(d["claim_bytes"], rec["token_box"])
                if tok and rec["user"] == d["user"] and store.token_is_active(rec["user"], hash_token(tok)):
                    return rec["user"], None
            except (ValueError, KeyError):
                pass
            return None, None
        user = store.authenticate(secret)
        return user, (hash_token(secret) if user else None)

    def login_page(error: str = "", status: int = 200, en: bool = False) -> Response:
        err = f'<p class="err" role="alert">{e(error)}</p>' if error else ""
        if en:  # v85: 英語表示。項目・送信先は同じ（hidden の lang=en だけ足す）
            return page(
                "Account page",
                f"""<h1>Account page</h1>{lang_switch("/me", True)}
<p>Enter your member key (or the connection code shown on the completion page) to open the page for your account.</p>{err}
<form method="post" action="/me"><input type="hidden" name="action" value="login">{lang_hidden(True)}
<label>Member key (starts with abr_) or connection code (starts with abc2.)<br><input type="password" name="secret" autocomplete="off" required></label>
<button type="submit">Open</button></form>
<p><small>If you open the page with a connection code, that code is used up (to connect your AI, issue a new connection code on the account page).
The page closes automatically after 30 minutes.<br>No account yet? <a href="/connect/start?lang=en">Start on your own</a> (if you received an invite, open that invite link instead).</small></p>""",
                status,
                lang="en",
            )
        return page(
            "管理画面",
            f"""<h1>管理画面</h1>{lang_switch("/me", False)}
<p>あなたのメンバーキー（または、完了画面に出た接続コード）を入れると、自分のアカウントの管理画面が開きます。</p>{err}
<form method="post" action="/me"><input type="hidden" name="action" value="login">
<label>メンバーキー（abr_ で始まる）または接続コード（abc2. で始まる）<br><input type="password" name="secret" autocomplete="off" required></label>
<button type="submit">開く</button></form>
<p><small>接続コードで開いた場合、そのコードは使用済みになります（Muse の接続には、管理画面で新しい接続コードを発行してください）。
画面は30分で自動的に閉じます。<br>まだアカウントがない人は <a href="/connect/start">新しく始める</a>（招待が届いている人は、その招待リンクを開いてください）。</small></p>""",
            status,
        )

    def dashboard(
        s: dict, notice: str = "", error: str = "", status: int = 200, open_key: str | None = None, en: bool = False
    ) -> Response:
        if en:
            return dashboard_en(s, notice, error, status, open_key)
        me = s["user"]
        info = store.user_info(me) or {}
        view = store.contacts_view(me)
        csrf = f'<input type="hidden" name="csrf" value="{e(s["csrf"])}">'

        def form(action: str, inner: str, button: str, extra: str = "") -> str:
            return (
                f'<form method="post" action="/me" style="display:inline"{extra}>{csrf}<input type="hidden" name="action" value="{action}">'
                f'{inner}<button type="submit">{e(button)}</button></form>'
            )

        msg = (f'<p class="ok" style="font-size:1.05em" role="status">{e(notice)}</p>' if notice else "") + (
            f'<p class="err" role="alert">{e(error)}</p>' if error else ""
        )
        conn_rows = (
            "".join(
                f"<li><b>{e(c['display_name'])}</b>（{e(c['user_id'])}）"
                + (f" — あなたの呼び名: {e(c['label'])}" if c.get("label") else "")
                + f" <small>[{VIA_JA[c['via']]}]</small><br>"
                + form("disconnect", f'<input type="hidden" name="peer" value="{e(c["user_id"])}">', "解除する")
                + "</li>"
                for c in view["connected"]
            )
            or "<li>まだ誰ともつながっていません。</li>"
        )
        pending = [a for a in view["added"] if a["status"] == "pending"]
        added_rows = (
            "".join(
                f"<li><b>{e(a['user_id'])}</b> — あなたの呼び名: {e(a['label'])} <small>（相手の登録待ち）</small><br>"
                + form("cancel", f'<input type="hidden" name="target" value="{e(a["user_id"])}">', "登録を取り消す")
                + "</li>"
                for a in pending
            )
            or "<li>相手の登録待ちはありません。</li>"
        )
        me_rows = (
            "".join(
                f"<li><b>{e(a['display_name'])}</b>（{e(a['user_id'])}）<br>"
                + form(
                    "add",
                    f'<input type="hidden" name="target" value="{e(a["user_id"])}">'
                    f'<label>この人をあなたが呼ぶ名前<input type="text" name="label" maxlength="40" required autocomplete="off"></label>',
                    "登録してつながる",
                )
                + "</li>"
                for a in view["added_me"]
            )
            or "<li>いまはいません。</li>"
        )
        pol = policies.view_for(me, [c["user_id"] for c in view["connected"]]) if policies is not None else None
        pol_html = ""
        if pol:
            rows = "".join(
                f"<li>{e(CATEGORY_JA.get(c, c))}: <b>{e(RULE_JA.get(pol['default'][c]['rule'], pol['default'][c]['rule']))}</b></li>"
                for c in g.ALL_CATEGORIES
            )
            overrides = []
            for r, cats in pol["by_recipient"].items():
                diff = [
                    f"{CATEGORY_JA.get(c, c)}: {RULE_JA.get(v['rule'], v['rule'])}"
                    for c, v in cats.items()
                    if v["source"] == "recipient"
                ]
                if diff:
                    overrides.append(f"<li>{e(r)} 宛て: {e('、'.join(diff))}</li>")
            pol_html = (
                f"<ul>{rows}</ul>"
                + (f"<p>相手別の設定:</p><ul>{''.join(overrides)}</ul>" if overrides else "")
                + "<p><small>変更は、あなたの Muse に頼んでください（set_policy）。この画面では変更できません。</small></p>"
            )
        is_operator = info.get("role") == "operator"
        delete_html = (
            "<p><small>運営者のアカウントは、この画面からは削除できません。</small></p>"
            if is_operator
            else f"""<p>あなたのアカウントと、サーバーにあるあなたの記録（表示名・キー・つながり・相互登録・開示ポリシー・配送待ちのメッセージ・発行した招待{"・日程調整の設定と交渉" if neg is not None else ""}など）を<b>完全に消します。取り消せません。</b></p>
<details><summary>アカウントを削除する</summary>
<form method="post" action="/me">{csrf}<input type="hidden" name="action" value="delete">
<label>本人確認のため、メンバーキー（または、あなたの未使用の接続コード）をもう一度入れてください<br><input type="password" name="secret" autocomplete="off" required></label>
<label>確認のため、あなたの ID（<b>{e(me)}</b>）を入力してください<br><input type="text" name="confirm_id" autocomplete="off" required></label>
<button type="submit" style="background:var(--err)">完全に削除する</button></form></details>"""
        )
        return page(
            "管理画面",
            f"""<h1>管理画面</h1>{lang_switch("/me", False)}{msg}
<div class="box">あなたの ID: <b>{e(me)}</b><br>表示名: <b>{e(info.get("display_name"))}</b>
<small><br>ID はあとから変えられません（相手の登録・つながり・開示ポリシーが ID を指しているため）。</small></div>
{
                form(
                    "name",
                    f'<label>表示名を変える（40文字まで）<input type="text" name="display_name" maxlength="40" required autocomplete="off" value="{e(info.get("display_name"))}"></label>',
                    "変更する",
                )
            }
<h2>接続コードの発行</h2>
<p>別の端末や、つなぎ直しのときに使います。発行した接続コードは1回限り・30分有効です（今の接続はそのまま使えます）。</p>
{form("code", "", "接続コードを発行する")}
<h2>つながっている相手</h2><ul>{conn_rows}</ul>
<h2 id="own-accounts">自分のアカウント（紐付け・表示のみ）</h2>{render_own_accounts(store, me)}
<h2>相手を登録する（相互登録）</h2>
<p>相手の ID と、その人をあなたが呼ぶ名前を登録します。<b>相手もあなたを登録した時点で</b>つながり、送受信できるようになります。呼び名はあなたにだけ見えます。</p>
{
                form(
                    "add",
                    '<label>相手の ID<input type="text" name="target" maxlength="40" required autocomplete="off" autocapitalize="none" spellcheck="false"></label>'
                    '<label>その人をあなたが呼ぶ名前（40文字まで）<input type="text" name="label" maxlength="40" required autocomplete="off"></label>',
                    "登録する",
                )
            }
<h3>あなたが追加した相手（相手の登録待ち）</h3><ul>{added_rows}</ul>
<h3>あなたを追加した人</h3><p><small>あなたを登録した人の ID と表示名です。あなたも登録するとつながります。</small></p><ul>{
                me_rows
            }</ul>
<h2>開示ポリシー（表示のみ）</h2>{pol_html}
{
                f'<h2 id="autonomy">日程調整の自律（試験中）</h2>{render_autonomy(neg, me, view["connected"], csrf, open_key)}'
                if neg is not None
                else ""
            }
<h2>アカウントの削除</h2>{delete_html}
<hr style="border:0;border-top:1px solid var(--border);margin:1.6em 0 0">
{form("logout", "", "管理画面を閉じる")}""",
            status,
        )

    def dashboard_en(s: dict, notice: str, error: str, status: int, open_key: str | None) -> Response:
        """v85: 管理画面の英語表示。表示する項目・フォームの項目と送信先・できる操作は日本語版と同じ。"""
        me = s["user"]
        info = store.user_info(me) or {}
        view = store.contacts_view(me)
        csrf = f'<input type="hidden" name="csrf" value="{e(s["csrf"])}">{lang_hidden(True)}'

        def form(action: str, inner: str, button: str, extra: str = "") -> str:
            return (
                f'<form method="post" action="/me" style="display:inline"{extra}>{csrf}<input type="hidden" name="action" value="{action}">'
                f'{inner}<button type="submit">{e(button)}</button></form>'
            )

        msg = (f'<p class="ok" style="font-size:1.05em" role="status">{e(notice)}</p>' if notice else "") + (
            f'<p class="err" role="alert">{e(error)}</p>' if error else ""
        )
        conn_rows = (
            "".join(
                f"<li><b>{e(c['display_name'])}</b> ({e(c['user_id'])})"
                + (f" — your label: {e(c['label'])}" if c.get("label") else "")
                + f" <small>[{VIA_EN[c['via']]}]</small><br>"
                + form("disconnect", f'<input type="hidden" name="peer" value="{e(c["user_id"])}">', "Disconnect")
                + "</li>"
                for c in view["connected"]
            )
            or "<li>You are not connected with anyone yet.</li>"
        )
        pending = [a for a in view["added"] if a["status"] == "pending"]
        added_rows = (
            "".join(
                f"<li><b>{e(a['user_id'])}</b> — your label: {e(a['label'])} <small>(waiting for them to register you)</small><br>"
                + form(
                    "cancel", f'<input type="hidden" name="target" value="{e(a["user_id"])}">', "Cancel registration"
                )
                + "</li>"
                for a in pending
            )
            or "<li>No registrations are waiting.</li>"
        )
        me_rows = (
            "".join(
                f"<li><b>{e(a['display_name'])}</b> ({e(a['user_id'])})<br>"
                + form(
                    "add",
                    f'<input type="hidden" name="target" value="{e(a["user_id"])}">'
                    f'<label>The name you use for this person<input type="text" name="label" maxlength="40" required autocomplete="off"></label>',
                    "Register and connect",
                )
                + "</li>"
                for a in view["added_me"]
            )
            or "<li>No one right now.</li>"
        )
        pol = policies.view_for(me, [c["user_id"] for c in view["connected"]]) if policies is not None else None
        pol_html = ""
        if pol:
            rows = "".join(
                f"<li>{e(CATEGORY_EN.get(c, c))} (<code>{e(c)}</code>): <b>{e(RULE_EN.get(pol['default'][c]['rule'], pol['default'][c]['rule']))}</b></li>"
                for c in g.ALL_CATEGORIES
            )
            overrides = []
            for r, cats in pol["by_recipient"].items():
                diff = [
                    f"{CATEGORY_EN.get(c, c)}: {RULE_EN.get(v['rule'], v['rule'])}"
                    for c, v in cats.items()
                    if v["source"] == "recipient"
                ]
                if diff:
                    overrides.append(f"<li>To {e(r)}: {e(', '.join(diff))}</li>")
            pol_html = (
                f"<ul>{rows}</ul>"
                + (f"<p>Settings for specific people:</p><ul>{''.join(overrides)}</ul>" if overrides else "")
                + "<p><small>To change it, ask your AI (set_policy). It cannot be changed on this page.</small></p>"
            )
        is_operator = info.get("role") == "operator"
        delete_html = (
            "<p><small>The operator's account cannot be deleted on this page.</small></p>"
            if is_operator
            else f"""<p>This <b>permanently deletes</b> your account and your records on the server (display name, keys, connections, mutual registrations, disclosure policy, messages waiting for delivery, invites you issued{", scheduling settings and negotiations" if neg is not None else ""}, and so on). <b>It cannot be undone.</b></p>
<details><summary>Delete account</summary>
<form method="post" action="/me">{csrf}<input type="hidden" name="action" value="delete">
<label>To confirm it is you, enter your member key (or an unused connection code of yours) again<br><input type="password" name="secret" autocomplete="off" required></label>
<label>To confirm, type your ID (<b>{e(me)}</b>)<br><input type="text" name="confirm_id" autocomplete="off" required></label>
<button type="submit" style="background:var(--err)">Delete permanently</button></form></details>"""
        )
        return page(
            "Account page",
            f"""<h1>Account page</h1>{lang_switch("/me", True)}{msg}
<div class="box">Your ID: <b>{e(me)}</b><br>Display name: <b>{e(info.get("display_name"))}</b>
<small><br>Your ID cannot be changed later (registrations, connections, and disclosure policies refer to it).</small></div>
{
                form(
                    "name",
                    f'<label>Change display name (up to 40 characters)<input type="text" name="display_name" maxlength="40" required autocomplete="off" value="{e(info.get("display_name"))}"></label>',
                    "Change",
                )
            }
<h2>Issue a connection code</h2>
<p>Use it on another device or when you reconnect. A connection code is single use and valid for 30 minutes (your current connection keeps working).</p>
{form("code", "", "Issue a connection code")}
<h2>People you are connected with</h2><ul>{conn_rows}</ul>
<h2 id="own-accounts">Your own accounts (linked, view only)</h2>{render_own_accounts(store, me, en=True)}
<h2>Register someone (mutual registration)</h2>
<p>Register the other person's ID and the name you use for them. <b>When they register you too</b>, you are connected and can send and receive messages. The label is visible only to you.</p>
{
                form(
                    "add",
                    '<label>Their ID<input type="text" name="target" maxlength="40" required autocomplete="off" autocapitalize="none" spellcheck="false"></label>'
                    '<label>The name you use for them (up to 40 characters)<input type="text" name="label" maxlength="40" required autocomplete="off"></label>',
                    "Register",
                )
            }
<h3>People you added (waiting for them to register you)</h3><ul>{added_rows}</ul>
<h3>People who added you</h3><p><small>The IDs and display names of people who registered you. If you register them too, you are connected.</small></p><ul>{
                me_rows
            }</ul>
<h2>Disclosure policy (view only)</h2>{pol_html}
{
                f'<h2 id="autonomy">Scheduling autonomy (trial)</h2>{render_autonomy(neg, me, view["connected"], csrf, open_key, en=True)}'
                if neg is not None
                else ""
            }
<h2>Delete account</h2>{delete_html}
<hr style="border:0;border-top:1px solid var(--border);margin:1.6em 0 0">
{form("logout", "", "Close the account page")}""",
            status,
            lang="en",
        )

    async def me_get(request: Request) -> Response:
        s = session(request)
        en = request_lang(request) == "en"  # v85: ?lang= か Accept-Language（同意画面と同じ方式）
        return dashboard(s, en=en) if s else login_page(en=en)

    async def me_post(request: Request) -> Response:
        if not is_same_origin(request):
            if request_lang(request) == "en":  # 本文は読まない（言語は Accept-Language で決める）
                return page("Error", f'<p class="err">{CONSENT_EN["bad_origin"]}</p>', 403, lang="en")
            return page("エラー", '<p class="err">不正なリクエスト元です。</p>', 403)
        ip = request_ip(request)
        form = await request.form()
        action = str(form.get("action", ""))
        # v85: 英語の画面のフォームは hidden の lang=en を送る。表示の言語だけを変え、処理は同じ
        en = request_lang(request, form) == "en"

        def t(ja: str, en_text: str) -> str:
            return en_text if en else ja

        me_url = "/me?lang=en" if en else "/me"
        if action == "login":
            if (r := throttled_page(ip, en)) is not None:
                return r
            user, _ = secret_to_user(str(form.get("secret", "")))
            if user is None:
                limiter.fail(ip)
                store.audit(None, "auth_failed", None, path="/me", client=ip, had_token=True)
                return login_page(
                    t(
                        "キー（または接続コード）が正しくないか、使用済み・期限切れです。",
                        "The key (or connection code) is wrong, already used, or expired.",
                    ),
                    401,
                    en,
                )
            sid = secrets.token_urlsafe(32)
            store.create_owner_session(user, h(sid), secrets.token_urlsafe(24), SESSION_TTL, "me")
            log_action(user, "login")
            resp = RedirectResponse(me_url, status_code=303, headers={"Cache-Control": "no-store"})
            resp.set_cookie(
                COOKIE, sid, max_age=SESSION_TTL, httponly=True, samesite="strict", path="/me", secure=secure
            )
            return resp
        s = session(request)
        if s is None:
            return login_page(
                t("画面の有効期限が切れました。もう一度開いてください。", "The page has expired. Open it again."),
                401,
                en,
            )
        if not hmac.compare_digest(str(form.get("csrf", "")), s["csrf"]):
            if en:
                return page(
                    "Error", '<p class="err">This page is out of date. Open the account page again.</p>', 403, lang="en"
                )
            return page("エラー", '<p class="err">画面が古くなっています。管理画面を開き直してください。</p>', 403)

        def dash(notice: str = "", error: str = "", status: int = 200, open_key: str | None = None) -> Response:
            return dashboard(s, notice=notice, error=error, status=status, open_key=open_key, en=en)

        me = s["user"]
        if action == "logout":
            store.drop_owner_session(h(request.cookies.get(COOKIE, "")))
            log_action(me, "logout")
            resp = RedirectResponse(me_url, status_code=303)
            resp.delete_cookie(COOKIE, path="/me")
            return resp
        if action == "name":
            name = store.set_display_name(me, str(form.get("display_name", "")))
            if name is None:
                return dash(
                    error=t("表示名を 1〜40 文字で入れてください。", "The display name must be 1–40 characters."),
                    status=400,
                )
            log_action(me, "display_name")
            return dash(notice=t("表示名を変更しました。", "Your display name has been changed."))
        if action == "code":
            token = new_token()
            if not store.issue_member_token(me, hash_token(token), "me_code"):
                return dash(error=t("発行できませんでした。", "The code could not be issued."), status=400)
            log_action(me, "connect_code")
            if en:
                return finish_page(
                    f"<p>A new connection code has been issued for you ({e(me)}). Your existing connections keep working.</p>"
                    '<p><small><a href="/me?lang=en">Back to the account page</a></small></p>',
                    me,
                    token,
                    "issue another one on the account page",
                    title="Connection code",
                    headline="A connection code has been issued",
                    lang="en",
                )
            return finish_page(
                f"<p>あなた（{e(me)}）の新しい接続コードを発行しました。今までの接続はそのまま使えます。</p>"
                '<p><small><a href="/me">管理画面に戻る</a></small></p>',
                me,
                token,
                "管理画面でもう一度発行してください",
                title="接続コード",
                headline="接続コードを発行しました",
            )
        if action == "disconnect":
            peer = str(form.get("peer", "")).strip()[:40]
            if not store.disconnect(me, peer, actor=f"self:{me}"):
                return dash(
                    error=t(
                        "解除できませんでした（すでにつながっていません）。",
                        "Could not disconnect (you are no longer connected).",
                    ),
                    status=400,
                )
            log_action(me, "disconnect")
            return dash(notice=t("つながりを解除しました。", "Disconnected."))
        if action == "add":
            res, reason = accounts.add_contact_checked(store, me, form.get("target"), form.get("label"))
            log_action(me, "contact_add")
            if res is None:
                errs = accounts.CONTACT_ERRORS_PAGE_EN if en else accounts.CONTACT_ERRORS
                return dash(error=errs[reason], status=429 if reason == "rate" else 400)
            return dash(
                notice=t("登録しました。つながりました。", "Registered. You are now connected.")
                if res["status"] == "connected"
                else t(
                    "登録しました。相手もあなたを登録すると、つながります。",
                    "Registered. You will be connected when they register you too.",
                ),
            )
        if action == "cancel":
            st = store.cancel_contact(me, str(form.get("target", "")).strip()[:40])
            log_action(me, "contact_cancel")
            if st == "connected":
                return dash(
                    error=t(
                        "すでにつながっている相手です。やめるときは「解除する」を使ってください。",
                        "You are already connected with this person. To end it, use “Disconnect”.",
                    ),
                    status=400,
                )
            return dash(
                notice=t("登録を取り消しました。", "The registration has been cancelled.") if st == "cancelled" else "",
                error="" if st == "cancelled" else t("その登録はありません。", "There is no such registration."),
                status=200 if st == "cancelled" else 400,
            )
        if action in ("autonomy", "autonomy_reset") and neg is not None:
            rid = str(form.get("recipient", "")).strip()[:40]
            if rid != "*" and rid not in {c["user_id"] for c in store.contacts_view(me)["connected"]}:
                return dash(
                    error=t("つながっている相手ではありません。", AUTONOMY_ERRORS_EN["not_connected"]), status=400
                )
            before = neg.get_policy(me, rid)
            try:
                if action == "autonomy_reset":
                    res = neg.reset_policy(me, rid)
                else:

                    def iv(k: str) -> int:
                        try:
                            return int(str(form.get(k, "")).strip())
                        except ValueError:
                            raise ngm.NegotiationError("schema", "数字の欄には数字を入れてください") from None

                    ceiling = {
                        "weekdays": form.getlist("weekdays"),
                        "hours": {
                            "from": str(form.get("hours_from", ""))[:5],
                            "to": str(form.get("hours_to", ""))[:5],
                            "tz": str(form.get("tz", "")) or before["ceiling"]["hours"]["tz"],
                        },
                        "duration_min": {"min": iv("dur_min"), "max": iv("dur_max")},
                        "modes": form.getlist("modes"),
                        "window_max_days": iv("window_max_days"),
                        "max_rounds": iv("max_rounds"),
                        "lead_time_hours": iv("lead_time_hours"),
                    }
                    res = neg.set_policy(
                        me,
                        rid,
                        str(form.get("autonomy", "")),
                        str(form.get("disclosure", "")),
                        ceiling,
                        form.getlist("may_use"),
                    )
            except ngm.NegotiationError as ex:
                if en:  # 検証の詳しい理由（negotiation の文）は日本語だけなので、英語では種類ごとの文にする
                    err = "Could not save: " + AUTONOMY_ERRORS_EN.get(ex.code, "Some values are not valid.")
                else:
                    err = "保存できませんでした: " + AUTONOMY_ERRORS.get(ex.code, ex.message)
                return dash(error=err, status=400, open_key=rid)
            log_action(me, action)
            after = neg.get_policy(me, rid)
            if en:
                parts = ["Reset to the default." if action == "autonomy_reset" else "Saved."]
                done_en = [
                    x
                    for x in (
                        f"stopped {res.get('negotiations_cancelled', 0)} negotiation(s) in progress"
                        if res.get("negotiations_cancelled")
                        else "",
                        f"revoked {res.get('mandates_revoked', 0)} unused mandate(s)"
                        if res.get("mandates_revoked")
                        else "",
                    )
                    if x
                ]
                if done_en:
                    parts.append(" Outside the new settings: " + " and ".join(done_en) + ".")
                if widened(before, after):
                    parts.append(
                        " The widened part applies from the next mandate you make (not to negotiations in progress)."
                    )
                return dash(notice="".join(parts), open_key=rid)
            parts = ["既定に戻しました。" if action == "autonomy_reset" else "保存しました。"]
            done = [
                x
                for x in (
                    f"進行中の交渉 {res.get('negotiations_cancelled', 0)}件を中断し"
                    if res.get("negotiations_cancelled")
                    else "",
                    f"未使用のマンデート {res.get('mandates_revoked', 0)}件を取り消し"
                    if res.get("mandates_revoked")
                    else "",
                )
                if x
            ]
            if done:
                parts.append("新しい設定に合わない" + "、".join(done) + "ました。")
            if widened(before, after):
                parts.append("広げた分は、次に作るマンデートから効きます（進行中の交渉には効きません）。")
            return dash(notice="".join(parts), open_key=rid)
        if action == "delete":
            if (r := throttled_page(ip, en)) is not None:
                return r
            info = store.user_info(me) or {}
            if info.get("role") == "operator":
                return dash(
                    error=t(
                        "運営者のアカウントは、この画面からは削除できません。",
                        "The operator's account cannot be deleted on this page.",
                    ),
                    status=403,
                )
            secret = "".join(str(form.get("secret", "")).split())
            if secret.startswith(CONNECT_CODE_PREFIX):
                ok_secret = secret_to_user(secret)[0] == me  # 本人の未使用の接続コード（使用済みになる）
            else:
                ok_secret = bool(secret) and store.verify_member_secret_hash(me, hash_token(secret))
            if not ok_secret:
                limiter.fail(ip)
                store.audit(me, "member_page", None, action="delete_rejected")
                return dash(
                    error=t(
                        "メンバーキー（または接続コード）が正しくありません。削除はしていません。",
                        "The member key (or connection code) is wrong. Nothing has been deleted.",
                    ),
                    status=401,
                )
            if str(form.get("confirm_id", "")).strip() != me:
                return dash(
                    error=t(
                        "入力した ID があなたの ID と一致しません。削除はしていません。",
                        "The ID you typed does not match your ID. Nothing has been deleted.",
                    ),
                    status=400,
                )
            log_action(me, "delete")
            store.delete_member(me, actor=f"self:{me}")
            if en:
                resp = page(
                    "Deleted",
                    "<h1>Your account has been deleted</h1><p>Your account and your records on the server have been deleted. "
                    "The connector you added to your AI no longer works (remove it from your AI's settings).</p>"
                    "<p><small>The audit log keeps only the fact that the deletion was carried out and your ID, and these are deleted "
                    "automatically after 30 days.</small></p>",
                    lang="en",
                )
            else:
                resp = page(
                    "削除しました",
                    "<h1>アカウントを削除しました</h1><p>あなたのアカウントと、サーバーにあったあなたの記録を消しました。"
                    "Muse に追加したコネクターも、もう使えません（Muse の設定から外してください）。</p>"
                    "<p><small>監査ログには「削除を実行した」事実と ID だけが残り、30日で自動的に消えます。</small></p>",
                )
            resp.delete_cookie(COOKIE, path="/me")
            return resp
        return dash(error=t("不明な操作です。", "Unknown action."), status=400)

    return [Route("/me", me_get, methods=["GET"]), Route("/me", me_post, methods=["POST"])]
