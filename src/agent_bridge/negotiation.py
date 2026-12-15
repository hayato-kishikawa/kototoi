"""v43: 自律調整プロトコル（日程調整・1対1）のサーバー側コア。運営者フラグの内側（試験中）。
v93: メンバー単位の許可リストを廃止。BRIDGE_NEGOTIATION=1 のサーバーでは全メンバーが使え、実際のコントロールは
各メンバーの相手×目的の自律設定（既定 off）と、確認コードで確定したマンデート。
v94: 相手がまだ任せていない（相手の自律設定が off）とき、交渉は弾かずに awaiting_owner（任せるかの判断待ち）で保持する。
受信側のエージェントは、提案を持ち主に見せて「この相手との日程調整を任せるか」を一度だけ聞く。任せるなら持ち主の明示の返事で
自律設定とマンデートを設定して最初の手を打ち、任せないなら negotiate_owner_reply で承認レーンへ移す（handed_over）か断る（failed）。
サーバーが自律設定を自動でオンにすることはない。

仕様の正本は自律調整プロトコルの設計文書（v40 本体＋v40b 追記）。未決事項 Q1〜Q19 は設計書の推奨どおり:
- 2つのレーン: 承認レーン（create_draft → 確認コード → send_draft）はそのまま。自律レーンは「相手×目的の自律設定が mandate」かつ
  「持ち主が確認コードで確定したマンデート」の内側だけ。
- 状態: awaiting_owner（v94）/ open / countered / tentative / needs_review / agreed / failed / expired / cancelled / handed_over。手番制（手番でない側の手は 409）。
- 往復の上限 N（既定6・最大10）は交渉の共有状態。すべての応答に budget を付ける。残り 0 では対案を出せない。
  上限に達して合意しなければ needs_review（延長／引き取り／終了。延長は双方の同意・1回まで・+1〜4・合計12まで。判断期限24時間）。
- 粒度: L1＝提示された候補への free/busy だけ／L2＝＋自分から候補を出す（交渉の開始もここから）／L3＝＋時間帯の傾向（hint）。
- 合意は仮合意（tentative）のあと、双方の持ち主が確認コードで確定して成立（agreed）。
- 交渉の行と手は終了後7日で削除（成立は枠の終了＋1日のほうが遅ければそちら）。監査ログには候補日時を書かない。

サーバーが強制できないこと（エージェントの責任）: free/busy がカレンダーと一致しているか、参照してよい情報（may_use）だけを見たか、
残り回数に応じて案を絞り込むか（収束）。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from mcp.server.mcpserver import Context

from . import connector_mode as cm
from .same_owner import SAME_OWNER_RATE_FACTOR

ENV_FLAG = "BRIDGE_NEGOTIATION"  # 1 のときだけツールを出す（運営者フラグ・既定は出さない）
# v93: v43〜v92 の許可リスト（meta の autonomy_users）は廃止。残っていれば Store の起動時に消す（db.py）

PURPOSE = "scheduling"
MEETING_PURPOSES = ("business_1on1", "private_meetup", "call")
MODES = ("online", "in_person", "either")
DISCLOSURES = ("L1", "L2", "L3")
MAY_USE = ("free_busy", "event_details", "location", "travel_time", "preferences", "constraints")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DAY_PARTS = ("morning", "afternoon", "evening")
DECLINE_REASONS = ("no_overlap", "outside_my_window", "not_now")
CANCEL_REASONS = ("owner_request", "plans_changed")
REVIEW_CHOICES = ("extend", "handover", "end")
TERMINAL = ("agreed", "failed", "expired", "cancelled", "handed_over")
# v94: awaiting_owner＝応答側の持ち主が、この相手との日程調整を任せるかをまだ決めていない（交渉は保持し、相手の手は届いている）
ACTIVE = ("awaiting_owner", "open", "countered", "tentative", "needs_review")
ACTIVE_SQL = "('awaiting_owner','open','countered','tentative','needs_review')"
OWNER_REPLY_CHOICES = ("handover", "decline")  # v94: 持ち主が任せないと答えたとき（承認レーンで扱う／断る）

MAX_CANDIDATES = 5
STEP_MIN = 15
DEFAULT_ROUNDS, MAX_ROUNDS, MIN_ROUNDS, ABS_MAX_ROUNDS = 6, 10, 2, 12
MAX_EXTENSIONS, EXTEND_MIN, EXTEND_MAX, EXTEND_DEFAULT = 1, 1, 4, 2
DEFAULT_TTL_H, MAX_TTL_H = 72, 14 * 24
CONFIRM_TTL_H, REVIEW_TTL_H = 24, 24
WINDOW_MAX_DAYS = 21
KEEP_DAYS = 7
MANDATE_CONFIRM_TTL_H = 1
MANDATE_DEFAULT_VALID_H, MANDATE_MAX_VALID_H = 72, 14 * 24
MAX_ACTIVE_PER_USER, MAX_STARTS_PER_DAY = 10, 20  # Q13
MAX_CODE_ATTEMPTS = 5

DEFAULT_CEILING = {
    "weekdays": list(WEEKDAYS),
    "hours": {"from": "07:00", "to": "22:00", "tz": "Asia/Tokyo"},
    "duration_min": {"min": 15, "max": 240},
    "modes": ["online", "in_person"],
    "window_max_days": WINDOW_MAX_DAYS,
    "max_rounds": MAX_ROUNDS,
    "lead_time_hours": 0,
}
TEMPLATES = {  # Q5: 2つだけ。選んだ時点の値をマンデートにコピーする
    "work": {
        "weekdays": ["mon", "tue", "wed", "thu", "fri"],
        "hours": {"from": "09:00", "to": "18:00", "tz": "Asia/Tokyo"},
        "duration_min": {"min": 30, "max": 60},
        "modes": ["online"],
        "window_max_days": 14,
        "max_rounds": 6,
        "lead_time_hours": 24,
        "valid_hours": 72,
    },
    "friends": {
        "weekdays": list(WEEKDAYS),
        "hours": {"from": "10:00", "to": "21:00", "tz": "Asia/Tokyo"},
        "duration_min": {"min": 60, "max": 180},
        "modes": ["online", "in_person"],
        "window_max_days": 14,
        "max_rounds": 6,
        "lead_time_hours": 12,
        "valid_hours": 168,
    },
}
ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
DISCLOSURE_JA = {
    "L1": "L1（相手が出した候補への空き／埋まりだけ）",
    "L2": "L2（＋自分から範囲内の候補を出す）",
    "L3": "L3（＋午前・午後・夜の傾向）",
}


class NegotiationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def _err(code, msg):
    raise NegotiationError(code, msg)


def enabled() -> bool:
    return os.environ.get(ENV_FLAG) == "1"


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(d: datetime) -> str:
    return d.astimezone(UTC).isoformat(timespec="seconds")


def _parse(s: str) -> datetime:
    return datetime.fromisoformat(s)


def _new_id(prefix: str) -> str:
    return prefix + "".join(secrets.choice(ID_ALPHABET) for _ in range(12))


def _code_hash(scope: str, code: str) -> str:
    return hashlib.sha256(f"pac-ng-code\x00{scope}\x00{code.strip().upper()}".encode()).hexdigest()


# ============================================================== 検査（形）
def _exact(obj, keys_required: set, keys_optional: set, where: str) -> dict:
    if not isinstance(obj, dict):
        _err("schema", f"{where} は JSON オブジェクトであること")
    extra = set(obj) - keys_required - keys_optional
    missing = keys_required - set(obj)
    if extra:
        _err("schema", f"{where}: 定義外のフィールド {sorted(extra)}")
    if missing:
        _err("schema", f"{where}: 必須のフィールドが無い {sorted(missing)}")
    return obj


def _int(v, name, lo, hi) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        _err("schema", f"{name} は {lo}〜{hi} の整数")
    return v


def _hhmm(v, name) -> time:
    if not isinstance(v, str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
        _err("schema", f"{name} は HH:MM（24時間制）")
    t = time.fromisoformat(v)
    if t.minute % STEP_MIN:
        _err("schema", f"{name} は {STEP_MIN} 分刻み")
    return t


def _tz(v, name) -> ZoneInfo:
    try:
        return ZoneInfo(str(v))
    except (ZoneInfoNotFoundError, ValueError):
        _err("schema", f"{name} は IANA のタイムゾーン名（例 Asia/Tokyo）")


def _date(v, name) -> date:
    try:
        return date.fromisoformat(str(v))
    except ValueError:
        _err("schema", f"{name} は YYYY-MM-DD")


def _slot(v, where) -> tuple[datetime, datetime]:
    _exact(v, {"start", "end"}, set(), where)
    try:
        s, e = cm._dt(v["start"], f"{where}.start"), cm._dt(v["end"], f"{where}.end")
    except cm.SchemaViolation as ex:
        _err("schema", str(ex))
    for d, n in ((s, "start"), (e, "end")):
        if d.second or d.microsecond or d.minute % STEP_MIN:
            _err("schema", f"{where}.{n} は {STEP_MIN} 分刻み（秒なし）")
    if e <= s:
        _err("schema", f"{where}: end は start より後")
    return s, e


def validate_terms(terms: dict) -> dict:
    """マンデートの条件（＝上限 ceiling と同じ形）を正規化する。window と valid_hours はマンデートだけが持てる。"""
    t = _exact(
        terms,
        {"weekdays", "hours", "duration_min", "modes", "max_rounds", "lead_time_hours"},
        {"window_max_days", "window", "valid_hours"},
        "terms",
    )
    wd = t["weekdays"]
    if not isinstance(wd, list) or not wd or any(x not in WEEKDAYS for x in wd) or len(set(wd)) != len(wd):
        _err("schema", f"weekdays は {list(WEEKDAYS)} の重複なしの1つ以上")
    h = _exact(t["hours"], {"from", "to", "tz"}, set(), "hours")
    hf, ht = _hhmm(h["from"], "hours.from"), _hhmm(h["to"], "hours.to")
    _tz(h["tz"], "hours.tz")
    if ht <= hf:
        _err("schema", "hours.to は hours.from より後")
    dm = _exact(t["duration_min"], {"min", "max"}, set(), "duration_min")
    dmin, dmax = _int(dm["min"], "duration_min.min", 15, 240), _int(dm["max"], "duration_min.max", 15, 240)
    if dmin % STEP_MIN or dmax % STEP_MIN or dmax < dmin:
        _err("schema", "duration_min は 15 の倍数で min ≤ max")
    modes = t["modes"]
    if (
        not isinstance(modes, list)
        or not modes
        or any(x not in ("online", "in_person") for x in modes)
        or len(set(modes)) != len(modes)
    ):
        _err("schema", "modes は online / in_person の重複なしの1つ以上")
    out = {
        "weekdays": [d for d in WEEKDAYS if d in wd],
        "hours": {"from": h["from"], "to": h["to"], "tz": str(h["tz"])},
        "duration_min": {"min": dmin, "max": dmax},
        "modes": [m for m in ("online", "in_person") if m in modes],
        "window_max_days": _int(t.get("window_max_days", WINDOW_MAX_DAYS), "window_max_days", 1, WINDOW_MAX_DAYS),
        "max_rounds": _int(t["max_rounds"], "max_rounds", MIN_ROUNDS, MAX_ROUNDS),
        "lead_time_hours": _int(t["lead_time_hours"], "lead_time_hours", 0, 168),
    }
    if "window" in t:
        w = _exact(t["window"], {"from_date", "to_date"}, set(), "window")
        a, b = _date(w["from_date"], "window.from_date"), _date(w["to_date"], "window.to_date")
        if b < a or (b - a).days + 1 > out["window_max_days"]:
            _err("schema", "window の日数は 1〜window_max_days")
        out["window"] = {"from_date": a.isoformat(), "to_date": b.isoformat()}
    if "valid_hours" in t:
        out["valid_hours"] = _int(t["valid_hours"], "valid_hours", 1, MANDATE_MAX_VALID_H)
    return out


def within_ceiling(terms: dict, ceiling: dict) -> list[str]:
    """マンデートの条件が上限の内側か。外れている項目名の一覧（空なら内側）。"""
    bad = []
    if not set(terms["weekdays"]) <= set(ceiling["weekdays"]):
        bad.append("weekdays")
    if (
        terms["hours"]["tz"] != ceiling["hours"]["tz"]
        or terms["hours"]["from"] < ceiling["hours"]["from"]
        or terms["hours"]["to"] > ceiling["hours"]["to"]
    ):
        bad.append("hours")
    if (
        terms["duration_min"]["min"] < ceiling["duration_min"]["min"]
        or terms["duration_min"]["max"] > ceiling["duration_min"]["max"]
    ):
        bad.append("duration_min")
    if not set(terms["modes"]) <= set(ceiling["modes"]):
        bad.append("modes")
    if terms["window_max_days"] > ceiling["window_max_days"]:
        bad.append("window_max_days")
    if terms["max_rounds"] > ceiling["max_rounds"]:
        bad.append("max_rounds")
    if terms["lead_time_hours"] < ceiling["lead_time_hours"]:
        bad.append("lead_time_hours")
    return bad


def slot_fits(terms: dict, s: datetime, e: datetime, now: datetime, window: dict | None = None) -> str | None:
    """枠がマンデート（と交渉の窓）の内側か。外れていれば理由のコード。"""
    tz = ZoneInfo(terms["hours"]["tz"])
    ls, le = s.astimezone(tz), e.astimezone(tz)
    if ls.date() != le.date():
        return "crosses_midnight"
    if WEEKDAYS[ls.weekday()] not in terms["weekdays"]:
        return "weekday"
    if ls.time() < time.fromisoformat(terms["hours"]["from"]) or le.time() > time.fromisoformat(terms["hours"]["to"]):
        return "hours"
    if s < now + timedelta(hours=terms["lead_time_hours"]):
        return "lead_time"
    mins = int((e - s).total_seconds() // 60)
    if not terms["duration_min"]["min"] <= mins <= terms["duration_min"]["max"]:
        return "duration"
    for w in (terms.get("window"), window):
        if w:
            wtz = ZoneInfo(w.get("tz") or terms["hours"]["tz"])
            d = s.astimezone(wtz).date()
            if not date.fromisoformat(w["from_date"]) <= d <= date.fromisoformat(w["to_date"]):
                return "window"
    return None


def preview_terms(to: str, t: dict, expires_at: str) -> str:
    jp = {"mon": "月", "tue": "火", "wed": "水", "thu": "木", "fri": "金", "sat": "土", "sun": "日"}
    modes = "・".join({"online": "オンライン", "in_person": "対面"}[m] for m in t["modes"])
    win = (
        f"{t['window']['from_date']}〜{t['window']['to_date']}"
        if t.get("window")
        else f"最大{t['window_max_days']}日の範囲"
    )
    return (
        f"相手: {to}／曜日: {''.join(jp[d] for d in t['weekdays'])}／時間帯: {t['hours']['from']}〜{t['hours']['to']}（{t['hours']['tz']}）"
        f"／長さ: {t['duration_min']['min']}〜{t['duration_min']['max']}分／形式: {modes}／期間: {win}"
        f"／往復: 最大{t['max_rounds']}回／{t['lead_time_hours']}時間以内に始まる枠は扱わない"
        + (
            f"／相手に出せる情報: {DISCLOSURE_JA[t['disclosure_cap']]}"
            if t.get("disclosure_cap") in DISCLOSURE_JA
            else ""
        )
        + f"／このマンデートの期限: {expires_at[:16].replace('T', ' ')} UTC"
    )


def classify_change(before: dict, after: dict) -> dict:
    """v45: 自律設定の変更を「広げる」「狭める」の項目に分ける（/me とツールで同じ判定を使う）。"""
    wid, nar = [], []
    if before["autonomy"] != after["autonomy"]:
        (wid if after["autonomy"] == "mandate" else nar).append("autonomy")
    d0, d1 = DISCLOSURES.index(before["disclosure"]), DISCLOSURES.index(after["disclosure"])
    if d1 != d0:
        (wid if d1 > d0 else nar).append("disclosure")
    wid += [f"ceiling.{k}" for k in within_ceiling(after["ceiling"], before["ceiling"])]
    nar += [f"ceiling.{k}" for k in within_ceiling(before["ceiling"], after["ceiling"])]
    mu0, mu1 = set(before["may_use"]), set(after["may_use"])
    if mu1 - mu0:
        wid.append("may_use")
    if mu0 - mu1:
        nar.append("may_use")
    return {"widened": wid, "narrowed": nar, "changed": bool(wid or nar)}


def effect_text(changes: dict, applied: dict, dry_run: bool) -> str:
    """v45: 変更の効き方を持ち主に伝える一文。"""
    if not changes["changed"]:
        return "実際に効く設定は変わりません。"
    parts = []
    if changes["narrowed"]:
        c, m = applied.get("negotiations_cancelled", 0), applied.get("mandates_revoked", 0)
        parts.append(
            "狭める変更は保存した時点で効き、進行中の交渉にも及びます"
            + (
                f"（{'中断になる' if dry_run else '中断した'}交渉 {c}件・{'取り消しになる' if dry_run else '取り消した'}マンデート {m}件）"
                if c or m
                else ""
            )
        )
    if changes["widened"]:
        parts.append("広げる変更は進行中の交渉には効かず、次に作るマンデートから効きます")
    return "。".join(parts) + "。"


# ============================================================== 本体
class Negotiations:
    def __init__(self, store, policies=None):
        self.store, self.policies = store, policies
        self._post: list[tuple] = []  # 拒否したとき、ロールバックのあとで残す記録（拒否の監査・ポリシーによる中断）
        store._purge_hooks.append(self.tick)

    @classmethod
    def shared(cls, store, policies=None) -> Negotiations:
        """v44: 1つの Store に1つ（MCP のツールと /me の画面で同じものを使う。期限処理のフックを二重に登録しない）。"""
        inst = getattr(store, "_negotiations", None)
        if inst is None:
            inst = cls(store, policies)
            store._negotiations = inst
        return inst

    def overview(self, owner: str) -> dict:
        """v44: /me 用。相手別の設定がある相手の一覧と、相手ごとの進行中の交渉の件数（中身は出さない）。"""
        with self.store._lock:
            self._tick_txn_locked()
            own = {
                r["recipient"]
                for r in self._c.execute(
                    "SELECT recipient FROM autonomy_policies WHERE owner=? AND purpose=?", (owner, PURPOSE)
                ).fetchall()
            }
            active: dict[str, int] = {}
            for n in self._c.execute(
                f"SELECT initiator, responder FROM negotiations WHERE (initiator=?1 OR responder=?1) AND state IN {ACTIVE_SQL}",
                (owner,),
            ).fetchall():
                peer = n["responder"] if n["initiator"] == owner else n["initiator"]
                active[peer] = active.get(peer, 0) + 1
            return {"explicit": own, "active": active}

    def availability_denied(self, owner: str, recipient: str) -> bool:
        with self.store._lock:
            return self._availability_denied_locked(owner, recipient)

    # ---- 基本 -------------------------------------------------------------------------------
    @property
    def _c(self):
        return self.store._conn

    def _audit(self, actor, event, **detail):
        self.store._audit_locked(actor, event, None, **detail)

    def _availability_denied_locked(self, owner: str, recipient: str, raw: bool = False) -> bool:
        """開示ポリシーで、この相手への availability が deny か（store のロックの中で使う。PolicyStore.lookup と同じ順で読む）。
        raw=True は紐付け（same-owner）の上乗せを見ずに、保存してある設定だけで判定する。"""
        if not raw and self.store._same_owner_locked(owner, recipient):
            return False  # same-owner: 紐付けた自分のアカウント宛ては全カテゴリ素通し
        for r in (recipient, "*"):
            row = self._c.execute(
                "SELECT rule FROM member_policies WHERE owner=? AND recipient=? AND category='availability'", (owner, r)
            ).fetchone()
            if row:
                return row["rule"] == "deny"
        if self.policies is not None:
            try:
                return self.policies.template_default().get("availability", "deny") == "deny"
            except Exception:
                return False
        return False

    def _connected(self, a, b) -> bool:
        ua, ub = (a, b) if a < b else (b, a)
        return self._c.execute("SELECT 1 FROM connections WHERE user_a=? AND user_b=?", (ua, ub)).fetchone() is not None

    def _active_user(self, u) -> bool:
        return self._c.execute("SELECT 1 FROM users WHERE name=? AND disabled_at IS NULL", (u,)).fetchone() is not None

    # ---- 自律ポリシー（相手×目的） -------------------------------------------------------------
    def _policy_locked(self, owner: str, recipient: str, raw: bool = False) -> dict:
        """相手×目的の自律設定（相手別 → 既定 → 初期値）。raw=True は紐付け（same-owner）の上乗せを見ず、保存してある設定だけを返す。"""
        if not raw and recipient != "*" and self.store._same_owner_locked(owner, recipient):
            return self._same_owner_policy_locked(owner)
        for r in (recipient, "*"):
            row = self._c.execute(
                "SELECT * FROM autonomy_policies WHERE owner=? AND recipient=? AND purpose=?", (owner, r, PURPOSE)
            ).fetchone()
            if row:
                return {
                    "autonomy": row["autonomy"],
                    "disclosure": row["disclosure"],
                    "may_use": json.loads(row["may_use"]),
                    "ceiling": json.loads(row["ceiling"]),
                    "source": "recipient" if r != "*" else "default",
                }
        return {
            "autonomy": "off",
            "disclosure": "L1",
            "may_use": ["free_busy"],
            "ceiling": dict(DEFAULT_CEILING),
            "source": "builtin",
        }

    def _same_owner_policy_locked(self, owner: str) -> dict:
        """same-owner（Spec 1.3.0）: 紐付けた自分のアカウント宛ては mandate 済みとして扱う。保存してある設定は書き換えない
        （上から重ねるだけ。解除すると保存してある設定がそのまま効く）。上限は最も広い形（時刻は本人の既定の設定のタイムゾーン）。"""
        tz = self._policy_locked(owner, "*")["ceiling"].get("hours", {}).get("tz", DEFAULT_CEILING["hours"]["tz"])
        return {
            "autonomy": "mandate",
            "disclosure": "L3",
            "may_use": list(MAY_USE),
            "ceiling": {
                **DEFAULT_CEILING,
                "weekdays": list(WEEKDAYS),
                "hours": {"from": "00:00", "to": "23:59", "tz": tz},
                "duration_min": {"min": STEP_MIN, "max": 240},
                "modes": ["online", "in_person"],
                "max_rounds": MAX_ROUNDS,
                "lead_time_hours": 0,
            },
            "source": "same_owner",
        }

    def get_policy(self, owner: str, recipient: str, raw: bool = False) -> dict:
        with self.store._lock:
            return self._policy_locked(owner, recipient, raw=raw)

    def set_policy(
        self,
        owner: str,
        recipient: str,
        autonomy: str | None = None,
        disclosure: str | None = None,
        ceiling: dict | None = None,
        may_use: list | None = None,
        dry_run: bool = False,
    ) -> dict:
        """自律設定を変える。v45: 省略した項目は今の値のまま（ceiling は渡したキーだけ上書き。hours・duration_min も中のキー単位）。
        autonomy='inherit' はその行を消して既定に戻す（相手別 → 既定、既定 → 初期値）。dry_run=True なら保存せず、
        変更前後・広げる／狭める項目・中断／取り消しになる件数だけを返す（チャットで持ち主に変更案を見せるため）。"""
        if autonomy is not None and autonomy not in ("off", "mandate", "inherit"):
            _err("schema", "autonomy は off / mandate / inherit（inherit は既定に戻す）")
        if disclosure is not None and disclosure not in DISCLOSURES:
            _err("schema", f"disclosure は {DISCLOSURES} のいずれか")
        if may_use is not None and (not isinstance(may_use, list) or any(x not in MAY_USE for x in may_use)):
            _err("schema", f"may_use は {MAY_USE} の部分集合")
        if ceiling is not None and not isinstance(ceiling, dict):
            _err("schema", "ceiling は JSON オブジェクト（変えたいキーだけでよい）")
        reset = autonomy == "inherit"
        if reset and (disclosure is not None or ceiling is not None or may_use is not None):
            _err("schema", "autonomy=inherit のときは、ほかの項目を指定しないでください（既定に戻すだけ）")
        with self.store._lock:
            self._c.execute("BEGIN IMMEDIATE")
            try:
                if recipient != "*" and (
                    recipient == owner or not self._active_user(recipient) or not self._connected(owner, recipient)
                ):
                    _err("not_connected", f"'{recipient}' はあなたが接続している相手ではありません")
                # same-owner: 紐付け中の相手でも、変更は保存してある設定に対して行う（上乗せ分は保存しない。解除後に効く）
                linked = recipient != "*" and self.store._same_owner_locked(owner, recipient)
                before = self._policy_locked(owner, recipient, raw=True)
                removed = 0
                if reset:
                    removed = self._c.execute(
                        "DELETE FROM autonomy_policies WHERE owner=? AND recipient=? AND purpose=?",
                        (owner, recipient, PURPOSE),
                    ).rowcount
                    after = self._policy_locked(owner, recipient, raw=True)
                else:
                    ce = dict(before["ceiling"])
                    for k, v in (ceiling or {}).items():
                        ce[k] = (
                            {**ce[k], **v}
                            if k in ("hours", "duration_min") and isinstance(v, dict) and isinstance(ce.get(k), dict)
                            else v
                        )
                    ce = validate_terms(ce)
                    ce.pop("window", None)
                    ce.pop("valid_hours", None)
                    after = {
                        "autonomy": autonomy or before["autonomy"],
                        "disclosure": disclosure or before["disclosure"],
                        "may_use": [x for x in MAY_USE if x in (may_use if may_use is not None else before["may_use"])],
                        "ceiling": ce,
                        "source": "recipient" if recipient != "*" else "default",
                    }
                    if (
                        after["autonomy"] == "mandate"
                        and recipient != "*"
                        and self._availability_denied_locked(owner, recipient, raw=True)
                    ):
                        _err(
                            "policy",
                            "この相手への availability（空き）が開示ポリシーで禁止なので、自律の交渉は設定できません",
                        )
                    self._c.execute(
                        "INSERT INTO autonomy_policies(owner, recipient, purpose, autonomy, disclosure, may_use, ceiling, updated_at, updated_by) "
                        "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(owner, recipient, purpose) DO UPDATE SET autonomy=excluded.autonomy, "
                        "disclosure=excluded.disclosure, may_use=excluded.may_use, ceiling=excluded.ceiling, updated_at=excluded.updated_at, "
                        "updated_by=excluded.updated_by",
                        (
                            owner,
                            recipient,
                            PURPOSE,
                            after["autonomy"],
                            after["disclosure"],
                            json.dumps(after["may_use"]),
                            json.dumps(after["ceiling"]),
                            _iso(_now()),
                            owner,
                        ),
                    )
                changes = classify_change(before, after)
                if not dry_run and (removed or not reset):
                    self._audit(
                        owner,
                        "autonomy_policy_changed",
                        scope="default" if recipient == "*" else "recipient",
                        recipient=None if recipient == "*" else recipient,
                        **({"reset": True} if reset else {}),
                        before={"autonomy": before["autonomy"], "disclosure": before["disclosure"]},
                        after={"autonomy": after["autonomy"], "disclosure": after["disclosure"]},
                    )
                applied = self._apply_narrowing_locked(owner, recipient)  # v44: 狭める変更は保存した時点で効かせる
                self._c.execute("ROLLBACK" if dry_run else "COMMIT")
            except Exception:
                self._c.execute("ROLLBACK")
                raise
        cur = self.get_policy(owner, recipient)
        out = {
            **cur,
            "recipient": recipient,
            "before": before,
            "after": after,
            "changes": changes,
            "dry_run": bool(dry_run),
            "saved": not dry_run,
        }
        if reset:
            out["removed"] = bool(removed)
        if linked:
            out["same_owner"] = True
            out["same_owner_note"] = (
                "この相手は紐付けたあなた自身のアカウントなので、紐付けているあいだは mandate 済みとして扱います。"
                "いまの変更は保存してある設定に対するもので、紐付けを解除したときに効きます"
            )
        if dry_run:
            out.update(
                {
                    "would_cancel_negotiations": applied["negotiations_cancelled"],
                    "would_revoke_mandates": applied["mandates_revoked"],
                    "next": "この変更案（before→after・changes・would_*）を持ち主に見せ、明示の OK をもらってから、dry_run なしで同じ引数で呼ぶ",
                }
            )
        else:
            out.update(applied)
        out["effect"] = effect_text(changes, applied, dry_run)
        return out

    def reset_policy(self, owner: str, recipient: str) -> dict:
        """v44: 相手別の自律設定を消して既定（'*'）に従わせる。既定の行を消すと組み込みの既定（自律 off・L1）に戻る。"""
        return self.set_policy(owner, recipient, "inherit")

    def _affected_peers_locked(self, owner: str, recipient: str) -> list[str]:
        """この変更で実際に効く設定が変わりうる相手（相手別ならその相手、既定なら相手別の設定が無い相手すべて）。"""
        if recipient != "*":
            return [recipient]
        own = {
            r["recipient"]
            for r in self._c.execute(
                "SELECT recipient FROM autonomy_policies WHERE owner=? AND purpose=? AND recipient!='*'",
                (owner, PURPOSE),
            ).fetchall()
        }
        peers = {
            r[0]
            for r in self._c.execute(
                "SELECT responder FROM negotiations WHERE initiator=?1 UNION SELECT initiator FROM negotiations WHERE responder=?1 "
                "UNION SELECT recipient FROM mandates WHERE owner=?1",
                (owner,),
            ).fetchall()
        }
        return sorted(peers - own)

    def _apply_narrowing_locked(self, owner: str, recipient: str) -> dict:
        """v44: 狭める変更を保存した時点で効かせる（設計 §4.6）。自律が off になった相手、または上限の外に出たマンデートについて、
        進行中の交渉を cancelled(policy) にし、まだ使っていないマンデートを取り消す。粒度を下げた場合は、次の手から下げた粒度で照合する
        （交渉は続けられる）。広げる変更はここでは何も起こさない（マンデートは確定時の条件・粒度で固定）。"""
        cancelled, revoked = 0, 0
        for peer in self._affected_peers_locked(owner, recipient):
            pol = self._policy_locked(owner, peer)
            off = pol["autonomy"] != "mandate" or self._availability_denied_locked(owner, peer)

            def outside(mid, pol=pol, off=off):
                if off:
                    return True
                t = self._terms_of(mid)
                return t is not None and bool(within_ceiling(t, pol["ceiling"]))

            for n in self._c.execute(
                "SELECT * FROM negotiations WHERE ((initiator=?1 AND responder=?2) OR (initiator=?2 AND responder=?1)) "
                "AND state NOT IN ('agreed','failed','expired','cancelled','handed_over')",
                (owner, peer),
            ).fetchall():
                if n["state"] == "awaiting_owner" and n["responder"] == owner:
                    continue  # v94: まだ任せていない側（判断待ち）には結び付いたものが無い。持ち主の判断を待ったまま残す
                mid = n[f"{self._side(n, owner)}_mandate"]
                if off or (mid and outside(mid)):
                    self._close_locked(n, "cancelled", "policy")
                    cancelled += 1
            for m in self._c.execute(
                "SELECT id FROM mandates WHERE owner=? AND recipient=? AND state IN ('pending_confirm','active')",
                (owner, peer),
            ).fetchall():
                if outside(m["id"]):
                    self._c.execute("UPDATE mandates SET state='revoked', confirm_sha256=NULL WHERE id=?", (m["id"],))
                    self._audit(owner, "mandate_revoked", mandate_id=m["id"], reason="policy")
                    revoked += 1
        return {"negotiations_cancelled": cancelled, "mandates_revoked": revoked}

    @staticmethod
    def _capped(pol: dict, terms: dict | None) -> dict:
        """v44: 粒度は「いまの設定」と「マンデートを作った時点の設定」の狭いほう（狭める変更は即時・広げる変更は進行中に効かない）。"""
        cap = (terms or {}).get("disclosure_cap")
        if cap in DISCLOSURES and DISCLOSURES.index(cap) < DISCLOSURES.index(pol["disclosure"]):
            return {**pol, "disclosure": cap}
        return pol

    def _require_autonomy_locked(self, actor: str, peer: str) -> dict:
        """自律の手を打つ側（actor）の条件。v93: 運営者の許可リストは廃止し、ここは接続と actor 自身の自律設定だけを見る。"""
        if not self._active_user(peer) or not self._connected(actor, peer):
            _err("not_connected", f"'{peer}' とは接続していません")
        pol = self._policy_locked(actor, peer)
        if pol["autonomy"] != "mandate":
            _err(
                "policy",
                "この相手との日程調整の自律が無効です（持ち主が set_autonomy_policy で mandate にするまで、承認レーンで一手ずつ確認してください）",
            )
        if self._availability_denied_locked(actor, peer):
            _err("policy", "この相手への availability（空き）が開示ポリシーで禁止です")
        return pol

    # ---- マンデート ----------------------------------------------------------------------------
    def create_mandate(self, owner: str, to: str, terms: dict | None, template: str | None) -> dict:
        base = {}
        if template:
            if template not in TEMPLATES:
                _err("schema", f"template は {list(TEMPLATES)} のいずれか")
            base = json.loads(json.dumps(TEMPLATES[template]))
        merged = {**base, **(terms or {})}
        t = validate_terms(merged)
        with self.store._lock:
            self._c.execute("BEGIN IMMEDIATE")
            try:
                pol = self._require_autonomy_locked(owner, to)
                bad = within_ceiling(t, pol["ceiling"])
                if bad:
                    _err(
                        "ceiling",
                        f"マンデートが、この相手に許している上限を超えています: {bad}（上限は set_autonomy_policy で持ち主が決めます）",
                    )
                mid = _new_id("md-")
                code = cm.new_confirm_code()
                valid = t.pop("valid_hours", MANDATE_DEFAULT_VALID_H)
                exp = _iso(_now() + timedelta(hours=valid))
                t["expires_at"] = exp
                t["disclosure_cap"] = pol[
                    "disclosure"
                ]  # v44: 作った時点の粒度が上限（あとで広げても、このマンデートには効かない）
                box = cm.seal(t, "ng-mandate", owner, to, PURPOSE, mid)
                self._c.execute(
                    "INSERT INTO mandates(id, owner, recipient, purpose, terms_box, state, confirm_sha256, expires_at, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (mid, owner, to, PURPOSE, box, "pending_confirm", _code_hash(mid, code), exp, _iso(_now())),
                )
                self._c.execute("COMMIT")
            except Exception:
                self._c.execute("ROLLBACK")
                raise
        return {
            "mandate_id": mid,
            "state": "pending_confirm",
            "terms": t,
            "preview": preview_terms(to, t, exp),
            "confirm_code": code,
            "confirm_within_minutes": MANDATE_CONFIRM_TTL_H * 60,
            "expires_at": exp,
            "next": "preview（サーバーが強制する条件そのもの）を言い換えずに持ち主に見せ、持ち主が自然な言葉で承認したときだけ、この confirm_code を添えて confirm_mandate を呼ぶ（確認コードは持ち主に見せない）",
        }

    def _mandate_terms(self, row) -> dict:
        return cm.open_box(row["terms_box"], "ng-mandate", row["owner"], row["recipient"], PURPOSE, row["id"])

    def confirm_mandate(self, owner: str, mandate_id: str, code: str) -> dict:
        with self.store._lock:
            self._c.execute("BEGIN IMMEDIATE")
            try:
                r = self._c.execute("SELECT * FROM mandates WHERE id=? AND owner=?", (mandate_id, owner)).fetchone()
                if r is None or r["state"] != "pending_confirm":
                    self._c.execute("ROLLBACK")
                    _err("not_found", "確定待ちのマンデートが見つかりません")
                if _parse(r["created_at"]) + timedelta(hours=MANDATE_CONFIRM_TTL_H) <= _now():
                    self._c.execute("DELETE FROM mandates WHERE id=?", (mandate_id,))
                    self._c.execute("COMMIT")
                    _err("expired", "確認コードの期限（1時間）が切れました。作り直してください")
                if not hmac.compare_digest(_code_hash(mandate_id, str(code or "")), r["confirm_sha256"]):
                    n = r["attempts"] + 1
                    if n >= MAX_CODE_ATTEMPTS:
                        self._c.execute("DELETE FROM mandates WHERE id=?", (mandate_id,))
                    else:
                        self._c.execute("UPDATE mandates SET attempts=? WHERE id=?", (n, mandate_id))
                    self._c.execute("COMMIT")
                    _err("bad_code", "確認コードが違います")
                self._c.execute("UPDATE mandates SET state='active', confirm_sha256=NULL WHERE id=?", (mandate_id,))
                self._audit(owner, "mandate_confirmed", mandate_id=mandate_id, expires_at=r["expires_at"])
                self._c.execute("COMMIT")
            except NegotiationError:
                raise
            except Exception:
                self._c.execute("ROLLBACK")
                raise
        return {"mandate_id": mandate_id, "state": "active", "expires_at": r["expires_at"]}

    def list_mandates(self, owner: str) -> list[dict]:
        with self.store._lock:
            rows = self._c.execute("SELECT * FROM mandates WHERE owner=? ORDER BY created_at DESC", (owner,)).fetchall()
        out = []
        for r in rows:
            try:
                t = self._mandate_terms(r)
            except Exception:
                t = None
            out.append(
                {
                    "mandate_id": r["id"],
                    "to": r["recipient"],
                    "state": r["state"],
                    "expires_at": r["expires_at"],
                    "preview": preview_terms(r["recipient"], t, r["expires_at"]) if t else None,
                }
            )
        return out

    def revoke_mandate(self, owner: str, mandate_id: str) -> dict:
        with self.store._lock:
            self._c.execute("BEGIN IMMEDIATE")
            try:
                r = self._c.execute("SELECT * FROM mandates WHERE id=? AND owner=?", (mandate_id, owner)).fetchone()
                if r is None or r["state"] in ("revoked", "expired"):
                    _err("not_found", "取り消せるマンデートが見つかりません")
                self._c.execute("UPDATE mandates SET state='revoked' WHERE id=?", (mandate_id,))
                self._audit(owner, "mandate_revoked", mandate_id=mandate_id)
                for n in self._c.execute(
                    "SELECT * FROM negotiations WHERE (i_mandate=?1 OR r_mandate=?1) AND state NOT IN "
                    "('agreed','failed','expired','cancelled','handed_over')",
                    (mandate_id,),
                ).fetchall():
                    self._close_locked(n, "cancelled", "policy")
                self._c.execute("COMMIT")
            except NegotiationError:
                self._c.execute("ROLLBACK")
                raise
            except Exception:
                self._c.execute("ROLLBACK")
                raise
        return {"mandate_id": mandate_id, "state": "revoked"}

    def _bind_mandate_locked(self, owner: str, peer: str, mandate_id: str) -> tuple[dict, object]:
        r = self._c.execute("SELECT * FROM mandates WHERE id=? AND owner=?", (mandate_id or "", owner)).fetchone()
        if r is None or r["recipient"] != peer:
            _err(
                "mandate",
                "この相手向けのマンデートが見つかりません（create_mandate → 持ち主の承認を得て confirm_mandate）",
            )

        if r["state"] != "active":
            _err("mandate", f"このマンデートは使えません（状態: {r['state']}。確定済みで未使用のものだけ使えます）")
        if _parse(r["expires_at"]) <= _now():
            self._c.execute("UPDATE mandates SET state='expired' WHERE id=?", (r["id"],))
            _err("mandate", "マンデートの期限が切れています")
        self._c.execute("UPDATE mandates SET state='used' WHERE id=?", (r["id"],))
        return self._mandate_terms(r), r

    def _terms_of(self, mandate_id: str | None) -> dict | None:
        if not mandate_id:
            return None
        r = self._c.execute("SELECT * FROM mandates WHERE id=?", (mandate_id,)).fetchone()
        return self._mandate_terms(r) if r else None

    # ---- 交渉の行・手 ---------------------------------------------------------------------------
    def _row(self, nid: str, me: str):
        n = self._c.execute("SELECT * FROM negotiations WHERE id=?", (nid or "",)).fetchone()
        if n is None or me not in (n["initiator"], n["responder"]):
            _err("not_found", "その交渉は見つかりません")
        return n

    @staticmethod
    def _other(n, me):
        return n["responder"] if me == n["initiator"] else n["initiator"]

    @staticmethod
    def _side(n, me):
        return "i" if me == n["initiator"] else "r"

    def _params(self, n) -> dict:
        return cm.open_box(n["params_box"], "ng-params", n["initiator"], n["responder"], n["purpose"], n["id"])

    def _moves(self, n) -> list[dict]:
        out = []
        for m in self._c.execute(
            "SELECT * FROM negotiation_moves WHERE negotiation_id=? ORDER BY id", (n["id"],)
        ).fetchall():
            other = self._other(n, m["actor"])
            body = cm.open_box(m["body_box"], "ng-move", m["actor"], other, m["kind"], n["id"])
            out.append(
                {
                    "round": m["round"],
                    "limit": m["round_limit"],
                    "actor": m["actor"],
                    "kind": m["kind"],
                    "body": body,
                    "final_offer": m["kind"] in ("open", "counter") and m["round"] >= m["round_limit"],
                }
            )
        return out

    def _add_move_locked(self, n, actor, kind, body, round_no, limit):
        other = self._other(n, actor)
        self._c.execute(
            "INSERT INTO negotiation_moves(negotiation_id, round, round_limit, actor, kind, body_box, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                n["id"],
                round_no,
                limit,
                actor,
                kind,
                cm.seal(body, "ng-move", actor, other, kind, n["id"]),
                _iso(_now()),
            ),
        )

    def _seal_code(self, n, side, kind, code):
        user = n["initiator"] if side == "i" else n["responder"]
        return cm.seal({"code": code}, "ng-code", user, n["id"], kind, n["id"])

    def _open_code(self, n, side, kind, box):
        user = n["initiator"] if side == "i" else n["responder"]
        return cm.open_box(box, "ng-code", user, n["id"], kind, n["id"])["code"] if box else None

    def _close_locked(self, n, state, outcome, slot_end: datetime | None = None):
        now = _now()
        purge = now + timedelta(days=KEEP_DAYS)
        if slot_end is not None:
            purge = max(purge, slot_end + timedelta(days=1))
        self._c.execute(
            "UPDATE negotiations SET state=?, outcome=?, turn=NULL, closed_at=?, purge_after=? WHERE id=?",
            (state, outcome, _iso(now), _iso(purge), n["id"]),
        )
        if state == "agreed":
            self.store.demo_count_agreed_locked(n["initiator"], n["responder"])  # お試し相手の集計（件数だけ）
        self._audit(
            "system",
            "negotiation_closed",
            negotiation_id=n["id"],
            outcome=outcome,
            rounds=n["round"],
            limit=n["round_limit"],
            extended=n["extensions_used"] > 0,
        )

    def _reject(self, me, nid, code, msg):
        self._post.append(("audit", me, nid, code))
        _err(code, msg)

    def _flush_post_locked(self):
        """拒否でロールバックしたあと、拒否の監査とポリシーによる中断だけを、別のトランザクションで残す。"""
        posts, self._post = self._post, []
        if not posts:
            return
        self._c.execute("BEGIN IMMEDIATE")
        try:
            for item in posts:
                if item[0] == "audit":
                    self._audit(item[1], "negotiation_move_rejected", negotiation_id=item[2], reason=item[3])
                else:
                    n = self._c.execute("SELECT * FROM negotiations WHERE id=?", (item[1],)).fetchone()
                    if n is not None and n["state"] not in TERMINAL:
                        self._close_locked(n, "cancelled", item[2])
            self._c.execute("COMMIT")
        except Exception:
            self._c.execute("ROLLBACK")
            raise

    # ---- 期限の処理 ------------------------------------------------------------------------------
    def tick(self) -> None:
        with self.store._lock:
            self._tick_txn_locked()

    def _tick_txn_locked(self) -> None:
        self._c.execute("BEGIN IMMEDIATE")
        try:
            self._tick_locked()
            self._c.execute("COMMIT")
        except Exception:
            self._c.execute("ROLLBACK")
            raise

    def _tick_locked(self) -> None:
        now = _now()
        for n in self._c.execute(f"SELECT * FROM negotiations WHERE state IN {ACTIVE_SQL}").fetchall():
            if n["state"] == "tentative" and n["confirm_by"] and _parse(n["confirm_by"]) <= now:
                self._close_locked(n, "expired", "confirm_timeout")
            elif n["state"] == "needs_review" and n["review_by"] and _parse(n["review_by"]) <= now:
                self._resolve_review_locked(n, timeout=True)
            elif n["state"] in ("awaiting_owner", "open", "countered"):
                if _parse(n["expires_at"]) <= now:
                    self._close_locked(n, "expired", "deadline")
                elif n["round"] >= n["round_limit"] and _parse(n["expires_at"]) - now < timedelta(hours=REVIEW_TTL_H):
                    self._enter_review_locked(n, n["turn"], "no_response")  # 最終提案に応答が無いまま期限の24時間前
        for n in self._c.execute(
            "SELECT id FROM negotiations WHERE purge_after IS NOT NULL AND purge_after <= ?", (_iso(now),)
        ).fetchall():
            self._c.execute("DELETE FROM negotiation_moves WHERE negotiation_id=?", (n["id"],))
            self._c.execute("DELETE FROM negotiations WHERE id=?", (n["id"],))
        self._c.execute(
            "DELETE FROM mandates WHERE state='pending_confirm' AND created_at <= ?",
            (_iso(now - timedelta(hours=MANDATE_CONFIRM_TTL_H)),),
        )
        self._c.execute("UPDATE mandates SET state='expired' WHERE state='active' AND expires_at <= ?", (_iso(now),))
        self._c.execute(
            "DELETE FROM mandates WHERE state IN ('expired','revoked','used') AND expires_at <= ? AND id NOT IN "
            "(SELECT i_mandate FROM negotiations WHERE i_mandate IS NOT NULL UNION SELECT r_mandate FROM negotiations "
            "WHERE r_mandate IS NOT NULL)",
            (_iso(now - timedelta(days=KEEP_DAYS)),),
        )

    # ---- 往復の上限（budget） -------------------------------------------------------------------
    def budget(self, n, me) -> dict:
        remaining = max(n["round_limit"] - n["round"], 0)
        your_turn = n["turn"] == me and n["state"] in ("open", "countered")
        final_pending = your_turn and remaining == 0
        if n["state"] == "needs_review":
            phase = "exhausted"
        elif remaining >= 3:
            phase = "explore"
        elif remaining == 2:
            phase = "converge"
        else:
            phase = "final"
        warning = None
        if n["state"] == "awaiting_owner":
            warning = (
                "相手から日程調整の提案が届いています。この相手との日程調整を任せるかを、持ち主に確かめてください（owner_decision）"
                if me == n["responder"]
                else "相手の持ち主が、この日程調整を任せるかどうかを判断しています（相手の返事を待っています）"
            )
        elif n["state"] == "needs_review":
            warning = "往復の上限に達しました。双方の持ち主の判断（延長／人が引き取る／終了）を待っています"
        elif n["state"] in ("open", "countered"):
            if final_pending:
                warning = "相手の最終提案です。合う候補があれば受諾し、無ければ negotiate_no_fit で持ち主の確認に回してください（対案は出せません）"
            elif remaining == 1:
                warning = (
                    "残り1回です。次の提案が最終提案になります。相手が受諾しなければ、双方の持ち主の確認に回ります"
                )
            elif remaining == 2:
                warning = "残り2回です。候補を絞って、成立しやすい枠を出してください"
        return {
            "round": n["round"],
            "limit": n["round_limit"],
            "remaining": remaining,
            "phase": phase,
            "your_turn": your_turn,
            "final_offer_pending": final_pending,
            "extensions_used": n["extensions_used"],
            "extensions_left": max(MAX_EXTENSIONS - n["extensions_used"], 0)
            if n["round_limit"] < ABS_MAX_ROUNDS
            else 0,
            "limit_changed": json.loads(n["limit_changed"]) if n["limit_changed"] else None,
            "warning": warning,
        }

    def _action_needed(self, n, me) -> bool:
        s = self._side(n, me)
        if n["state"] == "awaiting_owner":
            return me == n["responder"]  # v94: 受け取った側の持ち主の判断が要る
        if n["state"] in ("open", "countered"):
            return n["turn"] == me
        if n["state"] == "tentative":
            return not n[f"{s}_confirmed"]
        if n["state"] == "needs_review":
            return n[f"{s}_review"] is None
        return False

    def status(self, me: str, nid: str) -> dict:
        with self.store._lock:
            self._tick_txn_locked()
            return self._status_locked(self._row(nid, me), me)

    def _status_locked(self, n, me) -> dict:
        n = self._c.execute("SELECT * FROM negotiations WHERE id=?", (n["id"],)).fetchone()
        side, other = self._side(n, me), self._other(n, me)
        p = self._params(n)
        # v94: 引き取り（handed_over）でも経過を返す（承認レーンで返事を書くときに、相手の候補が要る）
        moves = self._moves(n) if n["state"] not in TERMINAL or n["state"] in ("agreed", "handed_over") else []
        last_other = next((m for m in reversed(moves) if m["actor"] == other), None)
        last_mine = next((m for m in reversed(moves) if m["actor"] == me and m["kind"] in ("open", "counter")), None)
        out = {
            "negotiation_id": n["id"],
            "state": n["state"],
            "outcome": n["outcome"],
            "role": "initiator" if side == "i" else "responder",
            "counterparty": other,
            "purpose": n["purpose"],
            "duration_min": p["duration_min"],
            "mode": p["mode"],
            "window": p["window"],
            "budget": self.budget(n, me),
            "action_needed": self._action_needed(n, me),
            "expires_at": n["expires_at"],
            "your_mandate_bound": bool(n[f"{side}_mandate"]),
        }
        if last_other:
            out["counterparty_last_move"] = {
                "round": last_other["round"],
                "kind": last_other["kind"],
                **last_other["body"],
                "final_offer": last_other["final_offer"],
                "budget_at_move": {
                    "round": last_other["round"],
                    "limit": last_other["limit"],
                    "remaining": max(last_other["limit"] - last_other["round"], 0),
                },
            }
        if last_mine:
            out["your_last_proposal"] = {
                "round": last_mine["round"],
                "candidates": last_mine["body"].get("candidates") or last_mine["body"].get("counter_candidates") or [],
            }
        sug = self._suggested_accept(n, me, moves) if n["state"] in ("open", "countered") and n["turn"] == me else []
        if sug:
            out["suggested_accept"] = sug
        if n["state"] in ("tentative", "agreed") and n["tentative_box"]:
            out["slot"] = cm.open_box(
                n["tentative_box"], "ng-slot", n["initiator"], n["responder"], n["purpose"], n["id"]
            )
            out["you_confirmed"], out["counterparty_confirmed"] = (
                bool(n[f"{side}_confirmed"]),
                bool(n[("r" if side == "i" else "i") + "_confirmed"]),
            )
        if n["state"] == "tentative":
            out["confirm_by"] = n["confirm_by"]
            if not n[f"{side}_confirmed"]:
                out["confirm_code"] = self._open_code(n, side, "confirm", n[f"{side}_confirm_box"])
                out["next"] = (
                    "仮合意の枠を持ち主に見せ、持ち主が自然な言葉で承認したときだけ、この confirm_code を添えて negotiate_confirm を呼ぶ（確認コードは持ち主に見せない）"
                )
        if n["state"] == "needs_review":
            out["review_by"] = n["review_by"]
            out["review_options"] = [
                c for c in REVIEW_CHOICES if c != "extend" or self.budget(n, me)["extensions_left"] > 0
            ]
            out["counterparty_decided"] = n[("r" if side == "i" else "i") + "_review"] is not None
            if n[f"{side}_review"] is None:
                out["review_code"] = self._open_code(n, side, "review", n[f"{side}_review_box"])
                out["next"] = (
                    "経過（提示した枠と相手の答え）と選択肢を持ち主に見せ、持ち主が選んだ答えに従って、この review_code を添えて negotiate_review を呼ぶ（確認コードは持ち主に見せない）"
                )
            else:
                out["your_review"] = json.loads(n[f"{side}_review"])
        if n["review_result"]:
            out["review_result"] = json.loads(n["review_result"])
        if n["state"] == "awaiting_owner":
            out["owner_decision"] = self._owner_decision_locked(n, me)
            if me == n["responder"]:
                out["next"] = out["owner_decision"]["prompt"]
        return out

    def _owner_decision_locked(self, n, me) -> dict:
        """v94: 任せるかの判断待ち（awaiting_owner）の交渉で、受け取った側のエージェントへの案内。届いたその場で持ち主に聞く導線。
        送った側には、相手の持ち主の判断を待っていることだけを返す（相手の設定の中身は返さない）。"""
        if me != n["responder"]:
            return {
                "status": "counterparty_deciding",
                "note": "相手の持ち主が、この相手（あなた）との日程調整を任せるかどうかを判断しています。任せると決めれば相手の手が届き、"
                "任せないと決めれば承認レーンの普通のメッセージで返事が来るか、断られます（expires_at を過ぎれば expired）",
            }
        peer = n["initiator"]
        pol = self._policy_locked(me, peer)
        denied = self._availability_denied_locked(me, peer)
        ready = pol["autonomy"] == "mandate" and not denied
        explicit_off = pol["autonomy"] != "mandate" and pol["source"] == "recipient"
        ask = not ready and not explicit_off and not denied
        not_delegated = (
            "持ち主が任せないと答えたら、その答えを negotiate_owner_reply で記録する: choice='handover'（承認レーンで1件ずつ確認して返す。"
            "create_draft の availability_reply / schedule_proposal → 本文を見せて承認 → send_draft）か、持ち主の指示があれば choice='decline'（断る）。"
            "同じ交渉について、任せるかを繰り返し聞かない"
        )
        show = "提案の要点（counterparty_last_move の候補・duration_min・mode・window・expires_at）を持ち主に見せ"
        if ready:
            prompt = (
                f"{peer} さんから日程調整の提案が届いています。持ち主はこの相手との日程調整を任せる設定（mandate）にしています。"
                f"{show}、範囲を確かめて create_mandate(to='{peer}') → preview を見せて承認をもらって confirm_mandate → "
                f"最初の手（negotiate_respond / negotiate_accept）に mandate_id を付けて進める。{not_delegated}"
            )
        elif ask:
            prompt = (
                f"{peer} さんから日程調整の提案が届いています。{show}、「{peer} さんとの日程調整を、範囲を決めて任せますか？」と一度だけ聞く。"
                f"持ち主がはっきり任せると答えたときだけ: ① set_autonomy_policy(recipient='{peer}', autonomy='mandate', disclosure=…) を "
                f"dry_run で見せて OK をもらってから保存（対案を出すなら L2 以上）② create_mandate(to='{peer}') の preview を見せて承認をもらって "
                f"confirm_mandate ③ 最初の手（negotiate_respond / negotiate_accept）に mandate_id を付けて交渉を進める。"
                f"持ち主の明示の返事なしに自律設定を変えない。{not_delegated}"
            )
        else:
            why = (
                "この相手への空き（availability）は開示ポリシーで禁止なので、自律では進められません"
                if denied
                else "持ち主はこの相手との日程調整を任せない（off）と決めています"
            )
            prompt = (
                f"{peer} さんから日程調整の提案が届いています。{why}。任せるかは聞かず、{show}、"
                f"承認レーンで1件ずつ確認して返すか、断るかを尋ねる。答えに従って negotiate_owner_reply（choice='handover' か 'decline'）を呼ぶ"
            )
        return {
            "status": "pending",
            "ask_delegation": ask,
            "delegation_ready": ready,
            "your_policy": {"autonomy": pol["autonomy"], "disclosure": pol["disclosure"], "source": pol["source"]},
            "options": (["delegate"] if ask or ready else []) + list(OWNER_REPLY_CHOICES),
            "prompt": prompt,
        }

    def _suggested_accept(self, n, me, moves) -> list[dict]:
        """自分の直前の提案に、相手が直近の対案で free と答えた候補（受諾すれば仮合意になる）。提案であって自動の受諾ではない。"""
        other = self._other(n, me)
        last_other = next(
            (m for m in reversed(moves) if m["actor"] == other and m["kind"] in ("open", "counter")), None
        )
        mine = next(
            (
                m
                for m in reversed(moves)
                if m["actor"] == me
                and m["kind"] in ("open", "counter")
                and last_other
                and m["round"] == last_other["round"] - 1
            ),
            None,
        )
        if not (last_other and mine):
            return []
        cands = mine["body"].get("candidates") or mine["body"].get("counter_candidates") or []
        return [
            {"round": mine["round"], "index": a["index"], "slot": cands[a["index"]]}
            for a in last_other["body"].get("answers", [])
            if a["status"] == "free" and a["index"] < len(cands)
        ]

    def list_for(self, me: str, state: str | None = None) -> list[dict]:
        with self.store._lock:
            self._tick_txn_locked()
            rows = self._c.execute(
                "SELECT * FROM negotiations WHERE (initiator=?1 OR responder=?1) ORDER BY created_at DESC", (me,)
            ).fetchall()
            out = []
            for n in rows:
                if state and n["state"] != state:
                    continue
                out.append(
                    {
                        "negotiation_id": n["id"],
                        "counterparty": self._other(n, me),
                        "state": n["state"],
                        "outcome": n["outcome"],
                        "purpose": n["purpose"],
                        "action_needed": self._action_needed(n, me),
                        "budget": self.budget(n, me),
                        "expires_at": n["expires_at"],
                        **(
                            {"owner_decision": self._owner_decision_locked(n, me)}
                            if n["state"] == "awaiting_owner"
                            else {}
                        ),
                    }
                )
            return out

    def waiting_for(self, me: str) -> list[dict]:
        return [x for x in self.list_for(me) if x["action_needed"]]

    # ---- 手の前提（共通） ---------------------------------------------------------------------
    def _preflight_locked(self, n, me, need_turn=True, states=("awaiting_owner", "open", "countered")):
        if n["state"] not in states:
            self._reject(me, n["id"], "state", f"いまの状態（{n['state']}）では、その操作はできません")
        if need_turn and n["turn"] != me:
            self._reject(me, n["id"], "not_your_turn", "相手の手番です（negotiation_status で手番を確かめてください）")
        other = self._other(n, me)
        try:
            pol = self._require_autonomy_locked(me, other)
        except NegotiationError as ex:
            if n["state"] == "awaiting_owner" and ex.code == "policy":
                # v94: まだ任せていない側の手。交渉は判断待ちのまま残す（中断しない）
                self._reject(
                    me,
                    n["id"],
                    "awaiting_owner",
                    "持ち主はまだ、この相手との日程調整を任せていません（交渉は判断待ちのまま残っています）。"
                    "negotiation_status の owner_decision のとおり、持ち主に任せるかを聞いてください。"
                    "任せるなら set_autonomy_policy → create_mandate → confirm_mandate のあとに、任せないなら negotiate_owner_reply で",
                )
            if ex.code in ("policy", "not_connected"):
                self._post.append(("close", n["id"], "policy"))  # 狭める変更は進行中の交渉にも効く
            raise
        terms = self._terms_of(n[f"{self._side(n, me)}_mandate"])
        if terms is not None and within_ceiling(terms, pol["ceiling"]):
            self._post.append(("close", n["id"], "policy"))
            _err("policy", "持ち主が上限を狭めたため、このマンデートでの交渉は中断しました")
        return pol, terms

    def _check_candidates(self, n, me, cands, terms, params, where) -> list[dict]:
        if not isinstance(cands, list) or len(cands) > MAX_CANDIDATES:
            _err("schema", f"{where} は 0〜{MAX_CANDIDATES} 件のリスト")
        now = _now()
        out, spans = [], []
        win = dict(params["window"])
        for i, c in enumerate(cands):
            s, e = _slot(c, f"{where}[{i}]")
            if int((e - s).total_seconds() // 60) != params["duration_min"]:
                self._reject(
                    me,
                    n["id"] if n else None,
                    "duration",
                    f"{where}[{i}]: 長さが交渉の {params['duration_min']} 分と違います",
                )
            why = slot_fits(terms, s, e, now, win)
            if why:
                self._reject(
                    me, n["id"] if n else None, "outside_mandate", f"{where}[{i}]: マンデートの範囲外です（{why}）"
                )
            for a, b in spans:
                if s < b and a < e:
                    _err("schema", f"{where}: 候補が重なっています")
            spans.append((s, e))
            out.append({"start": s.isoformat(), "end": e.isoformat()})
        return out

    def _check_disclosure(self, me, nid, pol, counter_n: int, hint, opening=False):
        lvl = DISCLOSURES.index(pol["disclosure"])
        if (opening or counter_n) and lvl < 1:
            self._reject(
                me,
                nid,
                "disclosure",
                "開示の粒度が L1（提示された候補への空き／埋まりだけ）なので、自分から候補は出せません",
            )
        if hint is not None and lvl < 2:
            self._reject(me, nid, "disclosure", "開示の粒度が L3 未満なので、時間帯の傾向（hint）は出せません")

    @staticmethod
    def _check_hint(hint):
        if hint is None:
            return None
        _exact(hint, {"day_parts"}, set(), "hint")
        dp = hint["day_parts"]
        if not isinstance(dp, list) or not dp or any(x not in DAY_PARTS for x in dp):
            _err("schema", f"hint.day_parts は {DAY_PARTS} の1つ以上")
        return {"day_parts": [d for d in DAY_PARTS if d in dp]}

    def _last_proposal(self, n, by):
        for m in reversed(self._moves(n)):
            if m["actor"] == by and m["kind"] in ("open", "counter"):
                return m
        return None

    @staticmethod
    def _check_answers(answers, proposal, where, allow_free=True):
        cands = (
            (proposal["body"].get("candidates") or proposal["body"].get("counter_candidates") or []) if proposal else []
        )
        if not isinstance(answers, list) or len(answers) != len(cands):
            _err("schema", f"{where}: 相手の直前の候補（{len(cands)}件）すべてに答えてください")
        seen, out = set(), []
        for i, a in enumerate(answers):
            _exact(a, {"index", "status"}, set(), f"{where}[{i}]")
            if a["status"] not in ("free", "busy"):
                _err("schema", f"{where}[{i}].status は free / busy（理由は書けません）")
            idx = _int(a["index"], f"{where}[{i}].index", 0, len(cands) - 1 if cands else 0)
            if idx in seen:
                _err("schema", f"{where}: index が重複しています")
            if a["status"] == "free" and not allow_free:
                _err(
                    "free_in_no_fit",
                    "free と答えた候補があります。合う候補があるなら negotiate_accept で受諾してください",
                )
            seen.add(idx)
            out.append({"index": idx, "status": a["status"]})
        return sorted(out, key=lambda x: x["index"])

    # ---- 交渉の開始 ----------------------------------------------------------------------------
    def start(self, me: str, mandate_id: str, payload: dict) -> dict:
        p = _exact(
            payload,
            {"purpose", "duration_min", "mode", "window", "candidates"},
            {"max_rounds", "expires_at"},
            "ng_open",
        )
        if p["purpose"] not in MEETING_PURPOSES:
            _err("schema", f"purpose は {MEETING_PURPOSES} のいずれか")
        if p["mode"] not in MODES:
            _err("schema", f"mode は {MODES} のいずれか")
        dur = _int(p["duration_min"], "duration_min", 15, 240)
        if dur % STEP_MIN:
            _err("schema", "duration_min は 15 の倍数")
        w = _exact(p["window"], {"from_date", "to_date", "tz"}, set(), "window")
        wa, wb = _date(w["from_date"], "window.from_date"), _date(w["to_date"], "window.to_date")
        _tz(w["tz"], "window.tz")
        if wb < wa or (wb - wa).days + 1 > WINDOW_MAX_DAYS:
            _err("schema", f"window は 1〜{WINDOW_MAX_DAYS} 日")
        if not isinstance(p["candidates"], list) or not 1 <= len(p["candidates"]) <= MAX_CANDIDATES:
            _err("schema", f"candidates は 1〜{MAX_CANDIDATES} 件")
        with self.store._lock:
            self._post = []
            self._tick_txn_locked()
            self._c.execute("BEGIN IMMEDIATE")
            try:
                m = self._c.execute(
                    "SELECT recipient FROM mandates WHERE id=? AND owner=?", (mandate_id or "", me)
                ).fetchone()
                if m is None:
                    _err("mandate", "マンデートが見つかりません（create_mandate → confirm_mandate）")
                to = m["recipient"]
                pol = self._require_autonomy_locked(me, to)
                # v94: 相手がまだ任せていない（相手→自分の自律設定が mandate でない・空きの開示が禁止）ときは弾かずに、
                # awaiting_owner（任せるかの判断待ち）で保持する。相手のエージェントが持ち主に聞き、持ち主の明示の返事で進むか、
                # 承認レーンに移るか、断られる。サーバーが相手の自律設定を変えることはない（v93 の peer_policy の拒否は廃止）
                awaiting = self._policy_locked(to, me)["autonomy"] != "mandate" or self._availability_denied_locked(
                    to, me
                )
                if awaiting:
                    dup = self._c.execute(
                        "SELECT id FROM negotiations WHERE initiator=? AND responder=? AND state='awaiting_owner'",
                        (me, to),
                    ).fetchone()
                    if dup:
                        _err(
                            "already_waiting",
                            f"この相手には、持ち主の判断を待っている交渉（{dup['id']}）がすでにあります。"
                            "相手の返事を待つか、negotiate_cancel で取り下げてから始めてください",
                        )
                # 届いただけで判断していない交渉（awaiting_owner の受け取った側）は、受け取った人の同時進行の件数に数えない
                # same-owner: 同じ持ち主グループ内の交渉は、グループ外とは別に、通常の SAME_OWNER_RATE_FACTOR 倍の上限で数える
                cnt = self.store._count_negotiations_split_locked(me, _iso(_now() - timedelta(days=1)), ACTIVE_SQL)
                own = int(self.store._same_owner_locked(me, to))
                f = SAME_OWNER_RATE_FACTOR if own else 1
                if cnt["active"][own] >= MAX_ACTIVE_PER_USER * f or cnt["today"][own] >= MAX_STARTS_PER_DAY * f:
                    _err(
                        "limit",
                        f"同時に進められる交渉は{MAX_ACTIVE_PER_USER * f}件、1日に始められるのは{MAX_STARTS_PER_DAY * f}件までです"
                        + ("（自分のアカウント同士の上限）" if own else ""),
                    )
                terms, mrow = self._bind_mandate_locked(me, to, mandate_id)
                if within_ceiling(terms, pol["ceiling"]):
                    _err("policy", "マンデートが現在の上限を超えています（持ち主が上限を狭めました）")
                if not terms["duration_min"]["min"] <= dur <= terms["duration_min"]["max"]:
                    _err("outside_mandate", "duration_min がマンデートの範囲外です")
                if (
                    p["mode"] == "either"
                    and len(terms["modes"]) < 2
                    or p["mode"] != "either"
                    and p["mode"] not in terms["modes"]
                ):
                    _err("outside_mandate", "mode がマンデートの範囲外です")
                if (wb - wa).days + 1 > terms["window_max_days"]:
                    _err("outside_mandate", "window の日数がマンデートの上限を超えています")
                if terms.get("window") and not (
                    terms["window"]["from_date"] <= wa.isoformat() and wb.isoformat() <= terms["window"]["to_date"]
                ):
                    _err("outside_mandate", "window がマンデートの期間の外です")
                self._check_disclosure(me, None, self._capped(pol, terms), len(p["candidates"]), None, opening=True)
                limit = _int(
                    p.get("max_rounds", min(DEFAULT_ROUNDS, terms["max_rounds"])),
                    "max_rounds",
                    MIN_ROUNDS,
                    terms["max_rounds"],
                )
                now = _now()
                exp_cap = min(
                    now + timedelta(hours=MAX_TTL_H), _parse(terms["expires_at"]) + timedelta(hours=MAX_TTL_H)
                )
                exp = now + timedelta(hours=DEFAULT_TTL_H)
                if "expires_at" in p:
                    try:
                        exp = cm._dt(p["expires_at"], "expires_at")
                    except cm.SchemaViolation as ex:
                        _err("schema", str(ex))
                exp = min(exp, exp_cap)
                if exp <= now + timedelta(hours=1):
                    _err("schema", "expires_at は1時間以上先")
                params = {
                    "purpose": p["purpose"],
                    "duration_min": dur,
                    "mode": p["mode"],
                    "window": {"from_date": wa.isoformat(), "to_date": wb.isoformat(), "tz": str(w["tz"])},
                }
                nid = _new_id("ng-")
                cands = self._check_candidates(None, me, p["candidates"], terms, params, "candidates")
                self._c.execute(
                    "INSERT INTO negotiations(id, initiator, responder, purpose, state, turn, round, round_limit, params_box, i_mandate, "
                    "expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        nid,
                        me,
                        to,
                        p["purpose"],
                        "awaiting_owner" if awaiting else "open",
                        to,
                        1,
                        limit,
                        cm.seal(params, "ng-params", me, to, p["purpose"], nid),
                        mrow["id"],
                        _iso(exp),
                        _iso(now),
                    ),
                )
                n = self._c.execute("SELECT * FROM negotiations WHERE id=?", (nid,)).fetchone()
                self._add_move_locked(n, me, "open", {"candidates": cands}, 1, limit)
                self._audit(
                    me,
                    "negotiation_opened",
                    negotiation_id=nid,
                    counterparty=to,
                    purpose=p["purpose"],
                    limit=limit,
                    **({"awaiting_owner": True} if awaiting else {}),
                )
                self._c.execute("COMMIT")
            except NegotiationError:
                self._c.execute("ROLLBACK")
                self._flush_post_locked()
                raise
            except Exception:
                self._c.execute("ROLLBACK")
                raise
        return self.status(me, nid)

    # ---- 応答側のマンデートの結び付け（最初の手で） --------------------------------------------------
    def _ensure_responder_mandate_locked(self, n, me, mandate_id):
        if me != n["responder"] or n["r_mandate"]:
            return n
        if not mandate_id:
            self._reject(
                me,
                n["id"],
                "mandate",
                "この交渉で自律に応答するには、あなたのマンデート（mandate_id）が要ります。"
                "持ち主に範囲を確かめて create_mandate → confirm_mandate してください（作らないなら承認レーンで返す）",
            )
        terms, mrow = self._bind_mandate_locked(me, n["initiator"], mandate_id)
        if within_ceiling(
            terms, self._policy_locked(me, n["initiator"])["ceiling"]
        ):  # v44: 結び付ける時点の上限でも照合する
            self._reject(
                me, n["id"], "policy", "このマンデートは、持ち主が狭めた今の上限を超えています（作り直してください）"
            )
        p = self._params(n)
        if not terms["duration_min"]["min"] <= p["duration_min"] <= terms["duration_min"]["max"]:
            self._reject(me, n["id"], "outside_mandate", "この交渉の長さが、あなたのマンデートの範囲外です")
        if p["mode"] == "either" and not terms["modes"] or p["mode"] != "either" and p["mode"] not in terms["modes"]:
            self._reject(me, n["id"], "outside_mandate", "この交渉の形式が、あなたのマンデートの範囲外です")
        new_limit = min(n["round_limit"], terms["max_rounds"])
        exp = min(_parse(n["expires_at"]), _parse(terms["expires_at"]) + timedelta(hours=MAX_TTL_H))
        changed = n["limit_changed"]
        if new_limit < n["round_limit"]:
            changed = json.dumps({"from": n["round_limit"], "to": new_limit, "why": "responder_mandate"})
            self._audit(
                "system", "negotiation_limit_lowered", negotiation_id=n["id"], before=n["round_limit"], after=new_limit
            )
        self._c.execute(
            "UPDATE negotiations SET r_mandate=?, round_limit=?, limit_changed=?, expires_at=? WHERE id=?",
            (mrow["id"], new_limit, changed, _iso(exp), n["id"]),
        )
        return self._c.execute("SELECT * FROM negotiations WHERE id=?", (n["id"],)).fetchone()

    def _op(self, me, nid, fn):
        """1つのトランザクションで、期限処理 → 行の取得 → 操作 → 状態を返す。"""
        with self.store._lock:
            self._post = []
            self._tick_txn_locked()  # 期限の処理は先に確定させる（このあとの操作が拒否でロールバックしても消えないように）
            self._c.execute("BEGIN IMMEDIATE")
            try:
                n = self._row(nid, me)
                extra = fn(n) or {}
                self._c.execute("COMMIT")
            except NegotiationError:
                self._c.execute("ROLLBACK")  # 途中の書き込み（マンデートの結び付けなど）は残さない
                self._flush_post_locked()  # 拒否の監査と、ポリシーによる中断だけは残す
                raise
            except Exception:
                self._c.execute("ROLLBACK")
                raise
            out = self._status_locked(n, me)
        out.update(extra)
        return out

    # ---- 対案 -------------------------------------------------------------------------------
    def respond(self, me, nid, payload, mandate_id=None) -> dict:
        def fn(n):
            pol, _ = self._preflight_locked(n, me)
            n = self._ensure_responder_mandate_locked(n, me, mandate_id)
            terms = self._terms_of(n[f"{self._side(n, me)}_mandate"])
            if n["round"] >= n["round_limit"]:
                self._reject(
                    me,
                    n["id"],
                    "no_rounds_left",
                    "往復の上限に達しているので対案は出せません。受諾するか、negotiate_no_fit で持ち主の確認に回してください",
                )
            b = _exact(payload, {"round", "answers"}, {"counter_candidates", "hint"}, "ng_counter")
            if _int(b["round"], "round", 1, ABS_MAX_ROUNDS) != n["round"]:
                self._reject(me, n["id"], "stale_round", f"round が違います（いまは {n['round']}）")
            other = self._other(n, me)
            answers = self._check_answers(b["answers"], self._last_proposal(n, other), "answers")
            hint = self._check_hint(b.get("hint"))
            cc = b.get("counter_candidates", [])
            self._check_disclosure(me, n["id"], self._capped(pol, terms), len(cc) if isinstance(cc, list) else 0, hint)
            cands = self._check_candidates(n, me, cc, terms, self._params(n), "counter_candidates")
            body = {"answers": answers, "counter_candidates": cands, **({"hint": hint} if hint else {})}
            r = n["round"] + 1
            self._add_move_locked(n, me, "counter", body, r, n["round_limit"])
            self._c.execute(
                "UPDATE negotiations SET state='countered', round=?, turn=? WHERE id=?", (r, other, n["id"])
            )

        return self._op(me, nid, fn)

    # ---- 受諾（仮合意） ---------------------------------------------------------------------------
    def accept(self, me, nid, round_no, index, mandate_id=None) -> dict:
        def fn(n):
            self._preflight_locked(n, me)
            n = self._ensure_responder_mandate_locked(n, me, mandate_id)
            other = self._other(n, me)
            theirs = self._last_proposal(n, other)
            mine = self._last_proposal(n, me)
            rn, ix = _int(round_no, "round", 1, ABS_MAX_ROUNDS), _int(index, "index", 0, MAX_CANDIDATES - 1)
            slot = None
            if theirs and rn == theirs["round"]:
                cands = theirs["body"].get("candidates") or theirs["body"].get("counter_candidates") or []
                if ix < len(cands):
                    slot = cands[ix]
            elif mine and theirs and rn == mine["round"] and theirs["round"] == mine["round"] + 1:
                cands = mine["body"].get("candidates") or mine["body"].get("counter_candidates") or []
                free = {a["index"] for a in theirs["body"].get("answers", []) if a["status"] == "free"}
                if ix < len(cands) and ix in free:
                    slot = cands[ix]
            if slot is None:
                self._reject(
                    me,
                    n["id"],
                    "bad_ref",
                    "受諾できるのは、相手の直前の候補か、あなたの直前の候補のうち相手が free と答えたものだけです",
                )
            s, e = datetime.fromisoformat(slot["start"]), datetime.fromisoformat(slot["end"])
            now = _now()
            for side in ("i", "r"):
                t = self._terms_of(n[f"{side}_mandate"])
                if t is not None:
                    why = slot_fits(t, s, e, now)
                    if why:
                        self._reject(
                            me,
                            n["id"],
                            "outside_mandate",
                            f"その枠は{'あなた' if self._side(n, me) == side else '相手'}のマンデートの範囲外です（{why}）",
                        )
            confirm_by = min(now + timedelta(hours=CONFIRM_TTL_H), s - timedelta(hours=1), _parse(n["expires_at"]))
            if confirm_by <= now:
                self._reject(me, n["id"], "too_late", "その枠は確定の時間が取れないほど近いので受諾できません")
            ci, cr = cm.new_confirm_code(), cm.new_confirm_code()
            self._add_move_locked(n, me, "accept", {"round": rn, "index": ix}, n["round"], n["round_limit"])
            self._c.execute(
                "UPDATE negotiations SET state='tentative', turn=NULL, tentative_box=?, i_confirm_box=?, r_confirm_box=?, "
                "i_confirmed=0, r_confirmed=0, confirm_by=? WHERE id=?",
                (
                    cm.seal(
                        {"start": slot["start"], "end": slot["end"], "mode": self._params(n)["mode"]},
                        "ng-slot",
                        n["initiator"],
                        n["responder"],
                        n["purpose"],
                        n["id"],
                    ),
                    self._seal_code(n, "i", "confirm", ci),
                    self._seal_code(n, "r", "confirm", cr),
                    _iso(confirm_by),
                    n["id"],
                ),
            )

        return self._op(me, nid, fn)

    # ---- 辞退・合う候補なし ------------------------------------------------------------------------
    def decline(self, me, nid, reason, mandate_id=None) -> dict:
        def fn(n):
            self._preflight_locked(n, me)
            if reason not in DECLINE_REASONS:
                _err("schema", f"reason は {DECLINE_REASONS} のいずれか")
            if n["round"] >= n["round_limit"]:
                self._add_move_locked(n, me, "decline", {"reason": reason}, n["round"], n["round_limit"])
                self._enter_review_locked(n, me, "declined_at_limit")
            else:
                self._add_move_locked(n, me, "decline", {"reason": reason}, n["round"], n["round_limit"])
                self._close_locked(n, "failed", "declined")

        return self._op(me, nid, fn)

    def no_fit(self, me, nid, payload, mandate_id=None) -> dict:
        def fn(n):
            self._preflight_locked(n, me)
            n = self._ensure_responder_mandate_locked(n, me, mandate_id)
            if n["round"] < n["round_limit"]:
                self._reject(
                    me, n["id"], "not_final", "まだ往復の上限に達していません（対案を出すか、辞退してください）"
                )
            b = _exact(payload, {"round", "answers"}, set(), "ng_no_fit")
            if _int(b["round"], "round", 1, ABS_MAX_ROUNDS) != n["round"]:
                self._reject(me, n["id"], "stale_round", f"round が違います（いまは {n['round']}）")
            answers = self._check_answers(
                b["answers"], self._last_proposal(n, self._other(n, me)), "answers", allow_free=False
            )
            self._add_move_locked(n, me, "no_fit", {"answers": answers}, n["round"], n["round_limit"])
            self._enter_review_locked(n, me, "no_fit")

        return self._op(me, nid, fn)

    def _enter_review_locked(self, n, review_turn, why):
        now = _now()
        rb = min(now + timedelta(hours=REVIEW_TTL_H), max(_parse(n["expires_at"]), now + timedelta(minutes=5)))
        self._c.execute(
            "UPDATE negotiations SET state='needs_review', turn=NULL, review_turn=?, review_by=?, i_review=NULL, r_review=NULL, "
            "i_review_box=?, r_review_box=? WHERE id=?",
            (
                review_turn,
                _iso(rb),
                self._seal_code(n, "i", "review", cm.new_confirm_code()),
                self._seal_code(n, "r", "review", cm.new_confirm_code()),
                n["id"],
            ),
        )
        self._audit(
            "system",
            "negotiation_review_requested",
            negotiation_id=n["id"],
            rounds=n["round"],
            limit=n["round_limit"],
            why=why,
        )

    # ---- 持ち主の確定・取り下げ・中断 ------------------------------------------------------------------
    def confirm(self, me, nid, code) -> dict:
        def fn(n):
            if n["state"] != "tentative":
                self._reject(me, n["id"], "state", f"確定できるのは仮合意のときだけです（いま: {n['state']}）")
            side = self._side(n, me)
            if n[f"{side}_confirmed"]:
                return {"note": "あなたはすでに確定しています。相手の確定を待っています"}
            want = self._open_code(n, side, "confirm", n[f"{side}_confirm_box"])
            if not hmac.compare_digest(str(code or "").strip().upper(), want):
                self._reject(me, n["id"], "bad_code", "確認コードが違います")
            self._c.execute(
                f"UPDATE negotiations SET {side}_confirmed=1, {side}_confirm_box=NULL WHERE id=?", (n["id"],)
            )
            n2 = self._c.execute("SELECT * FROM negotiations WHERE id=?", (n["id"],)).fetchone()
            if n2["i_confirmed"] and n2["r_confirmed"]:
                slot = cm.open_box(
                    n2["tentative_box"], "ng-slot", n2["initiator"], n2["responder"], n2["purpose"], n2["id"]
                )
                self._close_locked(n2, "agreed", "agreed", slot_end=datetime.fromisoformat(slot["end"]))

        return self._op(me, nid, fn)

    def withdraw(self, me, nid, resume: bool) -> dict:
        def fn(n):
            if n["state"] != "tentative":
                self._reject(me, n["id"], "state", "取り下げられるのは仮合意のときだけです")
            other = self._other(n, me)
            self._c.execute(
                "UPDATE negotiations SET tentative_box=NULL, i_confirm_box=NULL, r_confirm_box=NULL, i_confirmed=0, "
                "r_confirmed=0, confirm_by=NULL WHERE id=?",
                (n["id"],),
            )
            if not resume:
                self._close_locked(n, "failed", "withdrawn")
            elif n["round"] >= n["round_limit"]:
                self._enter_review_locked(n, other, "withdrawn_at_limit")
            else:
                self._c.execute("UPDATE negotiations SET state='countered', turn=? WHERE id=?", (other, n["id"]))

        return self._op(me, nid, fn)

    def cancel(self, me, nid, reason) -> dict:
        def fn(n):
            if n["state"] in TERMINAL:
                self._reject(me, n["id"], "state", "この交渉はすでに終わっています")
            if reason not in CANCEL_REASONS:
                _err("schema", f"reason は {CANCEL_REASONS} のいずれか")
            self._close_locked(n, "cancelled", reason)

        return self._op(me, nid, fn)

    # ---- v94: 任せるかの判断待ち（awaiting_owner）で、持ち主が任せないと答えたとき ------------------------------
    def owner_reply(self, me, nid, choice) -> dict:
        """受け取った側の持ち主の「任せない」を記録する。handover＝承認レーンで扱う（handed_over）／decline＝断る（failed）。
        自律の範囲を広げない操作なので確認コードは要らない。どちらも交渉は終わるので、同じ交渉について再び聞くことはない。"""

        def fn(n):
            if choice not in OWNER_REPLY_CHOICES:
                _err("schema", f"choice は {OWNER_REPLY_CHOICES} のいずれか")
            if n["state"] != "awaiting_owner":
                self._reject(me, n["id"], "state", f"任せるかの判断待ちの交渉ではありません（いま: {n['state']}）")
            if me != n["responder"]:
                self._reject(me, n["id"], "not_your_turn", "持ち主の判断を記録できるのは、交渉を受け取った側だけです")
            self._audit(me, "negotiation_owner_reply", negotiation_id=n["id"], choice=choice)
            if choice == "handover":
                self._close_locked(n, "handed_over", "not_delegated")
                return {
                    "next": "自律の交渉はここで終わりました（相手には handed_over が見えます）。提案（counterparty_last_move の候補）への返事は、"
                    "承認レーンで持ち主と1件ずつ確かめて送る（create_draft の availability_reply / schedule_proposal → 本文を見せて承認 → send_draft）。"
                    "この交渉について、任せるかを再び聞かない"
                }
            self._close_locked(n, "failed", "declined")
            return {
                "next": "断ったことを持ち主に一言で伝える（相手には交渉の終了 failed・declined だけが見える。理由は伝わらない）。"
                "理由や別の日程を伝えたいときは、持ち主に確かめて承認レーンで送る"
            }

        return self._op(me, nid, fn)

    # ---- 上限到達時の持ち主の判断 ------------------------------------------------------------------
    def review(self, me, nid, choice, extra_rounds, code) -> dict:
        def fn(n):
            if n["state"] != "needs_review":
                self._reject(me, n["id"], "state", f"持ち主の判断を待っている交渉ではありません（いま: {n['state']}）")
            side = self._side(n, me)
            if n[f"{side}_review"] is not None:
                self._reject(me, n["id"], "already", "あなたはすでに選んでいます")
            if choice not in REVIEW_CHOICES:
                _err("schema", f"choice は {REVIEW_CHOICES} のいずれか")
            if choice == "extend" and self.budget(n, me)["extensions_left"] == 0:
                self._reject(
                    me,
                    n["id"],
                    "no_extension",
                    "延長は1つの交渉につき1回まで（合計12回まで）です。引き取るか終了を選んでください",
                )
            extra = (
                _int(
                    extra_rounds if extra_rounds is not None else EXTEND_DEFAULT, "extra_rounds", EXTEND_MIN, EXTEND_MAX
                )
                if choice == "extend"
                else None
            )
            want = self._open_code(n, side, "review", n[f"{side}_review_box"])
            if not hmac.compare_digest(str(code or "").strip().upper(), want):
                self._reject(me, n["id"], "bad_code", "確認コードが違います")
            self._c.execute(
                f"UPDATE negotiations SET {side}_review=?, {side}_review_box=NULL WHERE id=?",
                (json.dumps({"choice": choice, "extra_rounds": extra}), n["id"]),
            )
            self._audit(
                me, "negotiation_review_decided", negotiation_id=n["id"], party=side, choice=choice, extra_rounds=extra
            )
            n2 = self._c.execute("SELECT * FROM negotiations WHERE id=?", (n["id"],)).fetchone()
            if choice == "end" or (n2["i_review"] and n2["r_review"]):
                self._resolve_review_locked(n2, timeout=False)

        return self._op(me, nid, fn)

    def _resolve_review_locked(self, n, timeout: bool):
        ci = json.loads(n["i_review"]) if n["i_review"] else None
        cr = json.loads(n["r_review"]) if n["r_review"] else None
        choices = [c["choice"] for c in (ci, cr) if c]
        result = {"initiator": ci["choice"] if ci else None, "responder": cr["choice"] if cr else None}
        if "end" in choices:
            result["result"] = "end"
            self._c.execute("UPDATE negotiations SET review_result=? WHERE id=?", (json.dumps(result), n["id"]))
            self._close_locked(n, "failed", "rounds_ended")
        elif "handover" in choices:
            result["result"] = "handover"
            self._c.execute("UPDATE negotiations SET review_result=? WHERE id=?", (json.dumps(result), n["id"]))
            self._close_locked(n, "handed_over", "handed_over")
        elif ci and cr and ci["choice"] == cr["choice"] == "extend":
            add = min(ci["extra_rounds"], cr["extra_rounds"])
            new = min(n["round_limit"] + add, ABS_MAX_ROUNDS)
            exp = min(
                _parse(n["expires_at"]) + timedelta(hours=REVIEW_TTL_H),
                _parse(n["created_at"]) + timedelta(hours=MAX_TTL_H),
            )
            exp = max(exp, _now() + timedelta(hours=1))
            result["result"] = "extend"
            result["new_limit"] = new
            self._c.execute(
                "UPDATE negotiations SET state='countered', turn=?, round_limit=?, extensions_used=extensions_used+1, "
                "limit_changed=?, expires_at=?, review_by=NULL, review_result=?, i_review=NULL, r_review=NULL, "
                "i_review_box=NULL, r_review_box=NULL WHERE id=?",
                (
                    n["review_turn"],
                    new,
                    json.dumps({"from": n["round_limit"], "to": new, "why": "extension"}),
                    _iso(exp),
                    json.dumps(result),
                    n["id"],
                ),
            )
            self._audit("system", "negotiation_extended", negotiation_id=n["id"], new_limit=new)
        else:
            result["result"] = "review_timeout"
            self._c.execute("UPDATE negotiations SET review_result=? WHERE id=?", (json.dumps(result), n["id"]))
            self._close_locked(n, "expired", "review_timeout")


# ============================================================== MCP ツール（BRIDGE_NEGOTIATION=1 のときだけ登録）
def register_tools(mcp, store, policies, current_user, ToolError, tool=None):
    neg = Negotiations.shared(store, policies)
    if tool is None:  # v57: 表示名と注釈（tool_meta.TOOL_META）を付けて登録する
        from .tool_meta import annotated_tool

        tool = annotated_tool(mcp)

    def run(fn):
        try:
            return fn()
        except NegotiationError as ex:
            raise ToolError(ex.message) from None
        except cm.DataKeyMissing as ex:
            raise ToolError(str(ex)) from None

    @tool()
    def get_autonomy_policy(ctx: Context, recipient: str | None = None) -> dict:
        """日程調整の自律設定（相手×目的）を返す（試験中）。autonomy: off＝毎回承認／mandate＝マンデートの内側で自律。
        disclosure: L1＝提示された候補への空き／埋まりだけ／L2＝＋自分から候補を出す／L3＝＋時間帯の傾向。ceiling＝マンデートの上限。
        may_use＝判断に使ってよい情報の宣言（サーバーは検証しない）。recipient を省略すると既定（'*'）の詳細。
        あわせて by_recipient（つながっている相手ごとの要約: 任せるか・粒度・
        どの設定に従っているか・進行中の交渉の件数）を返す。"""
        me = current_user(ctx)
        rcpt = (recipient or "*").strip()

        def build():
            ov = neg.overview(me)
            rows = []
            for peer in sorted(store.connected_peers(me)):
                p = neg.get_policy(me, peer)
                rows.append(
                    {
                        "recipient": peer,
                        "autonomy": p["autonomy"],
                        "disclosure": p["disclosure"],
                        "source": p["source"],
                        "availability_denied": neg.availability_denied(me, peer),
                        "active_negotiations": ov["active"].get(peer, 0),
                    }
                )
            return {
                "you": me,
                "recipient": rcpt,
                **neg.get_policy(me, rcpt),
                "by_recipient": rows,
            }

        return run(build)

    @tool()
    def set_autonomy_policy(
        ctx: Context,
        recipient: str | None = None,
        autonomy: str | None = None,
        disclosure: str | None = None,
        ceiling: dict | None = None,
        may_use: list | None = None,
        dry_run: bool = False,
    ) -> dict:
        """日程調整の自律設定を変える（試験中）。recipient を省略すると既定（相手別の設定が無い相手すべて）。
        指定しなかった項目は今の値のまま（ceiling は変えたいキーだけ。例 {"max_rounds": 4}）。autonomy=inherit で相手別の設定を消して既定に戻す。
        dry_run=true なら保存せず、変更前後（before/after）・広げる項目と狭める項目（changes）・中断になる交渉／取り消しになる
        マンデートの件数・効き方（effect）を返す。狭める変更は保存した時点で効き、範囲を外れた進行中の交渉は中断・未使用のマンデートは取り消し。
        広げる変更は進行中の交渉には効かない。"""
        me = current_user(ctx)
        return run(
            lambda: neg.set_policy(
                me, (recipient or "*").strip(), autonomy, disclosure, ceiling, may_use, bool(dry_run)
            )
        )

    @tool()
    def create_mandate(to: str, ctx: Context, terms: dict | None = None, template: str | None = None) -> dict:
        """その相手との日程調整を、この範囲なら自律で決めてよい、というマンデートを作る（この時点では有効ではない。試験中）。
        template: work / friends（雛形。terms で上書きできる）。返り値は preview（サーバーが強制する条件そのもの）と confirm_code。
        有効にするには、この confirm_code を confirm_mandate に渡すことが必須（1時間有効・5回間違えると破棄）。"""
        me = current_user(ctx)
        return run(lambda: neg.create_mandate(me, (to or "").strip(), terms, template))

    @tool()
    def confirm_mandate(mandate_id: str, confirm_code: str, ctx: Context) -> dict:
        """マンデートを有効にする（試験中）。create_mandate が返した confirm_code が必須。"""

        me = current_user(ctx)
        return run(lambda: neg.confirm_mandate(me, mandate_id, confirm_code))

    @tool()
    def list_mandates(ctx: Context) -> dict:
        """自分のマンデートの一覧（状態・条件の要約・期限）を返す（試験中）。"""
        me = current_user(ctx)
        return run(lambda: {"you": me, "mandates": neg.list_mandates(me)})

    @tool()
    def revoke_mandate(mandate_id: str, ctx: Context) -> dict:
        """マンデートを取り消す（試験中）。それを使っている進行中の交渉は中断（cancelled・policy）される。"""
        me = current_user(ctx)
        return run(lambda: neg.revoke_mandate(me, mandate_id))

    @tool()
    def negotiate_start(mandate_id: str, payload: dict, ctx: Context) -> dict:
        """有効なマンデートの内側で、日程調整の交渉を始める（自律レーン。試験中。確認コードは不要で、マンデートで照合する）。
        payload: {purpose: business_1on1|private_meetup|call, duration_min, mode: online|in_person|either,
        window: {from_date, to_date, tz}, candidates: [{start, end}]（1〜5件・15分刻み・オフセット付き ISO 8601）, max_rounds?, expires_at?}。
        返り値に budget（往復の上限・残り回数・段階・警告）が付く。相手がまだ任せていなければ state=awaiting_owner
        （相手の持ち主の判断待ち。v94）で届き、相手が任せると決めれば相手の手が来る。"""
        me = current_user(ctx)
        return run(lambda: neg.start(me, mandate_id, payload))

    @tool()
    def negotiation_status(negotiation_id: str, ctx: Context) -> dict:
        """交渉の状態・手番・budget（上限と残り回数・段階・警告）・相手の直前の手・受諾の候補（suggested_accept）・
        仮合意の枠と確認コード（自分の持ち主用）・上限到達時の選択肢と確認コードを返す（読み取りのみ・試験中）。
        v94: state=awaiting_owner（届いたが、持ち主がまだ任せていない）なら owner_decision と next に、持ち主に任せるかを聞く手順が付く。"""
        me = current_user(ctx)
        return run(lambda: neg.status(me, negotiation_id))

    @tool()
    def list_negotiations(ctx: Context, state: str | None = None) -> dict:
        """自分が当事者の交渉の一覧（action_needed＝自分の番・確定待ち・判断待ち・任せるかの判断待ち）を返す（試験中）。
        v94: awaiting_owner の行には owner_decision（持ち主に任せるかを聞く手順）が付く。"""
        me = current_user(ctx)
        return run(lambda: {"you": me, "negotiations": neg.list_for(me, state)})

    @tool()
    def negotiate_respond(negotiation_id: str, payload: dict, ctx: Context, mandate_id: str | None = None) -> dict:
        """手番の側が、相手の直前の候補すべてに free/busy で答え、必要なら対案を出す（1ラウンド使う。試験中）。
        payload: {round（いまのラウンド）, answers: [{index, status: free|busy}], counter_candidates?: [{start, end}], hint?: {day_parts}}。
        応答側の最初の手では、自分のマンデート（mandate_id）が必須。残り 0 のときは対案を出せない（受諾か negotiate_no_fit）。"""
        me = current_user(ctx)
        return run(lambda: neg.respond(me, negotiation_id, payload, mandate_id))

    @tool()
    def negotiate_accept(
        negotiation_id: str, round: int, index: int, ctx: Context, mandate_id: str | None = None
    ) -> dict:
        """相手の直前の候補（または、自分の直前の候補のうち相手が free と答えたもの）を1つ選んで仮合意（tentative）にする（試験中）。
        返り値に枠と、自分の持ち主用の confirm_code が付く。成立（agreed）には、双方の持ち主の confirm_code による negotiate_confirm が必須。"""
        me = current_user(ctx)
        return run(lambda: neg.accept(me, negotiation_id, round, index, mandate_id))

    @tool()
    def negotiate_decline(negotiation_id: str, reason: str, ctx: Context) -> dict:
        """手番の側が交渉を打ち切る（reason: no_overlap / outside_my_window / not_now。試験中）。上限前なら不成立、
        相手の最終提案に対してなら、双方の持ち主の判断（needs_review）に回る。"""
        me = current_user(ctx)
        return run(lambda: neg.decline(me, negotiation_id, reason))

    @tool()
    def negotiate_no_fit(negotiation_id: str, payload: dict, ctx: Context, mandate_id: str | None = None) -> dict:
        """相手の最終提案（残り 0）に合う候補が無いことを返し、双方の持ち主の判断（needs_review）に回す（試験中）。
        payload: {round, answers: [{index, status: busy}]}（free を含めると拒否される）。"""
        me = current_user(ctx)
        return run(lambda: neg.no_fit(me, negotiation_id, payload, mandate_id))

    @tool()
    def negotiate_confirm(negotiation_id: str, confirm_code: str, ctx: Context) -> dict:
        """仮合意を確定する（試験中）。negotiate_accept／negotiation_status が返した、自分の持ち主用の confirm_code が必須
        （相手のコードでは確定できない）。双方が確定したら成立（agreed）。サーバーはカレンダーへの登録を行わない。"""
        me = current_user(ctx)
        return run(lambda: neg.confirm(me, negotiation_id, confirm_code))

    @tool()
    def negotiate_withdraw(negotiation_id: str, resume: bool, ctx: Context) -> dict:
        """仮合意を取り下げる（試験中）。resume=true なら相手の手番に戻す（残り 0 なら持ち主の判断へ）、false なら不成立。"""
        me = current_user(ctx)
        return run(lambda: neg.withdraw(me, negotiation_id, bool(resume)))

    @tool()
    def negotiate_cancel(negotiation_id: str, reason: str, ctx: Context) -> dict:
        """交渉を中断する（cancelled。reason: owner_request / plans_changed。試験中）。"""
        me = current_user(ctx)
        return run(lambda: neg.cancel(me, negotiation_id, reason))

    @tool()
    def negotiate_owner_reply(negotiation_id: str, choice: str, ctx: Context) -> dict:
        """任せるかの判断待ち（awaiting_owner）で届いた交渉に、持ち主が「任せない」と答えたとき、その答えを記録する（試験中・v94）。
        choice: handover（自律の交渉を終え、承認レーンで1件ずつ確認して返す。handed_over）／decline（持ち主の指示で断る。failed）。
        受け取った側だけが使える。持ち主が任せると答えたときは使わず、set_autonomy_policy → create_mandate → confirm_mandate のあと、
        最初の手（negotiate_respond / negotiate_accept）に mandate_id を付ける。"""
        me = current_user(ctx)
        return run(lambda: neg.owner_reply(me, negotiation_id, choice))

    @tool()
    def negotiate_review(
        negotiation_id: str, choice: str, review_code: str, ctx: Context, extra_rounds: int | None = None
    ) -> dict:
        """往復の上限に達した交渉（needs_review）で、持ち主の選択を記録する（試験中）。negotiation_status が返した、
        自分の持ち主用の review_code が必須。choice: extend（extra_rounds 1〜4・既定2。延長は双方が extend を選んだ場合に限り、1回まで）／
        handover（以後は通常のメッセージで人がやり取りする）／end（終了）。相手の選択は、双方が選び終わるまで返さない。"""
        me = current_user(ctx)
        return run(lambda: neg.review(me, negotiation_id, choice, extra_rounds, review_code))

    return neg
