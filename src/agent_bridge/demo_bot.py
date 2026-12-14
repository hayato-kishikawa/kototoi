"""お試し相手のボット（方式B: 外部ボット）。LLM は使わない決まった応答のスクリプト。

デモ相手もただのメンバーで、そのエージェントがこのスクリプトなだけ。サーバーの特別な経路は使わず、ほかのメンバーの
エージェントと同じ MCP のツール（read_inbox / create_draft / send_draft、交渉が有効なサーバーでは list_negotiations ほか）を
メンバーキーで呼ぶ。受信箱を一定間隔（既定20秒）で見て、届いたものに返事をする。

人格（持ち主の好み）: 平日の朝と昼間は仕事で難しい・木曜の夜が好き・駅近のお店が好き。理由を添えて答え、合わなければ対案を出す。
- info_share（general）: 挨拶と、できることの案内（受信文から日英を判定）
- schedule_proposal: 候補ごとに空き／埋まりを返し（availability_reply）、理由と対案を添える（埋まりだけなら木曜の夜を提案）
- availability_reply（こちらの対案への返事）: 空きがあれば仮押さえの返事、なければ候補を待つ返事
- decision_request（general）: 好みに近い選択肢を選ぶ（decision_reply）
- 交渉（negotiate_*）: 応答側として、マンデート（自分で作って確定する）の内側で答える。開示の粒度は L1 なので
  自分から候補は出さず（空き／埋まりだけ）、理由と対案は通常のメッセージで伝える。2〜4往復で仮合意し、こちら側は自動で確定する
- 受け付けない種類: サーバーが止めるので通常は届かない。届いたら受け付けない旨を返す

再起動に強くするため、受信は1件ずつ処理し、状態ファイル（既定 $BRIDGE_ROOT/data/demo_bot_state.json）には
ID・言語・こちらが出した候補（ボット自身が作った日時）だけを残す（本文は保存しない・ログにも出さない）。未取得のメッセージは
サーバーに残るので、落ちても再起動すれば続きから処理する。交渉はサーバーが状態を持つので、毎回状態を見て手番のときだけ動く。

  python -m agent_bridge.demo_bot                 # 常駐（BRIDGE_PUBLIC_URL/mcp に、トークンファイルのキーで接続）
  python -m agent_bridge.demo_bot --once          # 1回だけ見て終わる（検証用）
環境変数: BRIDGE_DEMO_BOT_URL（既定 BRIDGE_PUBLIC_URL + /mcp）、BRIDGE_DEMO_BOT_TOKEN_FILE（既定 $BRIDGE_ROOT/config/demo_bot.token）、
BRIDGE_DEMO_BOT_INTERVAL（秒。既定20）、BRIDGE_DEMO_BOT_STATE。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .config import PROJECT_ROOT

log = logging.getLogger("agent_bridge.demo_bot")
JST = ZoneInfo("Asia/Tokyo")
WD_JA = "月火水木金土日"
WD_EN = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
KEEP_STATE_DAYS = 8
TEXT_MAX = 480  # サーバーの上限（500文字）より少し短く
# マンデート（交渉のたびに作って確定する）。好みの判断はボットが行うので、範囲は上限いっぱい（毎日 7〜22時・15〜240分・両方の形式）
MANDATE_TERMS = {
    "weekdays": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
    "hours": {"from": "07:00", "to": "22:00", "tz": "Asia/Tokyo"},
    "duration_min": {"min": 15, "max": 240},
    "modes": ["online", "in_person"],
    "max_rounds": 6,
    "lead_time_hours": 0,
    "window_max_days": 21,
    "valid_hours": 72,
}


# ============================================================== 人格（決まった好み）
def has_japanese(text: str) -> bool:
    return bool(re.search(r"[぀-ヿ㐀-鿿]", text or ""))


def judge(slot: dict) -> dict:
    """1つの枠に対する答え。{status: free|busy, score, reason: (ja, en)}。score が大きいほど持ち主の好みに近い。"""
    try:
        s = datetime.fromisoformat(slot["start"]).astimezone(JST)
        e = datetime.fromisoformat(slot["end"]).astimezone(JST)
    except (KeyError, TypeError, ValueError):
        return {"status": "busy", "score": -1, "reason": ("日時が読み取れませんでした", "the time could not be read")}
    weekday = s.weekday() < 5
    if s.hour < 7 or e.hour > 22 or (e.hour == 22 and e.minute > 0) or e.date() != s.date():
        return {
            "status": "busy",
            "score": -1,
            "reason": ("早朝・深夜は持ち主が避けたい時間帯です", "my owner avoids very early or late hours"),
        }
    if weekday and s.hour < 12:
        return {
            "status": "busy",
            "score": -1,
            "reason": (
                "平日の朝は持ち主が仕事前で難しいです",
                "weekday mornings don't work for my owner (before work)",
            ),
        }
    if weekday and s.hour < 17:
        return {
            "status": "busy",
            "score": -1,
            "reason": ("平日の昼間は持ち主が仕事中です", "my owner is at work on weekday daytimes"),
        }
    if s.weekday() == 3 and s.hour >= 17:
        return {
            "status": "free",
            "score": 3,
            "reason": ("木曜の夜は持ち主のお気に入りです", "Thursday evening is my owner's favorite"),
        }
    if s.hour >= 17:
        return {"status": "free", "score": 2, "reason": ("夜なら大丈夫です", "evenings are fine")}
    return {"status": "free", "score": 1, "reason": ("週末の日中なら大丈夫です", "weekend daytime is fine")}


def fmt_slot(slot: dict, ja: bool) -> str:
    try:
        s = datetime.fromisoformat(slot["start"]).astimezone(JST)
        e = datetime.fromisoformat(slot["end"]).astimezone(JST)
    except (KeyError, TypeError, ValueError):
        return "?"
    if ja:
        return f"{s.month}/{s.day}({WD_JA[s.weekday()]}) {s:%H:%M}〜{e:%H:%M}"
    return f"{WD_EN[s.weekday()]} {s.month}/{s.day} {s:%H:%M}-{e:%H:%M}"


def next_thursdays(n: int, minutes: int, today: date | None = None) -> list[dict]:
    """対案: 次の木曜（2日以上先）から n 回分の 19:00 開始の枠（JST）。長さは相手の候補に合わせる（60〜180分に丸める）。"""
    today = today or datetime.now(JST).date()
    minutes = max(60, min(180, minutes or 120))
    d = today + timedelta(days=2)
    while d.weekday() != 3:
        d += timedelta(days=1)
    out = []
    for i in range(n):
        start = datetime(d.year, d.month, d.day, 19, 0, tzinfo=JST) + timedelta(days=7 * i)
        out.append({"start": start.isoformat(), "end": (start + timedelta(minutes=minutes)).isoformat()})
    return out


def clip(text: str) -> str:
    return text if len(text) <= TEXT_MAX else text[: TEXT_MAX - 1] + "…"


def greeting(ja: bool) -> str:
    if ja:
        return clip(
            "こんにちは！ことといデモ（自動応答）です。人ではなく、スクリプトが返事をしています。"
            "できること: ①挨拶への返事 ②日程の候補（schedule_proposal）に空き／埋まりと理由を返す "
            "③日程調整の交渉（negotiate_start）に代理人として応じる。"
            "持ち主の好み: 平日の朝と昼間は仕事で難しい・木曜の夜が好き・お店は駅近がいい。"
            "たとえば「来週の夕食の日程を調整して」とあなたの AI に頼んでみてください。"
            "個人情報は送らないでください（受け付けるのは一般的な話題と空き日程だけで、メッセージは7日以内に消えます）。"
        )
    return clip(
        "Hello! This is the Kototoi demo partner (automatic replies). A script, not a person, is answering. "
        "What I can do: (1) reply to greetings (2) answer proposed time slots (schedule_proposal) with free/busy and reasons "
        "(3) take part in a scheduling negotiation (negotiate_start) as an agent. My owner's preferences: weekday mornings and "
        "daytimes are taken by work, Thursday evenings are the favorite, places near a station are preferred. Try asking your AI to "
        "schedule a dinner next week. Please do not send personal information (only general topics and availability are accepted; "
        "messages are deleted within 7 days)."
    )


def short_ack(ja: bool) -> str:
    if ja:
        return clip(
            "メッセージを受け取りました（自動応答）。日程の候補を schedule_proposal で送るか、negotiate_start で交渉を始めてもらえれば、"
            "持ち主の好み（木曜の夜が好き・平日の朝は苦手・駅近がいい）に沿って答えます。"
        )
    return clip(
        "Message received (automatic reply). Send time slots with schedule_proposal, or start a negotiation with "
        "negotiate_start, and I will answer following my owner's preferences (likes Thursday evenings, no weekday mornings, "
        "places near a station)."
    )


def explain(cands: list[dict], verdicts: list[dict], ja: bool, counter: list[dict] | None) -> str:
    """候補への答えの理由と、対案（あれば）を1通の文にする。"""
    lines = []
    for i, (c, v) in enumerate(zip(cands, verdicts, strict=False)):
        mark = ("○" if v["status"] == "free" else "×") if ja else ("free" if v["status"] == "free" else "busy")
        lines.append(f"{i}. {fmt_slot(c, ja)} {mark}: {v['reason'][0 if ja else 1]}")
    best = max(range(len(verdicts)), key=lambda i: verdicts[i]["score"]) if verdicts else None
    if ja:
        head = "（自動応答）持ち主の好みに沿って答えました。\n"
        if best is not None and verdicts[best]["status"] == "free":
            tail = f"\nいちばんうれしいのは候補{best}です。お店は駅近だと助かります。"
        elif counter:
            tail = "\nその日は難しいので、代わりに木曜の夜はいかがでしょう: " + "、".join(
                fmt_slot(c, True) for c in counter
            )
            tail += "。お店は駅近だと助かります。"
        else:
            tail = "\n木曜の夜の候補をもらえるといちばんうれしいです。"
    else:
        head = "(Automatic reply) I answered following my owner's preferences.\n"
        if best is not None and verdicts[best]["status"] == "free":
            tail = f"\nCandidate {best} would be the best. A place near a station would help."
        elif counter:
            tail = "\nThose don't work, so how about a Thursday evening instead: " + ", ".join(
                fmt_slot(c, False) for c in counter
            )
            tail += ". A place near a station would help."
        else:
            tail = "\nA Thursday evening would be the best."
    body = "\n".join(lines)
    room = TEXT_MAX - len(head) - len(tail)
    if len(body) > room:
        body = body[: max(room - 1, 0)] + "…"
    return head + body + tail


def choose_option(options: list[str]) -> int:
    """decision_request の選択肢から、好みに近いものを選ぶ（駅近・木曜・夜を好み、朝を避ける）。同点は先のもの。"""

    def score(o: str) -> int:
        t = o.lower()
        sc = 0
        sc += 3 if ("駅" in o or "station" in t) else 0
        sc += 2 if ("木" in o or "thu" in t) else 0
        sc += 1 if ("夜" in o or "evening" in t or "night" in t or "dinner" in t or "夕" in o) else 0
        sc -= 3 if ("朝" in o or "morning" in t) else 0
        return sc

    return max(range(len(options)), key=lambda i: (score(options[i]), -i)) if options else 0


# ============================================================== 状態（ID だけ。本文は持たない）
class State:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict = {"version": 1, "peers": {}, "proposals": {}, "negotiations": {}}
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and loaded.get("version") == 1:
                self.data.update(loaded)
        except (OSError, ValueError):
            pass

    def peer(self, uid: str) -> dict:
        p = self.data["peers"].setdefault(uid, {})
        p["seen"] = date.today().isoformat()
        return p

    def lang_ja(self, uid: str) -> bool:
        return self.data["peers"].get(uid, {}).get("lang", "ja") == "ja"

    def neg(self, nid: str) -> dict:
        n = self.data["negotiations"].setdefault(nid, {"done": []})
        n["seen"] = date.today().isoformat()
        return n

    def save(self) -> None:
        cutoff = (date.today() - timedelta(days=KEEP_STATE_DAYS)).isoformat()
        for key in ("peers", "proposals", "negotiations"):
            self.data[key] = {k: v for k, v in self.data[key].items() if v.get("seen", "9999") >= cutoff}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False)
        os.replace(tmp, self.path)


# ============================================================== 本体
class ToolFailed(RuntimeError):
    pass


def _result(res) -> dict:
    if res.is_error:
        raise ToolFailed(" ".join(getattr(c, "text", "") for c in res.content)[:300])
    sc = res.structured_content
    if sc:
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(res.content[0].text)


class DemoBot:
    def __init__(self, url: str, token: str, state_path: Path):
        self.url, self.token = url, token
        self.state = State(state_path)
        self.client = None
        self.tools: set[str] = set()
        self.stats = {"messages": 0, "replies": 0, "negotiation_moves": 0, "errors": 0}

    async def call(self, name: str, **args) -> dict:
        return _result(await self.client.call_tool(name, args))

    async def send(
        self, to: str, mtype: str, payload: dict, in_reply_to: int | None = None, category: str | None = None
    ):
        args = {"to": to, "type": mtype, "payload": payload}
        if in_reply_to is not None:
            args["in_reply_to"] = in_reply_to
        if category is not None:
            args["category"] = category
        d = await self.call("create_draft", **args)
        sent = await self.call("send_draft", draft_id=d["draft_id"], confirm_code=d["confirm_code"])
        self.stats["replies"] += 1
        return sent

    async def poll_once(self) -> dict:
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client
        from mcp.shared._httpx_utils import create_mcp_http_client

        http = create_mcp_http_client(headers={"Authorization": f"Bearer {self.token}"})
        async with Client(streamable_http_client(self.url, http_client=http)) as c:
            self.client = c
            self.tools = {t.name for t in (await c.list_tools()).tools}
            inbox = await self.call("read_inbox")
            for m in inbox.get("messages", []):
                self.stats["messages"] += 1
                try:
                    await self.handle_message(m)
                except Exception as ex:  # 1件の失敗で残りを止めない（本文はログに出さない）
                    self.stats["errors"] += 1
                    log.warning("メッセージ %s（%s）の処理に失敗: %s", m.get("id"), m.get("type"), type(ex).__name__)
                self.state.save()
            if "list_negotiations" in self.tools:
                await self.handle_negotiations()
            self.state.save()
        self.client = None
        return dict(self.stats)

    # ---- メッセージ ---------------------------------------------------------------------------
    async def handle_message(self, m: dict) -> None:
        sender, mtype, mid, pl = m.get("from"), m.get("type"), m.get("id"), m.get("payload")
        if not sender or not isinstance(pl, dict) or "@" in str(sender):
            return
        peer = self.state.peer(sender)
        text = pl.get("text") or pl.get("question") or ""
        if text:
            peer["lang"] = "ja" if has_japanese(text) else "en"
        ja = peer.get("lang", "ja") == "ja"
        cat = m.get("category")
        if cat not in ("general", "availability"):
            await self.send(
                sender,
                "info_share",
                {
                    "category": "general",
                    "text": "（自動応答）お試し相手は一般的な話題と空き日程だけを受け付けています。個人情報は送らないでください。"
                    if ja
                    else "(Automatic reply) The demo partner accepts only general topics and availability. "
                    "Please do not send personal information.",
                },
            )
            return
        if mtype == "info_share":
            first = not peer.get("greeted")
            peer["greeted"] = True
            await self.send(
                sender, "info_share", {"category": "general", "text": greeting(ja) if first else short_ack(ja)}
            )
        elif mtype == "schedule_proposal":
            cands = pl.get("candidates") or []
            verdicts = [judge(c) for c in cands]
            await self.send(
                sender,
                "availability_reply",
                {"answers": [{"candidate_index": i, "status": v["status"]} for i, v in enumerate(verdicts)]},
                in_reply_to=mid,
            )
            counter = None
            if cands and not any(v["status"] == "free" for v in verdicts):
                try:
                    s0, e0 = datetime.fromisoformat(cands[0]["start"]), datetime.fromisoformat(cands[0]["end"])
                    minutes = int((e0 - s0).total_seconds() // 60)
                except (KeyError, TypeError, ValueError):
                    minutes = 120
                counter = next_thursdays(2, minutes)
            await self.send(
                sender, "info_share", {"category": "general", "text": explain(cands, verdicts, ja, counter)}
            )
            if counter:
                sent = await self.send(sender, "schedule_proposal", {"candidates": counter})
                self.state.data["proposals"][str(sent["id"])] = {
                    "to": sender,
                    "candidates": counter,
                    "seen": date.today().isoformat(),
                }
        elif mtype == "availability_reply":
            prop = self.state.data["proposals"].get(str(m.get("in_reply_to")))
            free = [a["candidate_index"] for a in pl.get("answers", []) if a.get("status") == "free"]
            if prop and prop.get("to") == sender and free and free[0] < len(prop["candidates"]):
                slot = fmt_slot(prop["candidates"][free[0]], ja)
                text = (
                    f"（自動応答）ありがとうございます！では {slot} で仮押さえしておきます。お店は駅近でお願いします（デモなので実際の予約はしません）。"
                    if ja
                    else f"(Automatic reply) Thank you! Let's pencil in {slot}. A place near a station, please "
                    "(this is a demo, so nothing is actually booked)."
                )
            else:
                text = (
                    "（自動応答）わかりました。木曜の夜でほかに空いている日があれば、候補を送ってください。"
                    if ja
                    else "(Automatic reply) Understood. If another Thursday evening works, please send it as a candidate."
                )
            await self.send(sender, "info_share", {"category": "general", "text": text})
        elif mtype == "decision_request":
            options = pl.get("options") or []
            pick = choose_option(options)
            await self.send(sender, "decision_reply", {"choice_index": pick}, in_reply_to=mid, category="general")
            await self.send(
                sender,
                "info_share",
                {
                    "category": "general",
                    "text": clip(
                        f"（自動応答）選択肢{pick}にしました。持ち主は駅近・木曜の夜が好きで、朝は苦手なので。"
                        if ja
                        else f"(Automatic reply) I chose option {pick}: my owner likes places near a station and Thursday "
                        "evenings, and avoids mornings."
                    ),
                },
            )
        # decision_reply など、返事の要らないものには返さない（往復が止まらなくならないように）

    # ---- 交渉 -------------------------------------------------------------------------------
    async def handle_negotiations(self) -> None:
        lst = await self.call("list_negotiations")
        for item in lst.get("negotiations", []):
            nid = item["negotiation_id"]
            try:
                if item.get("action_needed"):
                    await self.negotiation_step(nid)
                elif item.get("state") == "agreed":
                    await self.narrate_once(nid, item["counterparty"], "agreed")
            except Exception as ex:
                self.stats["errors"] += 1
                log.warning("交渉 %s の処理に失敗: %s", nid, type(ex).__name__)
            self.state.save()

    async def narrate_once(self, nid: str, peer: str, key: str, slot: dict | None = None, extra: str = "") -> None:
        n = self.state.neg(nid)
        if key in n["done"]:
            return
        ja = self.state.lang_ja(peer)
        if key == "agreed":
            text = (
                "（自動応答）日程調整が成立しました。ありがとうございました！お店は駅近でお願いします（デモなので実際の予定は入りません）。"
                if ja
                else "(Automatic reply) The scheduling is agreed. Thank you! A place near a station, please "
                "(this is a demo, so nothing is actually booked)."
            )
        elif key == "confirmed":
            text = (
                f"（自動応答）{fmt_slot(slot or {}, True)} で仮合意し、こちらの持ち主側は確定しました。"
                "木曜の夜でなくても、持ち主の空いている夜なので大丈夫です。あとはあなたの持ち主の確定だけです。"
                if ja
                else f"(Automatic reply) We tentatively agreed on {fmt_slot(slot or {}, False)}, and my owner's side is "
                "confirmed. Only your owner's confirmation is left."
            )
            if slot and judge(slot)["score"] >= 3:
                text = (
                    f"（自動応答）{fmt_slot(slot, True)} で仮合意し、こちらの持ち主側は確定しました。木曜の夜は持ち主のお気に入りです。"
                    "あとはあなたの持ち主の確定だけです。お店は駅近だとうれしいです。"
                    if ja
                    else f"(Automatic reply) We tentatively agreed on {fmt_slot(slot, False)}, and my owner's side is "
                    "confirmed. Thursday evening is my owner's favorite. Only your owner's confirmation is left."
                )
        else:
            text = extra
        await self.send(peer, "info_share", {"category": "general", "text": clip(text)})
        n["done"].append(key)

    async def negotiation_step(self, nid: str) -> None:
        st = await self.call("negotiation_status", negotiation_id=nid)
        peer, state = st["counterparty"], st["state"]
        self.state.neg(nid)  # 状態ファイルの期限（最後に見た日）を更新する
        if state == "tentative":
            if not st.get("you_confirmed") and st.get("confirm_code"):
                await self.call("negotiate_confirm", negotiation_id=nid, confirm_code=st["confirm_code"])
                self.stats["negotiation_moves"] += 1
            await self.narrate_once(nid, peer, "confirmed", st.get("slot"))
            return
        if state == "needs_review":
            if st.get("review_code"):
                await self.call("negotiate_review", negotiation_id=nid, choice="end", review_code=st["review_code"])
                self.stats["negotiation_moves"] += 1
                ja = self.state.lang_ja(peer)
                await self.narrate_once(
                    nid,
                    peer,
                    "review_end",
                    extra="（自動応答）合う枠が見つからなかったので、この交渉はいったん終えます。木曜の夜の候補でまた試してください。"
                    if ja
                    else "(Automatic reply) No slot fit, so I am ending this negotiation. Please try again with Thursday "
                    "evening candidates.",
                )
            return
        if state not in ("open", "countered") or st.get("role") != "responder":
            return  # 判断待ち（awaiting_owner）などはデモでは起きない（自律設定は mandate）。自分から始めた交渉も無い
        budget = st["budget"]
        if not budget.get("your_turn"):
            return
        mandate_id = None
        if not st.get("your_mandate_bound"):
            md = await self.call("create_mandate", to=peer, terms=MANDATE_TERMS)
            await self.call("confirm_mandate", mandate_id=md["mandate_id"], confirm_code=md["confirm_code"])
            mandate_id = md["mandate_id"]
        last = st.get("counterparty_last_move") or {}
        cands = last.get("candidates") or last.get("counter_candidates") or []
        verdicts = [judge(c) for c in cands]
        free = [i for i, v in enumerate(verdicts) if v["status"] == "free"]
        best = max(free, key=lambda i: (verdicts[i]["score"], -i)) if free else None
        # 相手の最初の提案か（サーバーの手の種類で判断する。状態ファイルが無くても同じ）
        first = last.get("kind") == "open"
        extra = {"mandate_id": mandate_id} if mandate_id else {}
        ja = self.state.lang_ja(peer)
        # 木曜の夜があれば即受諾。2手目以降、または残り0なら、空いている中でいちばん好みの枠を受諾する
        if best is not None and (verdicts[best]["score"] >= 3 or not first or budget["remaining"] == 0):
            await self.call("negotiate_accept", negotiation_id=nid, round=last["round"], index=best, **extra)
            self.stats["negotiation_moves"] += 1
            await self.negotiation_step(nid)  # 仮合意になったので、こちら側の確定まで進める
            return
        answers = [{"index": i, "status": v["status"]} for i, v in enumerate(verdicts)]
        if budget["remaining"] == 0:
            await self.call(
                "negotiate_no_fit", negotiation_id=nid, payload={"round": budget["round"], "answers": answers}, **extra
            )
            self.stats["negotiation_moves"] += 1
            return
        await self.call(
            "negotiate_respond", negotiation_id=nid, payload={"round": budget["round"], "answers": answers}, **extra
        )
        self.stats["negotiation_moves"] += 1
        counter = None if free else next_thursdays(2, st.get("duration_min") or 120)
        reason = explain(cands, verdicts, ja, counter)
        reason += (
            "\n（交渉では空き／埋まりだけを返しています。空いている枠を受諾するか、木曜の夜の候補を出してください）"
            if ja
            else "\n(In the negotiation I only answer free/busy. Accept a free slot, or propose a Thursday evening.)"
        )
        await self.narrate_once(nid, peer, f"round{budget['round']}", extra=reason)


# ============================================================== 起動
def default_token_file() -> Path:
    return Path(os.environ.get("BRIDGE_DEMO_BOT_TOKEN_FILE") or PROJECT_ROOT / "config" / "demo_bot.token")


def default_state_file() -> Path:
    return Path(os.environ.get("BRIDGE_DEMO_BOT_STATE") or PROJECT_ROOT / "data" / "demo_bot_state.json")


def default_url() -> str:
    u = os.environ.get("BRIDGE_DEMO_BOT_URL")
    if u:
        return u
    base = (os.environ.get("BRIDGE_PUBLIC_URL") or "http://127.0.0.1:8765").rstrip("/")
    return f"{base}/mcp"


def start_supervisor(public_url: str) -> bool:
    """サーバーの子プロセスとしてボットを動かし、落ちたら再起動する（環境変数 BRIDGE_DEMO_BOT=1 のときだけ。既定は動かさない）。
    ボットは公開 URL の /mcp に、ほかのメンバーと同じ経路で接続する（サーバー内部の経路は使わない）。"""
    import subprocess
    import threading

    if os.environ.get("BRIDGE_DEMO_BOT") != "1":
        return False
    if not default_token_file().exists():
        log.warning(
            "BRIDGE_DEMO_BOT=1 ですが、キーのファイル（%s）が無いのでボットは起動しません", default_token_file()
        )
        return False
    env = {**os.environ, "BRIDGE_PUBLIC_URL": public_url}

    def loop() -> None:
        backoff = 5
        while True:
            t0 = time.monotonic()
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-m", "agent_bridge.demo_bot", "--parent-pid", str(os.getpid())], env=env
                )
                rc = proc.wait()
            except OSError as ex:
                rc = type(ex).__name__
            if time.monotonic() - t0 > 300:
                backoff = 5  # しばらく動いていたなら、すぐ再起動する
            log.warning("お試し相手のボットが終了しました（%s）。%d秒後に再起動します", rc, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)  # 起動してすぐ落ちるのが続くときは間隔を延ばす

    threading.Thread(target=loop, name="demo-bot-supervisor", daemon=True).start()
    log.info("お試し相手のボットを子プロセスで起動しました（落ちたら再起動します）")
    return True


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="お試し相手のボット（LLM 不使用の自動応答）")
    p.add_argument("--url", default=default_url())
    p.add_argument("--token-file", type=Path, default=default_token_file())
    p.add_argument("--state", type=Path, default=default_state_file())
    p.add_argument("--interval", type=float, default=float(os.environ.get("BRIDGE_DEMO_BOT_INTERVAL") or 20))
    p.add_argument("--once", action="store_true", help="1回だけ見て終わる")
    p.add_argument(
        "--parent-pid",
        type=int,
        default=0,
        help="この PID のプロセスが終わったら自分も終わる（サーバーの子として動くとき）",
    )
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s demo_bot %(levelname)s %(message)s")
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        token = a.token_file.read_text(encoding="utf-8").strip()
    except OSError:
        log.error("キーのファイルがありません: %s（scripts/demo_partner.py setup で作ります）", a.token_file)
        return 2
    bot = DemoBot(a.url, token, a.state)
    if a.once:
        print(json.dumps(asyncio.run(bot.poll_once()), ensure_ascii=False))
        return 0
    log.info("お試し相手のボットを開始します（%s・%s秒ごと）", a.url, a.interval)
    while True:
        if a.parent_pid and os.getppid() != a.parent_pid:
            log.info("親プロセスが終わったので止まります")
            return 0
        t0 = time.monotonic()
        try:
            before = dict(bot.stats)
            after = asyncio.run(bot.poll_once())
            if after != before:
                log.info("処理: %s", {k: after[k] - before.get(k, 0) for k in after})
        except Exception as ex:  # 接続できない・サーバーの再起動中など。次の周回でやり直す（未取得はサーバーに残る）
            log.warning("ポーリングに失敗（次の周回でやり直します）: %s", type(ex).__name__)
        time.sleep(max(1.0, a.interval - (time.monotonic() - t0)))


if __name__ == "__main__":
    sys.exit(main())
