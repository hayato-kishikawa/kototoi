"""v77: 来訪カウンタ（公開ページの日次集計）。

サービスの「残さない」方針に合わせ、数えるのは「JST の日付 × パス × 種類（人／機械）× 件数」の集計値だけ。
クッキー・IP アドレス・User-Agent・クエリ文字列・時刻（秒）・リファラは保存しない（UA はボットの判定にだけ使い、その場で捨てる）。

- 人の来訪（kind='human'）: HUMAN_PATHS への GET で、200 の HTML を返したもの。UA がボット・クローラー・プレビュー・
  HTTP ライブラリなどに見えるもの（BOT_UA）と、UA の無いものは数えない。
- 機械の取得（kind='machine'）: MACHINE_PATHS への GET で 200 を返したもの。UA は問わない（AI クローラー等の取得状況を見るため）。
- 集計の境界は JST（UTC+9）の日付。保持期間は無期限（集計値だけなので）。
- 表示は運営者（role=operator）の記録ページ（/owner）だけ。公開ページには出さない。外部サービスは使わない。
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta, timezone

from .discovery import ANSWER_SLUGS

log = logging.getLogger("agent_bridge.visits")

JST = timezone(timedelta(hours=9))
HUMAN_PATHS = (
    "/",
    "/en",
    "/privacy",
    "/en/privacy",
    "/terms",
    "/en/terms",
    *(p for s in ANSWER_SLUGS for p in (f"/answers/{s}", f"/en/answers/{s}")),  # 質問応答ページ
    "/connect",
    "/connect/start",
)
MACHINE_PATHS = ("/llms.txt", "/llms-full.txt", "/robots.txt", "/sitemap.xml")
KINDS = ("human", "machine")

# 人の来訪に数えない UA（部分一致・大文字小文字を区別しない）。ボット・クローラー・リンクプレビュー・監視・
# ヘッドレスブラウザ・HTTP ライブラリ／コマンドラインツール。
BOT_UA = re.compile(
    r"bot|crawl|spider|slurp|preview|fetcher|scraper|archiver|indexer|monitor|uptime|lighthouse|pagespeed|"
    r"headless|phantomjs|facebookexternalhit|embedly|bitlybot|whatsapp|telegram|discord|skypeuripreview|"
    r"python|httpx|aiohttp|requests|curl|wget|go-http-client|java/|okhttp|libwww|node-fetch|axios|undici|"
    r"scrapy|feed|rss|chatgpt|gpt|claude|anthropic|perplexity|cohere|bytespider|petalsearch|yandex|baidu|"
    r"semrush|ahrefs|mj12|dataforseo|censys|zgrab|masscan|nmap",
    re.IGNORECASE,
)


def jst_day(now: datetime | None = None) -> str:
    """JST の日付（YYYY-MM-DD）。naive な datetime は UTC とみなす。"""
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    return now.astimezone(JST).date().isoformat()


def is_bot(user_agent: str | None) -> bool:
    ua = (user_agent or "").strip()
    return not ua or bool(BOT_UA.search(ua))


def classify(method: str, path: str, status: int, content_type: str, user_agent: str | None) -> str | None:
    """数える対象なら 'human' / 'machine'、数えないなら None。"""
    if method != "GET" or status != 200:
        return None
    if path in MACHINE_PATHS:
        return "machine"
    if path in HUMAN_PATHS and content_type.split(";")[0].strip().lower() == "text/html" and not is_bot(user_agent):
        return "human"
    return None


class VisitCounter:
    """公開ページを配る ASGI アプリ（接続ページのアプリ）を包み、応答の状態と種類を見て集計に1を足す。

    集計の失敗で応答を止めない。保存するのは日付・パス・種類・件数だけ。"""

    def __init__(self, app, store, clock=None):
        self.app = app
        self.store = store
        self.clock = clock or (lambda: datetime.now(UTC))

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if (
            scope.get("type") != "http"
            or scope.get("method") != "GET"
            or (path not in HUMAN_PATHS and path not in MACHINE_PATHS)
        ):
            await self.app(scope, receive, send)
            return
        ua = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"user-agent"), "")

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                # 応答を返し始める前に数える（クライアントが応答を受け取った時点で集計に入っている）
                ctype = next(
                    (v.decode("latin-1") for k, v in message.get("headers", []) if k.lower() == b"content-type"), ""
                )
                kind = classify("GET", path, message["status"], ctype, ua)
                if kind:
                    try:
                        self.store.count_visit(jst_day(self.clock()), path, kind)
                    except Exception:  # 集計の失敗で配信を止めない
                        log.exception("count_visit failed")
            await send(message)

        await self.app(scope, receive, send_wrapper)
