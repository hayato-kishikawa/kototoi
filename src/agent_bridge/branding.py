"""v19: 名前・タグライン・ブランドカラー・ロゴを1か所にまとめる（表示名の差し替えはここだけで済むように）。
v24: サービス名を Personal Agent Connector（パーソナルエージェントコネクター）に決定。
v72: サービス名を Kototoi（公開 URL https://kototoi.dev）に変更。日本語の画面でも同じ表記を使う。

ロゴは名前に依存しない図形（2つの点＝エージェントを、弧＝橋で結ぶ）。単色で成立し、色は currentColor で
ライト／ダーク（prefers-color-scheme）を切り替える。正本は src/agent_bridge/assets/logo.svg（docs/assets/logo.svg は
README 用の同一コピー。セルフテストで一致を検査する）。
"""

from __future__ import annotations

from pathlib import Path

NAME = "Kototoi"  # 英語の表示名（MCP のサーバー名・OAuth のリソース名など）
NAME_JA = "Kototoi"  # 日本語の画面で使う名称（v72: 英語と同じ表記）
# 「英語名（日本語名）」と併記する箇所用。2つが同じなら1つだけ（「Kototoi（Kototoi）」にしない）
NAME_BOTH = NAME if NAME_JA == NAME else f"{NAME}（{NAME_JA}）"
TAGLINE_EN = "Connect personal agents, with consent"
TAGLINE_JA = "パーソナルエージェント同士を、同意つきでつなぐ"

BRAND = "#2b6e6a"  # 落ち着いた深いティール（ロゴと共通）
BRAND_DARK = "#7cc4bc"  # ダークモード用（同じ色相を明るく）

LOGO_PATH = Path(__file__).resolve().parent / "assets" / "logo.svg"
LOGO_SVG = LOGO_PATH.read_text(encoding="utf-8")


def logo_inline(size: int = 40) -> str:
    """ページに埋め込む SVG（外部読み込みなし。CSP の default-src 'none' のままで表示できる）。"""
    return LOGO_SVG.replace('width="64" height="64"', f'width="{size}" height="{size}" aria-hidden="true"', 1).replace(
        ' role="img" aria-label="logo"', "", 1
    )
