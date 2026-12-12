"""v71: AI 検索・クローラー向けの公開情報（AIO 対策の技術分）。

- 公式ページ（/・/en）の head に入れる JSON-LD（SoftwareApplication と FAQPage）。どちらも、表示しているページの文面
  （ヒーローの定義文 p#def と、FAQ の節の h3.fq / p.fa）から組み立てるので、表示と構造化データが食い違わない。
  v75: SoftwareApplication に offers（無料: price "0"・priceCurrency "JPY"）を入れる（FAQ の「個人で使う分には無料」と同じ事実）。
- /robots.txt（クローラーを許可し、sitemap の場所を示す）・/sitemap.xml（公開ページの一覧）・/llms.txt（llms.txt の慣例:
  H1＋要約の引用＋リンク付きの節）。秘密を含まない静的な文書で、トークン不要の公開ルートとして配る。
- v76: /llms-full.txt（1ファイルで全体が分かる版: 定義・しくみ〔2レーン制・開示ポリシー〕・安全と保持期間・つなぎ方・FAQ 全文・
  CONNECTOR.md と PROTOCOL.md の要点＋各文書へのリンク）。定義文・FAQ・設定例は LP（日英）の表示から差し込むので食い違わない。
  JSON-LD の SoftwareApplication に image（/icon-512.png。ディレクトリ提出用アイコンと同一）を入れる。
- v82: SoftwareApplication に isAccessibleForFree（true）・publisher・author（どちらも Organization「Kototoi」）を入れる。
- 質問応答ページ（/answers/{slug}・/en/answers/{slug}）を sitemap に載せ、llms.txt にリンクと短い答え、llms-full.txt に本文を入れる。
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from .branding import NAME, NAME_JA
from .spec import SPEC_VERSION

JSON_LD_PLACEHOLDER = "{{JSON_LD}}"
LLMS_TXT_TEMPLATE = (Path(__file__).resolve().parent / "assets" / "llms.txt").read_text(encoding="utf-8")
LLMS_FULL_TEMPLATE = (Path(__file__).resolve().parent / "assets" / "llms-full.txt").read_text(encoding="utf-8")  # v76
# v76: JSON-LD の image・公開ルート /icon-512.png の中身（docs/assets/icon-512.png と同一。docs/ はイメージに入らないので src 側に置く）
ICON_PATH = Path(__file__).resolve().parent / "assets" / "icon-512.png"
ICON_ROUTE = "/icon-512.png"
# v82: JSON-LD の publisher / author。組織名だけ（運営者個人の実名は入れない）
PUBLISHER = {"@type": "Organization", "name": "Kototoi", "url": "https://kototoi.dev/"}
# mcptry の claim（所有者証明）で配るドメイン確認用の文字列。公開前提の検証値で、秘密ではない
MCPTRY_VERIFY_ROUTE = "/.well-known/mcptry-verify.txt"
MCPTRY_VERIFY_BODY = "mcptry-verify=I3KlsYkLXX10GkgVAd2gY7537xUfFX2u\n"

# 公開ページ（sitemap.xml に載せるもの）。日英の組は hreflang の相互リンクも付ける
# 質問応答ページ（answers_page。/answers/{slug}・/en/answers/{slug}）。並びは表示・一覧の順
ANSWER_SLUGS = ("agent-to-agent-messages", "scheduling-delegation", "what-is-shared")
PUBLIC_PAGES = (
    ("/", "/en"),
    ("/privacy", "/en/privacy"),
    ("/terms", "/en/terms"),  # v73: 利用規約
    *((f"/answers/{s}", f"/en/answers/{s}") for s in ANSWER_SLUGS),  # 質問応答ページ
)
# v74: 言語の組を持たない公開文書（仕様文書。onboarding の /connector/{name} が配信する）。hreflang は付けない
PUBLIC_DOCS = ("/connector/CONNECTOR.md", "/connector/PROTOCOL.md")

# 機能の入口（ページとして検索に出す意味がなく、招待コードなどを含む URL もある）はクロールしない。ほかは許可。
# robots.txt は前方一致なので "/connect" とは書かない（/connector/ の仕様文書まで塞いでしまう）
ROBOTS_DISALLOW = (
    "/connect?",
    "/connect/",
    "/me",
    "/owner",
    "/invite/",
    "/authorize",
    "/token",
    "/register",
    "/revoke",
    "/mcp",
    "/federation/",
)


def _text(fragment: str) -> str:
    """HTML の断片 → 表示される文字列（タグを除き、文字参照を戻し、空白を詰める）。"""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", fragment))).strip()


def page_definition(doc: str) -> str:
    """ヒーローの定義文（p#def）。"""
    m = re.search(r'<p id="def"[^>]*>(.*?)</p>', doc, re.DOTALL)
    return _text(m.group(1)) if m else ""


def page_faq(doc: str) -> list[tuple[str, str]]:
    """FAQ の節（section#faq）の質問と答え（表示順）。"""
    start = doc.find('<section id="faq"')
    if start < 0:
        return []
    sec = doc[start : doc.find("</section>", start)]
    return [
        (_text(q), _text(a))
        for q, a in re.findall(r'<h3 class="fq"[^>]*>(.*?)</h3>\s*<p class="fa"[^>]*>(.*?)</p>', sec, re.DOTALL)
    ]


def _script(data: dict) -> str:
    # <script> の中に置くので "<" はエスケープする（本文に </script> が来ても閉じない）
    body = json.dumps(data, ensure_ascii=False, indent=1).replace("<", "\\u003c")
    return f'<script type="application/ld+json">\n{body}\n</script>'


def json_ld(doc: str, public_url: str) -> str:
    lang = (re.search(r'<html lang="([^"]+)"', doc) or [None, "ja"])[1]
    url = f"{public_url}/en" if lang == "en" else f"{public_url}/"
    app = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": NAME,
        "description": page_definition(doc),
        "applicationCategory": "CommunicationApplication",
        "operatingSystem": "Web",
        "url": url,
        "inLanguage": lang,
        # v75: 無料（FAQ「個人で使う分には無料です」/ "It's free for personal use." と同じ事実）。日英で共通
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "JPY"},
        "image": f"{public_url}{ICON_ROUTE}",  # v76: 512×512 の PNG アイコン（日英で共通）
        # v82: 無料で使える・発行者と作者（どちらも組織 Kototoi。運営者個人の名前は入れない）。日英で共通
        "isAccessibleForFree": True,
        "publisher": PUBLISHER,
        "author": PUBLISHER,
    }
    if lang == "ja" and NAME_JA != NAME:  # v72: 同じ表記なら別名は付けない
        app = {**app, "alternateName": NAME_JA}  # 英語版には日本語を入れない（[v32] の残存検査）
    faq = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "inLanguage": lang,
        "mainEntity": [
            {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}} for q, a in page_faq(doc)
        ],
    }
    return _script(app) + "\n" + _script(faq)


def fill_json_ld(doc: str, public_url: str) -> str:
    return doc.replace(JSON_LD_PLACEHOLDER, json_ld(doc, public_url), 1)


def robots_txt(public_url: str) -> str:
    lines = ["User-agent: *", "Allow: /"] + [f"Disallow: {p}" for p in ROBOTS_DISALLOW]
    lines += ["", f"Sitemap: {public_url}/sitemap.xml", ""]
    return "\n".join(lines)


def sitemap_xml(public_url: str) -> str:
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">',
    ]
    for ja, en in PUBLIC_PAGES:
        alts = (
            f'<xhtml:link rel="alternate" hreflang="ja" href="{html.escape(public_url + ja)}"/>'
            f'<xhtml:link rel="alternate" hreflang="en" href="{html.escape(public_url + en)}"/>'
        )
        for path in (ja, en):
            out.append(f"<url><loc>{html.escape(public_url + path)}</loc>{alts}</url>")
    for path in PUBLIC_DOCS:
        out.append(f"<url><loc>{html.escape(public_url + path)}</loc></url>")
    out.append("</urlset>")
    return "\n".join(out) + "\n"


def llms_txt(public_url: str, definition_en: str, definition_ja: str) -> str:
    return (
        LLMS_TXT_TEMPLATE.replace("{{PUBLIC_URL}}", public_url)
        .replace(" ({{SERVICE_NAME_JA}})", "" if NAME_JA == NAME else " ({{SERVICE_NAME_JA}})")
        .replace("{{SERVICE_NAME}}", NAME)
        .replace("{{SERVICE_NAME_JA}}", NAME_JA)
        .replace("{{SPEC_VERSION}}", SPEC_VERSION)
        .replace("{{DEFINITION_EN}}", definition_en)
        .replace("{{DEFINITION_JA}}", definition_ja)
        .replace("{{ANSWERS}}", answers_page.llms_section(public_url))
    )


def page_setup_example(doc: str) -> str:
    """接続の節の設定例（pre＞code。利用者がコピーして自分のAIに送る文）。"""
    start = doc.find('<section id="connect"')
    m = re.search(r"<pre[^>]*><code>(.*?)</code></pre>", doc[start:] if start >= 0 else "", re.DOTALL)
    return html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip() if m else ""


def _faq_md(doc: str) -> str:
    return "\n\n".join(f"### {q}\n\n{a}" for q, a in page_faq(doc))


def llms_full_txt(public_url: str, landing_en: str, landing_ja: str) -> str:
    """v76: /llms-full.txt。landing_en / landing_ja は配信している LP（置換済み）。"""
    return (
        LLMS_FULL_TEMPLATE.replace("{{ANSWERS_FULL}}", answers_page.llms_full_section(public_url))
        .replace("{{FAQ_EN}}", _faq_md(landing_en))
        .replace("{{FAQ_JA}}", _faq_md(landing_ja))
        .replace("{{SETUP_EN}}", page_setup_example(landing_en))
        .replace("{{SETUP_JA}}", page_setup_example(landing_ja))
        .replace("{{DEFINITION_EN}}", page_definition(landing_en))
        .replace("{{DEFINITION_JA}}", page_definition(landing_ja))
        .replace("{{PUBLIC_URL}}", public_url)
        .replace("{{SERVICE_NAME}}", NAME)
        .replace("{{SPEC_VERSION}}", SPEC_VERSION)
    )


from . import answers_page  # 質問応答ページ（answers_page が discovery を使うので後で読み込む）
