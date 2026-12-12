"""質問応答ページ（/answers/{slug}・/en/answers/{slug}）。AI 検索・AI 回答から拾われるための「質問に直接答えるページ」。

- 文面の正本は assets/answers/{slug}.{ja,en}.md（確定済みの下書きの本文をそのまま。冒頭の下書きメモは除いてある）。
  ここでは書き換えず、限られた Markdown（見出し・段落・箇条書き・表・太字・区切り線）を HTML にするだけ。
- 「よくある質問／FAQ」の節は、LP と同じ形（section#faq の h3.fq / p.fa）で出し、FAQPage の JSON-LD は
  discovery.page_faq で表示から組み立てる（LP と同じ流儀。表示と構造化データが食い違わない）。
- ページの枠（ヘッダー・フッター・CSS・CSP）はプライバシーポリシー・利用規約と共通の privacy_page.layout()。
- sitemap（discovery.PUBLIC_PAGES）・llms.txt・llms-full.txt にも載せる。
"""

from __future__ import annotations

import html
import re
from pathlib import Path

from starlette.requests import Request
from starlette.responses import HTMLResponse
from starlette.routing import Route

from . import discovery
from .privacy_page import HEADERS, layout

ANSWERS_DIR = Path(__file__).resolve().parent / "assets" / "answers"
SLUGS = discovery.ANSWER_SLUGS  # 表示・一覧の順（sitemap と同じ）
LANGS = ("ja", "en")
FAQ_HEADINGS = ("よくある質問", "FAQ")

EXTRA_CSS = """
.answer table{width:100%;border-collapse:collapse;margin:14px 0 22px;font-size:14px;line-height:1.7}
.answer th,.answer td{border:1px solid #22304A;padding:9px 11px;text-align:left;vertical-align:top;color:#C9D3E3}
.answer th{background:#0E1626;color:#FFFFFF}
.answer .tbl{overflow-x:auto}
.answer h3.fq{font-size:16px;line-height:1.6;color:#FFFFFF;margin:22px 0 4px}
.answer p.fa{margin:0 0 10px}
.answer hr{border:0;border-top:1px solid #1A2540;margin:40px 0 18px}
.answer .byline{font-size:13px;color:#8FA0BA}
.answer .byline a{color:#8FA0BA}
"""


def path(slug: str, lang: str) -> str:
    return f"/answers/{slug}" if lang == "ja" else f"/en/answers/{slug}"


def source(slug: str, lang: str) -> str:
    return (ANSWERS_DIR / f"{slug}.{lang}.md").read_text(encoding="utf-8")


def title(slug: str, lang: str) -> str:
    """H1（Markdown の最初の行）。"""
    return source(slug, lang).split("\n", 1)[0].removeprefix("# ").strip()


def _inline(text: str) -> str:
    """太字（**…**）と URL だけを扱う。それ以外は文字のまま（エスケープ）。"""
    out = html.escape(text, quote=False)
    out = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", out)
    return re.sub(r"(https://kototoi\.dev/[A-Za-z0-9/_-]*)", r'<a href="\1">\1</a>', out)


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def to_html(md: str) -> str:
    """確定済みの本文 → HTML。語句は変えない（タグを付けるだけ）。"""
    blocks = re.split(r"\n\s*\n", md.strip())
    out: list[str] = []
    in_faq = False
    after_rule = False
    for blk in blocks:
        lines = blk.split("\n")
        first = lines[0]
        if first.startswith("## "):
            if in_faq:
                out.append("</section>")
            head = first[3:].strip()
            in_faq = head in FAQ_HEADINGS
            if in_faq:
                out.append('<section id="faq">')
            out.append(f"<h2>{_inline(head)}</h2>")
        elif first.startswith("# "):
            out.append(f"<h1>{_inline(first[2:].strip())}</h1>")
        elif first.strip() == "---":
            if in_faq:
                out.append("</section>")
                in_faq = False
            out.append("<hr>")
            after_rule = True
        elif first.startswith("|"):
            rows = [_cells(l) for l in lines if l.strip()]
            head_row, body_rows = rows[0], [r for r in rows[2:]]
            th = "".join(f"<th>{_inline(c)}</th>" for c in head_row)
            trs = "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in body_rows)
            out.append(f'<div class="tbl"><table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table></div>')
        elif first.startswith("- "):
            out.append("<ul>" + "".join(f"<li>{_inline(l[2:].strip())}</li>" for l in lines) + "</ul>")
        elif in_faq and len(lines) == 2 and re.fullmatch(r"\*\*.+\*\*", lines[0].strip()):
            q = lines[0].strip()[2:-2]
            out.append(f'<h3 class="fq">{_inline(q)}</h3>\n<p class="fa">{_inline(lines[1].strip())}</p>')
        else:
            cls = ' class="byline"' if after_rule else ""
            out.append(f"<p{cls}>" + "<br>".join(_inline(l.strip()) for l in lines) + "</p>")
    if in_faq:
        out.append("</section>")
    return "\n".join(out)


def short_answer(slug: str, lang: str) -> str:
    """meta description 用: 「短い答え」の段落の本文（ラベルを除く）。"""
    m = re.search(r"^\*\*(?:短い答え：|Short answer:)\*\*\s*(.+)$", source(slug, lang), re.MULTILINE)
    return m.group(1).strip() if m else ""


def faq(slug: str, lang: str) -> list[tuple[str, str]]:
    """表示している FAQ（質問・答え）。JSON-LD と llms-full.txt はこれを使う。"""
    return discovery.page_faq(to_html(source(slug, lang)))


def faq_json_ld(slug: str, lang: str, public_url: str) -> str:
    data = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "inLanguage": lang,
        "url": public_url + path(slug, lang),
        "mainEntity": [
            {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}}
            for q, a in faq(slug, lang)
        ],
    }
    return discovery._script(data)


TEXT = {
    "ja": {"home": "/?lang=ja", "other_lang": "en", "other_label": "English", "about": "公式ページ"},
    "en": {"home": "/en", "other_lang": "ja", "other_label": "日本語", "about": "Home"},
}


def render(slug: str, lang: str, public_url: str) -> str:
    other = "en" if lang == "ja" else "ja"
    h1 = title(slug, lang)
    desc = html.escape(short_answer(slug, lang))
    head = (
        f'\n<meta name="description" content="{desc}">\n'
        f'<link rel="canonical" href="{public_url}{path(slug, lang)}">\n'
        f'<link rel="alternate" hreflang="{lang}" href="{public_url}{path(slug, lang)}">\n'
        f"{faq_json_ld(slug, lang, public_url)}"
    )
    t = {
        **TEXT[lang],
        "title": h1,
        "other": f"{public_url}{path(slug, other)}",
        "switch": path(slug, other),
        "head": head,
        "css": EXTRA_CSS,
        # フッター: ほかの質問応答ページへのリンク（リンクの文字は各ページの H1）
        "foot_extra": tuple((path(s, lang), title(s, lang)) for s in SLUGS if s != slug),
    }
    return layout(lang, t, f'<div class="answer">{to_html(source(slug, lang))}</div>')


def build_answers_routes(public_url: str) -> list[Route]:
    pages = {path(s, lang): (render(s, lang, public_url), lang) for s in SLUGS for lang in LANGS}

    def handler(body: str, lang: str):
        async def page(request: Request) -> HTMLResponse:
            return HTMLResponse(body, headers=dict(HEADERS, **{"Content-Language": lang}))

        return page

    return [Route(p, handler(b, lang), methods=["GET"]) for p, (b, lang) in pages.items()]


def llms_section(public_url: str) -> str:
    """llms.txt の節（各ページへのリンク＋短い答え）。"""
    lines = []
    for s in SLUGS:
        lines.append(f"- [{title(s, 'en')}]({public_url}{path(s, 'en')}): {short_answer(s, 'en')}")
        lines.append(f"  - Japanese: [{title(s, 'ja')}]({public_url}{path(s, 'ja')})")
    return "\n".join(lines)


def llms_full_section(public_url: str) -> str:
    """llms-full.txt の節（各ページの本文そのまま。見出しは2段下げ、H1 の直後に公開 URL を置く）。"""
    parts = []
    for s in SLUGS:
        for lang in ("en", "ja"):
            md = source(s, lang).strip()
            md = re.sub(r"^(#{1,4}) ", lambda m: "#" * (len(m.group(1)) + 2) + " ", md, flags=re.MULTILINE)
            h1, rest = md.split("\n", 1)
            parts.append(f"{h1}\n\nPage: {public_url}{path(s, lang)}\n{rest}")
    return "\n\n".join(parts)
