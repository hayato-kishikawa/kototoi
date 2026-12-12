# 公式ページのフォント（v26・v30 で更新）

公式ページ（`/`）が使うフォントを、サーバーから自前で配信するためのファイルです（訪問者を Google Fonts に送らないため）。

- v30 のデザインに合わせた書体: Dela Gothic One（見出し）、Noto Sans JP（本文）、IBM Plex Mono（等幅）
- 取得元: `https://fonts.googleapis.com/css2?family=Dela+Gothic+One&family=Noto+Sans+JP:wght@400;500;700;900&family=IBM+Plex+Mono:wght@400;500&display=swap`（2026-12-08 取得）が返した CSS と、そこから参照される woff2（unicode-range ごとに分割されたもの）
- `fonts.css`: 上の CSS の `@font-face` をそのまま使い、`url(...)` だけを `/fonts/<ファイル名>` に置き換えたもの
- `delagothicone-*.woff2`（123個）・`notosansjp-*.woff2`（124個）・`ibmplexmono-*.woff2`（12個）: フォント本体
- ライセンス: SIL Open Font License 1.1 — `OFL-DelaGothicOne.txt`・`OFL-NotoSansJP.txt`・`OFL-IBMPlexMono.txt`（google/fonts リポジトリの `ofl/<family>/OFL.txt`）
- 配信: サーバーの `/fonts/<ファイル名>`（このフォルダの woff2・css・txt だけを名前で照合して返す）
- 更新するとき: 上の取得元を現行のブラウザの User-Agent で取り直し、同じ手順で置き換える
