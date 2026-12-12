# v23: Kototoi のコンテナイメージ（Fly.io への試行デプロイ用。自宅の systemd 運用とは独立）
# 実行時のデータ（DB・運営者のトークン・ポリシー）はイメージに入れず、永続ボリューム（/data）に置く。
FROM python:3.11-slim

COPY --from=ghcr.io/astral-sh/uv:0.11.25 /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# 依存だけ先に入れる（ソースを変えても依存の層を使い回せるように）
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --no-install-project

# アプリ本体（src/agent_bridge。接続ページ・配布物・ロゴなどの資産もパッケージの中）
COPY src ./src
RUN uv sync --frozen --no-dev \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin app

# 運用スクリプト（招待の発行・メンバー管理など。秘密は含まない）と、それを非 root で動かすラッパー
COPY scripts ./scripts
COPY scripts/deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY scripts/deploy/ab-admin /usr/local/bin/ab-admin

# 実行時の設定（fly.toml の [env] や fly secrets で上書きできる）
#   BRIDGE_ROOT       実行時のデータの置き場（config/・data/ をこの下に作る）
#   BRIDGE_HOST/PORT  0.0.0.0:8080 で待ち受け（Fly は PORT を渡す。internal_port と一致させる）
#   BRIDGE_PUBLIC_URL 公開 URL（例 https://<app名>.fly.dev）。OAuth の issuer・招待リンク・配布物の URL に使う
ENV BRIDGE_ROOT=/data \
    BRIDGE_HOST=0.0.0.0 \
    PORT=8080

EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
