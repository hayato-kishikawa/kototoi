"""v4: 公開経路（Tailscale Funnel）越しの送信元 IP の扱い。

サーバーは 127.0.0.1 でのみ待ち受け、外部からの接続は全てローカルの tailscaled（Funnel）経由で届く。
そのため接続元はいつも 127.0.0.1 に見える。ループバックからの接続に限り X-Forwarded-For の先頭を
本当の送信元として扱う（総当たり対策・監査ログ用）。ループバック以外からの X-Forwarded-For は信用しない。

v23: リバースプロキシ（Fly.io など）の後ろで動かすときは、環境変数 BRIDGE_CLIENT_IP_HEADER に、プロキシが必ず
上書きする送信元ヘッダー名（Fly.io なら Fly-Client-IP）を設定する。設定したときだけ、そのヘッダーを送信元として使う
（プロキシを通らずに直接届く経路が無い構成でだけ設定すること。既定は未設定で、従来どおり）。
"""

from __future__ import annotations

import ipaddress
import os

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _trusted_header_ip(headers) -> str | None:
    name = os.environ.get("BRIDGE_CLIENT_IP_HEADER", "").strip()
    if not name or headers is None:
        return None
    value = (headers.get(name) or headers.get(name.lower()) or "").split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def client_ip_from(peer: str | None, headers) -> str:
    trusted = _trusted_header_ip(headers)
    if trusted:
        return trusted
    peer = peer or "unknown"
    if peer in LOOPBACK and headers is not None:
        xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
    return peer


def request_ip(request) -> str:
    return client_ip_from(request.client.host if request.client else None, request.headers)


def is_same_origin(request) -> bool:
    """v19: フォーム POST の送信元検査（CSRF 対策）。接続ページ・記録ページで共通。

    - ブラウザが Sec-Fetch-Site を付けていて same-origin 以外（cross-site / same-site / none）なら拒否
    - Origin が自分のホストなら許可。別のホストなら拒否
    - Origin: null は、Sec-Fetch-Site: same-origin のときだけ許可（Referrer-Policy: no-referrer のページから
      フォームを送ると、ブラウザは同じオリジンでも Origin を null にするため。v12〜v18 ではこれで実ブラウザからの
      送信がすべて 403 になっていた）
    - Origin も Sec-Fetch-Site も無い（ブラウザ以外のクライアント）は従来どおり許可
    """
    from urllib.parse import urlparse

    origin = request.headers.get("origin")
    site = request.headers.get("sec-fetch-site")
    if site is not None and site != "same-origin":
        return False
    if origin is None:
        return True
    if origin == "null":
        return site == "same-origin"
    return urlparse(origin).netloc == request.headers.get("host")
