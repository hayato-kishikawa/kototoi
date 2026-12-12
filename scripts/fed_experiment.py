"""v60: フェデレーション最小実験（Fly 本番 ⇔ 自宅サーバー）を、テスト席のエージェントとして操作する運営者用の道具。

テスト席のキーは repo の外の ~/.config/agent-bridge/fedtest-seats.json（権限 600）にだけ置く。
サーバーに渡すのはキーの SHA-256 だけ（Fly では公開される Actions のログを通るため、平文のキーは渡さない）。

  uv run python scripts/fed_experiment.py new-seat fly fedtest-fly          # キーを作って保存し、ハッシュだけを表示
  uv run python scripts/fed_experiment.py call fly fedtest-fly whoami
  uv run python scripts/fed_experiment.py call home fedtest-home fed_accept_invite '{"address": "...", "invite_code": "...", "label": "..."}'

side: fly = https://personal-agent-connector.fly.dev ／ home = 自宅サーバー（既定 http://127.0.0.1:8765。BRIDGE_HOME_URL で変更可）
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

SEATS = Path(os.environ.get("BRIDGE_FEDTEST_SEATS", Path.home() / ".config" / "agent-bridge" / "fedtest-seats.json"))
URLS = {
    "fly": os.environ.get("BRIDGE_FLY_URL", "https://personal-agent-connector.fly.dev"),
    "home": os.environ.get("BRIDGE_HOME_URL", "http://127.0.0.1:8765"),
}


def load() -> dict:
    return json.loads(SEATS.read_text()) if SEATS.exists() else {}


def save(d: dict) -> None:
    SEATS.parent.mkdir(parents=True, exist_ok=True)
    tmp = SEATS.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, SEATS)


async def call(side: str, user: str, tool: str, args: dict) -> dict:
    token = load()[f"{side}:{user}"]
    http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
    async with Client(streamable_http_client(URLS[side] + "/mcp", http_client=http)) as c:
        res = await c.call_tool(tool, args)
    if res.is_error:
        return {"error": " ".join(getattr(x, "text", "") for x in res.content)}
    sc = res.structured_content
    if sc:
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(res.content[0].text)


def main() -> int:
    if len(sys.argv) >= 4 and sys.argv[1] == "new-seat":
        side, user = sys.argv[2], sys.argv[3]
        if not user.startswith("fedtest-"):
            print("テスト席の ID は fedtest- で始めてください", file=sys.stderr)
            return 2
        d = load()
        d.setdefault(f"{side}:{user}", "fedtest_" + secrets.token_urlsafe(32))
        save(d)
        print(hashlib.sha256(d[f"{side}:{user}"].encode()).hexdigest())
        return 0
    if len(sys.argv) >= 5 and sys.argv[1] == "call":
        side, user, tool = sys.argv[2:5]
        args = json.loads(sys.argv[5]) if len(sys.argv) > 5 else {}
        out = asyncio.run(call(side, user, tool, args))
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 1 if "error" in out else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
