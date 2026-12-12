"""運営者用: 既存メンバーに接続コード（abc2.…）を1つ発行する。

  uv run python scripts/issue_connect_code.py m0003
  uv run python scripts/issue_connect_code.py m0003 --db /data/data/bridge.db --users /data/config/users.json --base-url https://kototoi.dev

- OAuth で接続したメンバーは、自分のメンバーキー（abr_…）を目にする機会がないため、
  管理画面（/me）に入るための接続コードを運営者が発行できるようにする。
- やることは Web の完了画面・管理画面の発行とまったく同じ部品の組み合わせ:
  追加のメンバートークンを発行（既存のトークンは失効させない）し、そのトークンを
  接続コードのクレームで封をして保存する。コードは1回限り・30分有効。
- コード自体が資格情報なので、出力先（ログ等）の扱いには注意すること。
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from agent_bridge.config import (
    DEFAULT_DB_PATH,
    DEFAULT_USERS_PATH,
    ensure_owner_tokens,
    hash_token,
    load_users,
    new_token,
)
from agent_bridge.connect import claim_id, make_connect_code, seal_token
from agent_bridge.db import Store


def deployed_public_url() -> str:
    env = ROOT / "scripts" / "deploy" / "agent-bridge.env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("BRIDGE_PUBLIC_URL="):
                return line.split("=", 1)[1].strip()
    return "http://127.0.0.1:8765"


def main() -> int:
    p = argparse.ArgumentParser(description="Kototoi 接続コードの発行（運営者用）")
    p.add_argument(
        "user", help="接続コードを発行するメンバーの user_id（例: m-7hq3kz9wfa。v37 までのメンバーは m0003 の形）"
    )
    p.add_argument(
        "--base-url",
        default=os.environ.get("BRIDGE_PUBLIC_URL") or deployed_public_url(),
        help="参加者から見た中継サーバーの URL",
    )
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=Path(os.environ.get("BRIDGE_USERS", DEFAULT_USERS_PATH)))
    args = p.parse_args()

    ensure_owner_tokens(args.users)
    load_users(args.users)
    store = Store(args.db)

    token = new_token()
    if not store.issue_member_token(args.user, hash_token(token), "operator_connect_code"):
        print(f"エラー: メンバー {args.user} が見つかりません（存在しないか、無効化されています）", file=sys.stderr)
        return 1
    claim = secrets.token_bytes(32)
    store.issue_connect_claim(args.user, claim_id(claim), seal_token(claim, token))
    code = make_connect_code(args.base_url, args.user, claim)

    print("================== 接続コード（ここから） ==================")
    print(code)
    print("================== 接続コード（ここまで） ==================")
    print()
    print(f"対象メンバー: {args.user}")
    print("このコードは1回限り・30分有効です。管理画面（/me）や同意画面の")
    print("「接続ページで接続済みの方」の欄に入れてください。")
    print("コードが資格情報そのものなので、使い終わったらこのログは削除してください。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
