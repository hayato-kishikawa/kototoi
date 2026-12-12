"""4ユーザー分のトークンを生成して config/users.json（0600, git管理外）へ書き出す。

uv run python scripts/gen_tokens.py            # 未作成なら生成
uv run python scripts/gen_tokens.py --force    # 全トークンを再発行（旧トークンは無効化）
uv run python scripts/gen_tokens.py --show     # 各参加者へ渡す接続情報を表示
"""

import argparse
from pathlib import Path

from agent_bridge.config import DEFAULT_USERS_PATH, ensure_owner_tokens, generate_users_file, load_users


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--users", type=Path, default=DEFAULT_USERS_PATH)
    p.add_argument("--force", action="store_true", help="既存トークンを破棄して再発行")
    p.add_argument("--show", action="store_true", help="ユーザーごとのトークンを表示")
    p.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    args = p.parse_args()

    created = generate_users_file(args.users, force=args.force)
    try:  # v29: 運営者の操作はすべて記録（トークンは書かない）
        import os

        from agent_bridge.config import DEFAULT_DB_PATH
        from agent_bridge.db import Store

        Store(os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH))).operator_audit(
            "gen_tokens.py", "rotate" if args.force else ("show" if args.show else "ensure")
        )
    except Exception as ex:  # DB がまだ無い初回などは記録できない（トークンの生成は続ける）
        print(f"（監査ログに記録できませんでした: {type(ex).__name__}）")
    print(("generated: " if created else "exists (use --force to rotate): ") + str(args.users))
    added = ensure_owner_tokens(args.users)
    if added:
        print("owner_token を追加発行: " + ", ".join(added))
    if args.show:
        for u in load_users(args.users):
            base = args.url.rsplit("/mcp", 1)[0]
            print(
                f"\n[{u.name}]\n  エージェント(MCP) URL: {args.url}\n  Header: Authorization: Bearer {u.token}"
                f"\n  持ち主の承認画面: {base}/owner  （ログイン用 持ち主トークン: {u.owner_token}）"
                f"\n  ※ 持ち主トークンはエージェントに渡さないこと"
            )


if __name__ == "__main__":
    main()
