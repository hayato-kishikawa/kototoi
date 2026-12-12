"""運営者用: 招待リクエスト（公式ページの /request から届いたもの）の一覧と削除（v31）。

  uv run python scripts/invite_requests.py list                     # 一覧（番号・受付日時・呼び名・知人・ひとこと）
  uv run python scripts/invite_requests.py delete 12                # 1件削除（対応が済んだら消す）
  uv run python scripts/invite_requests.py delete-all --yes         # すべて削除
  （コンテナでは ab-admin invite_requests.py list）

- リクエストには連絡先も送信元 IP も無い。招待は、書かれた知人を通じて届ける運用（運営者から返信はしない）。
- 保存は30日で自動的に消える（サーバーの定期削除）。対応が済んだものは早めに消してよい。
- このコマンドの実行は監査ログ（operator_command）に残る（リクエストの内容は書かない）。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH
from agent_bridge.db import Store


def main() -> int:
    p = argparse.ArgumentParser(description="Kototoi 招待リクエストの一覧と削除（運営者用）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument(
        "--users", type=Path, default=Path(os.environ.get("BRIDGE_USERS", DEFAULT_USERS_PATH))
    )  # 他の運営者コマンドとそろえるため（使わない）
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("delete")
    s.add_argument("request_id", type=int)
    s = sub.add_parser("delete-all")
    s.add_argument("--yes", action="store_true", help="確認のため必須")
    a = p.parse_args()

    store = Store(a.db)
    store.operator_audit("invite_requests.py", a.cmd, getattr(a, "request_id", None))
    if a.cmd == "list":
        rows = store.list_invite_requests()
        if not rows:
            print("（招待リクエストはありません）")
        for r in rows:
            note = (r["note"] or "").replace("\n", " ")
            print(
                f"#{r['id']:<4} {r['created_at']}  呼び名「{r['display_name']}」  知人「{r['acquaintance']}」"
                + (f"  ひとこと: {note}" if note else "")
            )
        return 0
    if a.cmd == "delete":
        ok = store.delete_invite_request(a.request_id)
        print(f"リクエスト #{a.request_id} を削除しました" if ok else f"リクエスト #{a.request_id} はありません")
        return 0 if ok else 2
    if a.cmd == "delete-all":
        if not a.yes:
            print("すべて削除するには --yes を付けてください", file=sys.stderr)
            return 2
        print(f"招待リクエストを {store.delete_all_invite_requests()} 件削除しました")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
