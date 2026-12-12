"""運営者用: 自律調整（日程調整の自律レーン・試験中）の状況を見る。

  uv run python scripts/autonomy.py status   # 自律設定を mandate にしているメンバーの数・進行中の交渉の件数（中身は出さない）

- v93: メンバー単位の許可リスト（v43〜v92 の enable / disable / list）は廃止した。サーバーの環境変数
  BRIDGE_NEGOTIATION=1 のとき、全メンバーが交渉のツールを使える。実際に交渉できるかは、各メンバーの相手×目的の
  自律設定（既定 off。本人が set_autonomy_policy か /me で変える）と、本人が確認コードで確定したマンデートで決まる。
- 全体を止める: Fly の Secrets から BRIDGE_NEGOTIATION を外す（アプリが再起動し、交渉のツールが一覧から消える）。
- 1人／1組だけを止める（運営者の手段）: そのメンバーを無効化する（members.py disable）か、その組の接続を外す
  （connections.py deny）。交渉は接続している相手とだけ行えるので、どちらでも以後の手は拒否される。
  本人が止めたいときは、自律設定を off にすればよい（狭める変更として即時に効き、進行中の交渉も中断される）。
- 実行は監査ログに operator_command として残る（30日で消える）。
"""

from __future__ import annotations

import argparse
import os
import sys

from agent_bridge.config import DEFAULT_DB_PATH
from agent_bridge.db import Store

REMOVED = ("enable", "disable", "list")


def main() -> int:
    p = argparse.ArgumentParser(description="自律調整の状況（運営者用・試験中）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("cmd", choices=("status", *REMOVED))
    p.add_argument("user", nargs="?")
    a = p.parse_args()
    if a.cmd in REMOVED:
        print(
            f"エラー: '{a.cmd}' は v93 で廃止しました（メンバーの許可リストはありません）。"
            "BRIDGE_NEGOTIATION=1 のサーバーでは全メンバーが使えます。"
            "1人だけ止めるときは members.py disable、1組だけなら connections.py deny を使ってください",
            file=sys.stderr,
        )
        return 2
    store = Store(a.db)
    store.operator_audit("autonomy.py", a.cmd, None)
    c = store._conn
    with store._lock:
        owners = c.execute("SELECT COUNT(DISTINCT owner) FROM autonomy_policies WHERE autonomy='mandate'").fetchone()[0]
        active = c.execute(
            "SELECT COUNT(*) FROM negotiations WHERE state IN ('awaiting_owner','open','countered','tentative','needs_review')"
        ).fetchone()[0]
    flag = os.environ.get("BRIDGE_NEGOTIATION") == "1"
    print(f"BRIDGE_NEGOTIATION（このプロセスの環境）: {'1（有効）' if flag else '未設定（無効）'}")
    print(f"自律設定を mandate にしているメンバー: {owners}人（既定・相手別のどちらか1つ以上）")
    print(f"進行中の交渉: {active}件")
    return 0


if __name__ == "__main__":
    sys.exit(main())
