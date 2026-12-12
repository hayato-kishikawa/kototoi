"""v7 移行用の一回限りのクリーンアップ（何度実行しても同じ結果になる）。

  systemctl --user stop agent-bridge
  uv run python scripts/cleanup_v7.py --yes
  systemctl --user start agent-bridge

1. 未接続のシードユーザー（既定: alice / senpai1 / senpai2）を削除する
   - 鍵・招待で発行したトークン・送受信メッセージが1件でもあれば中止する（安全確認）
   - users.json からも削除する（残すとサーバー起動時に再登録されるため）
   - そのユーザー宛ての旧方式の招待（invites 表。全て失効・未使用であること）も削除する
2. v6 が事前に作った星型の接続ペア（created_by=default:star）を削除する
3. 実施内容を監査ログに記録する（件数と user_id のみ）
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, _write_private
from agent_bridge.db import Store


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=DEFAULT_USERS_PATH)
    p.add_argument("--remove", nargs="*", default=["alice", "senpai1", "senpai2"])
    p.add_argument("--yes", action="store_true")
    a = p.parse_args()
    store = Store(a.db)
    store.operator_audit("cleanup_v7.py", "cleanup" if a.yes else "dry_run", ",".join(a.remove))  # v29
    con = store._conn
    report = {"users_removed": [], "legacy_invites_removed": 0, "star_pairs_removed": 0}
    for u in a.remove:
        if not con.execute("SELECT 1 FROM users WHERE name=?", (u,)).fetchone():
            continue
        checks = {
            "鍵": con.execute("SELECT COUNT(*) FROM user_keys WHERE user=?", (u,)).fetchone()[0],
            "トークン": con.execute("SELECT COUNT(*) FROM agent_tokens WHERE user=?", (u,)).fetchone()[0],
            "メッセージ": con.execute(
                "SELECT COUNT(*) FROM e2e_messages WHERE sender=? OR recipient=?", (u, u)
            ).fetchone()[0],
            "有効な旧招待": con.execute(
                "SELECT COUNT(*) FROM invites WHERE user=? AND (used_at IS NOT NULL OR revoked_at IS NULL)", (u,)
            ).fetchone()[0],
            "発行した招待": con.execute("SELECT COUNT(*) FROM member_invites WHERE inviter=?", (u,)).fetchone()[0],
        }
        if any(checks.values()):
            print(f"中止: {u} には {checks} があるため削除しません", file=sys.stderr)
            return 2
        report["users_removed"].append(u)
    star = con.execute("SELECT COUNT(*) FROM connections WHERE created_by='default:star'").fetchone()[0]
    print(f"削除予定: ユーザー {report['users_removed']} / 星型の事前ペア {star} 組")
    if not a.yes:
        print("実行するには --yes を付けてください")
        return 1
    with store._lock:
        con.execute("BEGIN IMMEDIATE")
        try:
            report["star_pairs_removed"] = con.execute(
                "DELETE FROM connections WHERE created_by='default:star'"
            ).rowcount
            for u in report["users_removed"]:
                con.execute("DELETE FROM connections WHERE user_a=? OR user_b=?", (u, u))
                report["legacy_invites_removed"] += con.execute("DELETE FROM invites WHERE user=?", (u,)).rowcount
                con.execute("DELETE FROM owner_sessions WHERE user=?", (u,))
                con.execute("DELETE FROM users WHERE name=?", (u,))
            store._audit_locked("operator:cleanup_v7", "v7_cleanup", None, **report)
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
    data = json.loads(a.users.read_text(encoding="utf-8"))
    before = len(data["users"])
    data["users"] = [x for x in data["users"] if x["name"] not in set(a.remove)]
    if len(data["users"]) != before:
        _write_private(a.users, data)
    print(f"完了: {report}（users.json から {before - len(data['users'])} 件削除）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
