"""v4 以前の DB（平文のテストデータを含む）を破棄し、v5（E2E 暗号化）の空の DB を作る。

  systemctl --user stop agent-bridge
  uv run python scripts/reset_db.py --yes
  systemctl --user start agent-bridge

- 旧 DB ファイル（本体・-wal・-shm）は削除する（平文が含まれるため保管しない）
- 旧監査ログは引き継がない。新しい DB の監査ログ先頭に「db_reset」イベントとして、旧 DB の表ごとの件数だけを記録する
  （本文・宛先などの中身は記録しない）
- 招待コード・招待で発行したトークン・持ち主セッションも消えるので、参加者への招待は発行し直す
- users.json（設定ファイル）のトークンは変わらない
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, load_users
from agent_bridge.db import Store


def service_active() -> bool:
    try:
        r = subprocess.run(
            ["systemctl", "--user", "is-active", "agent-bridge"], capture_output=True, text=True, timeout=5
        )
        return r.stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=DEFAULT_USERS_PATH)
    p.add_argument("--yes", action="store_true", help="確認なしで実行")
    p.add_argument("--ignore-service", action="store_true", help="常駐サービスの稼働確認をしない（テスト用）")
    a = p.parse_args()
    db = Path(a.db)
    if not a.ignore_service and service_active():
        print(
            "エラー: agent-bridge サービスが稼働中です。先に systemctl --user stop agent-bridge を実行してください",
            file=sys.stderr,
        )
        return 2
    counts, old_version = {}, "none"
    if db.exists():
        con = sqlite3.connect(db)
        tables = [
            r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        ]
        for t in tables:
            counts[t] = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
        old_version = "v1-v4 (plaintext)" if {"messages", "drafts"} & set(tables) else "v5"
        con.close()
    if not a.yes:
        print(f"{db} を破棄して作り直します（旧: {old_version}, {counts}）。続けるには --yes を付けてください")
        return 1
    for suffix in ("", "-wal", "-shm"):
        f = Path(str(db) + suffix)
        if f.exists():
            f.unlink()
    store = Store(db)
    store.sync_users(load_users(a.users))
    store.operator_audit("reset_db.py", "reset")  # v29
    store.audit(
        "operator",
        "db_reset",
        None,
        reason="v5 E2E migration: plaintext test data discarded",
        old_schema=old_version,
        old_table_counts=counts,
    )
    print(f"リセット完了: {db}（旧 {old_version} の件数のみ監査ログに記録: {counts}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
