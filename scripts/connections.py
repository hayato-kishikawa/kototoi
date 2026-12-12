"""運営者用: 接続を許可するペア（誰と誰が送受信できるか）の確認と変更。

  uv run python scripts/connections.py list
  uv run python scripts/connections.py allow alice senpai1     # ペアを許可（双方向）
  uv run python scripts/connections.py deny  alice senpai1     # 許可を取り消す

- v7 以降、ペアは招待の交換時に「招待した人⇔招待された人」の組だけが自動で作られる（事前登録はしない）。
  このスクリプトは運営者が個別に追加・取り消しをするためのもの
- 変更は稼働中のサーバーに即時反映される（再起動不要）。変更は監査ログに connection_allowed / connection_denied として残る
- 許可されていないペアは、送信（send_encrypted）も公開鍵の取得（get_public_key）もサーバーが拒否する
- 接続の許可に加えて、カテゴリごとの開示ポリシー（config/policies.json）も満たした場合だけ送信できる
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, load_users
from agent_bridge.db import Store


def main() -> int:
    p = argparse.ArgumentParser(description="agent-bridge 接続ペアの管理（運営者用）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=Path(os.environ.get("BRIDGE_USERS", DEFAULT_USERS_PATH)))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="許可されているペアと、許可されていないペアを表示")
    for name in ("allow", "deny"):
        s = sub.add_parser(name)
        s.add_argument("a")
        s.add_argument("b")
    a = p.parse_args()

    store = Store(a.db)
    store.operator_audit("connections.py", a.cmd, f"{a.a},{a.b}" if a.cmd in ("allow", "deny") else None)  # v29
    users = load_users(a.users)
    store.sync_users(users)
    # v7: メンバーは招待の交換時に DB に作られるので、users.json ではなく DB の有効なメンバーから列挙する
    names = sorted(u["name"] for u in store.all_users() if not u["disabled_at"])

    if a.cmd == "list":
        allowed = {(c["user_a"], c["user_b"]): c for c in store.list_connections()}
        print("許可されているペア:")
        for (x, y), c in allowed.items():
            print(f"  {x} ⇔ {y}    （{c['created_at']} / {c['created_by']}）")
        if not allowed:
            print("  （なし）")
        print("許可されていないペア:")
        rest = [(x, y) for i, x in enumerate(names) for y in names[i + 1 :] if (x, y) not in allowed]
        for x, y in rest:
            print(f"  {x} ⇔ {y}")
        if not rest:
            print("  （なし）")
        return 0

    try:
        changed = store.set_connection(a.a, a.b, a.cmd == "allow", actor="operator:connections.py")
    except ValueError as e:
        print(f"エラー: {e}", file=sys.stderr)
        return 2
    verb = "許可しました" if a.cmd == "allow" else "許可を取り消しました"
    print(
        f"{a.a} ⇔ {a.b} の接続を{verb}"
        if changed
        else f"{a.a} ⇔ {a.b} は既に{'許可されています' if a.cmd == 'allow' else '許可されていません'}（変更なし）"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
