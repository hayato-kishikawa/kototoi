"""運営者用: メンバーと招待の確認・無効化（v7）。

  uv run python scripts/members.py list                 # メンバー一覧（誰の招待で加わったか・接続相手・状態）
  uv run python scripts/members.py invites              # 全員の招待の発行状況（open/pending/used/expired/revoked・発行者・ラベル）
  uv run python scripts/members.py delete-invite 12 --confirm 12   # v34: 招待の行を消す（検証用の後片付け）
  uv run python scripts/members.py delete-client <client_id>       # v34: OAuth クライアントを消す（検証用の後片付け）
  uv run python scripts/members.py disable m-7hq3kz9wfa        # メンバーを無効化（トークン失効・接続ペア削除・その人の未使用招待を失効）
  uv run python scripts/members.py revoke-invite 12     # 未使用の招待を取り消す
  uv run python scripts/members.py delete m0003 --confirm m0003   # v27: 完全削除（取り消せない。確認のため同じ ID を2回書く）
  （コンテナでは ab-admin members.py delete m0003 --confirm m0003）

接続ペアの個別の追加・取り消しは scripts/connections.py allow|deny を使う。変更はすべて監査ログに残る。
ラベル（発行者がその相手を呼ぶ名前）は運営者にも見える。招待コードの平文はどこにも保存されていない。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, load_users
from agent_bridge.db import Store


def main() -> int:
    p = argparse.ArgumentParser(description="Kototoi メンバーと招待の管理（運営者用）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=Path(os.environ.get("BRIDGE_USERS", DEFAULT_USERS_PATH)))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("invites")
    s = sub.add_parser("disable")
    s.add_argument("user")
    s = sub.add_parser("revoke-invite")
    s.add_argument("invite_id", type=int)
    s = sub.add_parser("delete-invite", help="v34: 招待の行を消す（検証で作った招待の後片付け。取り消せない）")
    s.add_argument("invite_id", type=int)
    s.add_argument(
        "--confirm", required=True, type=int, metavar="INVITE_ID", help="確認のため、同じ招待番号をもう一度書く"
    )
    s = sub.add_parser(
        "delete-client", help="v34: 登録された OAuth クライアントを消す（検証で作ったクライアントの後片付け）"
    )
    s.add_argument("client_id")
    s = sub.add_parser("delete", help="メンバーを完全に削除する（取り消せない）")
    s.add_argument("user", help="削除するメンバーの user_id")
    s.add_argument("--confirm", required=True, metavar="USER_ID", help="確認のため、同じ user_id をもう一度書く")
    a = p.parse_args()

    config_users = load_users(a.users)
    store = Store(a.db)
    store.sync_users(config_users)
    store.operator_audit(
        "members.py", a.cmd, getattr(a, "user", None) or getattr(a, "invite_id", None) or getattr(a, "client_id", None)
    )  # v29: 運営者の操作はすべて記録
    actor = "operator:members.py"

    if a.cmd == "list":
        labels = {}
        for inv in store.list_member_invites():
            if inv["new_user"]:
                labels[inv["new_user"]] = (inv["inviter"], inv["label"])
        print(f"{'user_id':10} {'表示名':14} {'状態':6} {'招待した人':10} {'その人の呼び名':14} 接続相手")
        for u in store.all_users():
            inviter, label = labels.get(u["name"], (u["invited_by"] or "-", "-"))
            state = "無効" if u["disabled_at"] else ("運営者" if u["role"] == "operator" else "有効")
            peers = ", ".join(sorted(store.connected_peers(u["name"]))) or "-"
            print(f"{u['name']:10} {u['display_name'][:14]:14} {state:6} {inviter:10} {label[:14]:14} {peers}")
        return 0
    if a.cmd == "invites":
        rows = store.list_member_invites()
        if not rows:
            print("（招待はありません）")
        for r in rows:
            extra = (
                f" → {r['new_user']}"
                if r["new_user"]
                else (f"（保留: {r['pending_until']} まで。トークンの発行待ち）" if r["pending_until"] else "")
            )
            print(
                f"#{r['invite_id']:<4} {r['status']:8} 発行者 {r['inviter']:8} 呼び名「{r['label']}」 "
                f"作成 {r['created_at']} 期限 {r['expires_at']}{extra}"
            )
        return 0
    if a.cmd == "disable":
        try:
            res = store.disable_user(a.user, actor)
        except ValueError as e:
            print(f"エラー: {e}", file=sys.stderr)
            return 2
        if not res["changed"]:
            print(f"{a.user} は既に無効です（変更なし）")
        else:
            print(
                f"{a.user} を無効化しました（トークン {res['tokens_revoked']} 件失効・接続ペア {res['pairs_removed']} 件削除・"
                f"未使用の招待 {res['invites_revoked']} 件失効）"
            )
        return 0
    if a.cmd == "delete":
        if a.confirm != a.user:
            print(
                f"エラー: --confirm の値が対象（{a.user}）と一致しません。完全削除は取り消せないため、同じ user_id をもう一度書いてください",
                file=sys.stderr,
            )
            return 2
        if a.user in {u.name for u in config_users}:
            print(
                "エラー: 設定ファイル（config/users.json）で定義されたユーザーは削除できません（起動時に作り直されるため）",
                file=sys.stderr,
            )
            return 2
        try:
            store.delete_member(a.user, actor)
        except ValueError as e:
            print(f"エラー: {e}", file=sys.stderr)
            return 2
        left = {k: v for k, v in store.member_residue(a.user).items() if v}
        if left:
            print(f"エラー: 削除後も残っている記録があります: {left}", file=sys.stderr)
            return 3
        print(
            f"{a.user} を完全に削除しました（メンバー記録・公開鍵・開示ポリシー・接続・配送待ち・キー・招待。監査ログには削除した事実だけが残り、30日で消えます）"
        )
        return 0
    if a.cmd == "delete-invite":
        if a.confirm != a.invite_id:
            print("エラー: --confirm の値が対象の招待番号と一致しません", file=sys.stderr)
            return 2
        ok = store.delete_member_invite(a.invite_id, actor)
        print(f"招待 #{a.invite_id} の行を消しました" if ok else f"招待 #{a.invite_id} はありません")
        return 0 if ok else 2
    if a.cmd == "delete-client":
        ok = store.oauth_delete_client(a.client_id, actor)
        print("OAuth クライアントを消しました" if ok else "その OAuth クライアントはありません")
        return 0 if ok else 2
    if a.cmd == "revoke-invite":
        ok = store.revoke_member_invite(a.invite_id, actor)
        print(
            f"招待 #{a.invite_id} を取り消しました"
            if ok
            else f"招待 #{a.invite_id} は取り消せません（存在しない・使用済み・取り消し済み）"
        )
        return 0 if ok else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
