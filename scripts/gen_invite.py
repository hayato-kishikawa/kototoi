"""運営者用: 新しい相手を招待する（v7: メンバー発行の招待と同じ仕組みで、発行者＝運営者）。

  uv run python scripts/gen_invite.py "パートナー"          # 引数はその相手を運営者が呼ぶ名前（ラベル）
  uv run python scripts/gen_invite.py "先輩A" --days 3

- 作るのは招待レコード（発行者・ラベル・期限・コードのハッシュ）だけ。ユーザー行も接続ペアも作らない
- 相手が招待コードを交換した瞬間に、新しいメンバー（user_id はサーバーが採番: v38 から m- ＋ ランダムな10文字。招待を作った時点で決まる）と「運営者⇔その相手」の接続だけが作られる
- 未使用の招待は1人3件まで（運営者も同じ）。不要な招待は scripts/members.py revoke-invite ID で取り消す
- v17: 招待は1本のリンク（{公開URL}/connect?c=<招待コード>）。開いて「接続する」を押すだけで接続が完了する
- 出力される一括の招待文は、メンバーが Muse で作る招待文と同じ形式（公式クライアントの render_invite_text を使う）
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

from agent_bridge.config import DEFAULT_DB_PATH, DEFAULT_USERS_PATH, ensure_owner_tokens, load_users
from agent_bridge.db import InviteError, Store
from agent_bridge.onboarding import CONNECTOR_DIR, DEFAULT_INVITE_DAYS, issue_member_invite


def deployed_public_url() -> str:
    """常駐サービスの設定（scripts/deploy/agent-bridge.env）の BRIDGE_PUBLIC_URL を既定値にする。"""
    env = ROOT / "scripts" / "deploy" / "agent-bridge.env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("BRIDGE_PUBLIC_URL="):
                return line.split("=", 1)[1].strip()
    return "http://127.0.0.1:8765"


def render_invite_text(info: dict) -> str:
    """メンバー側と同じ文面にするため、公式クライアントの関数をそのまま使う。"""
    spec = importlib.util.spec_from_file_location("abc_client", CONNECTOR_DIR / "agent_bridge_client.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.render_invite_text(info)


def main() -> int:
    p = argparse.ArgumentParser(description="Kototoi 招待の発行（運営者用）")
    p.add_argument("label", help="招待する相手を運営者が呼ぶ名前（運営者にだけ見える）")
    p.add_argument("--days", type=float, default=DEFAULT_INVITE_DAYS, help="有効期限（日）。初期値 7")
    p.add_argument(
        "--base-url",
        default=os.environ.get("BRIDGE_PUBLIC_URL") or deployed_public_url(),
        help="参加者から見た中継サーバーの URL（サーバーの --public-url と同じにする）",
    )
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--users", type=Path, default=Path(os.environ.get("BRIDGE_USERS", DEFAULT_USERS_PATH)))
    p.add_argument("--json", action="store_true", help="機械可読な JSON で出力（テスト用）")
    args = p.parse_args()

    ensure_owner_tokens(args.users)
    users = load_users(args.users)
    store = Store(args.db)
    store.sync_users(users)
    operator = next((u.name for u in users if u.role == "operator"), None)
    if not operator:
        print("エラー: users.json に運営者（role=operator）がいません", file=sys.stderr)
        return 2
    try:
        info = issue_member_invite(
            store, operator, args.label, args.base_url.rstrip("/"), created_by="operator:gen_invite", days=args.days
        )
    except InviteError as e:
        print(f"エラー: {e}", file=sys.stderr)
        return 2
    store.operator_audit(
        "gen_invite.py", "issue_invite", f"invite#{info['invite_id']}"
    )  # v29: 運営者の操作はすべて記録（呼び名・コードは書かない）
    info["invite_url"] = f"{info['base_url'].rstrip('/')}/connect?c={info['invite_code']}"
    info["paste_text"] = render_invite_text(info)
    if args.json:
        print(json.dumps(info, ensure_ascii=False))
        return 0
    print(
        f"招待を発行しました: 招待 #{info['invite_id']}「{info['label']}」（期限 {info['expires_at']}、"
        f"交換されると user_id {info['user_id_on_redeem']} として {operator} とだけ接続）\n"
    )
    print("──── 相手に送る招待文（ここから） ────")
    print(info["paste_text"])
    print("──── （ここまで） ────")
    print(
        "\n※ 本人にだけ送ってください。リンクは1回限り有効です（開いただけでは使われず、『接続する』を押した時点で使われます）。"
    )
    if info.get("inviter_fingerprint"):
        print(f"※ 相手と鍵を照合したいときは、別の経路で次の確認コードを伝えてください: {info['inviter_fingerprint']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
