"""運営者用（v60）: フェデレーション最小実験の操作と確認。出力はメタデータだけ（本文・トークン・シークレットは出さない）。

  uv run python scripts/federation.py status                      # 有効か・ドメイン・許可リスト・件数（本文を保持している行の数を含む）
  uv run python scripts/federation.py audit [--limit 50]          # 連邦の監査イベント（メタデータのみ）
  uv run python scripts/federation.py contacts                    # 住所と連邦ペアの一覧
  uv run python scripts/federation.py create-test-member fedtest-xxx --display 表示名 --token-sha256 <HASH> --handle xxx
        # テスト席を作る（ID は fedtest- で始まるものだけ）。キーはハッシュで渡す（平文のキーはこのコマンドもログも見ない）
  uv run python scripts/federation.py set-address USER HANDLE     # 住所を決める（運営者）
  uv run python scripts/federation.py remove-address USER         # 住所を外す（宛先不明の確認などに使う）
  uv run python scripts/federation.py delete-test-member fedtest-xxx   # テスト席と、その連邦の記録をすべて消す

連邦機能の設定（BRIDGE_FEDERATION=1・BRIDGE_FED_SECRET・BRIDGE_FED_PEERS）が揃っていないと status 以外は動かない。
実行は監査ログに operator_command として残る（30日で消える）。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

from agent_bridge import federation as fedm
from agent_bridge.config import DEFAULT_DB_PATH
from agent_bridge.db import Store

TEST_PREFIX = "fedtest-"
FED_EVENTS = ("fed_", "operator_command")


def main() -> int:
    p = argparse.ArgumentParser(description="フェデレーション最小実験（運営者用）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    p.add_argument("--public-url", default=os.environ.get("BRIDGE_PUBLIC_URL", ""))
    p.add_argument(
        "--domain", default=os.environ.get("BRIDGE_FED_DOMAIN", ""), help="自分のドメイン（既定は公開 URL のホスト名）"
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    s = sub.add_parser("audit")
    s.add_argument("--limit", type=int, default=50)
    sub.add_parser("contacts")
    s = sub.add_parser("create-test-member")
    s.add_argument("user")
    s.add_argument("--display", required=True)
    s.add_argument("--token-sha256", required=True)
    s.add_argument("--handle", required=True)
    s = sub.add_parser("set-address")
    s.add_argument("user")
    s.add_argument("handle")
    s = sub.add_parser("remove-address")
    s.add_argument("user")
    s = sub.add_parser("delete-test-member")
    s.add_argument("user")
    a = p.parse_args()

    store = Store(a.db)
    store.operator_audit("federation.py", a.cmd, getattr(a, "user", None))
    cfg = fedm.load_config(a.public_url)
    env_state = "enabled" if cfg is not None else "disabled"
    if cfg is None:
        # この実行環境に連邦の設定が見えない（無効のサーバー、または Fly の machine exec のように Secrets が渡らない場合）。
        # DB の連邦テーブルが既にある（サーバーが有効で起動したことがある）ときだけ、ネットワークを使わない操作を続ける
        with store._lock:
            has_tables = store._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fed_addresses'"
            ).fetchone()
        domain = (a.domain or fedm.urlparse(a.public_url).hostname or "").lower()
        if not has_tables or not domain:
            print(
                json.dumps(
                    {
                        "federation": "disabled（BRIDGE_FEDERATION=1・BRIDGE_FED_SECRET・BRIDGE_FED_PEERS が揃っていない）",
                        "fed_tables": bool(has_tables),
                    },
                    ensure_ascii=False,
                )
            )
            return 0 if a.cmd == "status" else 2
        cfg = fedm.FedConfig(domain=domain, peers={}, secret=b"")  # 送受信はしない（DB の操作と集計だけ）
    fed = fedm.Federation(store, None, cfg)  # 運営者の操作では開示ポリシーを使わない（送信はしない）

    if a.cmd == "status":
        st = fed.status()
        if env_state != "enabled":
            st["peers"] = "（この実行環境からは見えない）"
        print(json.dumps({"federation_env": env_state, "fed_tables": True, **st}, ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "audit":
        rows = [
            e
            for e in store.audit_events()
            if e["event"].startswith(FED_EVENTS)
            and (e["event"] != "operator_command" or "federation.py" in (e.get("actor") or ""))
        ]
        for e in rows[-a.limit :]:
            print(
                json.dumps({k: e.get(k) for k in ("ts", "actor", "event", "message_id", "detail")}, ensure_ascii=False)
            )
        return 0
    if a.cmd == "contacts":
        with store._lock:
            addrs = [dict(r) for r in store._conn.execute("SELECT user, handle FROM fed_addresses ORDER BY user")]
            pairs = [
                dict(r)
                for r in store._conn.execute(
                    "SELECT user, remote, created_via, created_at FROM fed_contacts ORDER BY user"
                )
            ]
        print(
            json.dumps(
                {"addresses": [f"{r['handle']}@{cfg.domain} ({r['user']})" for r in addrs], "pairs": pairs},
                ensure_ascii=False,
                indent=1,
            )
        )
        return 0
    if a.cmd == "create-test-member":
        if not a.user.startswith(TEST_PREFIX) or not re.fullmatch(r"[a-z0-9_-]{9,30}", a.user):
            print(
                f"エラー: テスト席の ID は {TEST_PREFIX} で始まる英小文字・数字・-・_ だけにしてください",
                file=sys.stderr,
            )
            return 2
        if not re.fullmatch(r"[0-9a-f]{64}", a.token_sha256):
            print("エラー: --token-sha256 は 64 桁の16進（キーの SHA-256）にしてください", file=sys.stderr)
            return 2
        if store.user_exists(a.user):
            print(f"{a.user} はすでにいます（作り直す場合は delete-test-member で消してから）")
        else:
            res, reason = store.create_self_member(a.user, a.display, a.token_sha256, None)
            if res is None:
                print(f"エラー: 作成できませんでした（{reason}）", file=sys.stderr)
                return 2
        try:
            addr = fed.set_address(a.user, a.handle, "operator:federation.py")
        except fedm.FedError as ex:
            print(f"エラー: {ex}", file=sys.stderr)
            return 2
        print(json.dumps({"user": a.user, "address": addr}, ensure_ascii=False))
        return 0
    if a.cmd == "set-address":
        try:
            print(fed.set_address(a.user, a.handle, "operator:federation.py"))
        except fedm.FedError as ex:
            print(f"エラー: {ex}", file=sys.stderr)
            return 2
        return 0
    if a.cmd == "remove-address":
        print("removed" if fed.remove_address(a.user, "operator:federation.py") else "no address")
        return 0
    if a.cmd == "delete-test-member":
        if not a.user.startswith(TEST_PREFIX):
            print(f"エラー: 消せるのは {TEST_PREFIX} で始まるテスト席だけです", file=sys.stderr)
            return 2
        with store._lock:
            c = store._conn
            for sql in (
                "DELETE FROM fed_inbox WHERE recipient=?",
                "DELETE FROM fed_outbox WHERE sender=?",
                "DELETE FROM fed_drafts WHERE owner=?",
                "DELETE FROM fed_invites WHERE inviter=?",
                "DELETE FROM fed_contacts WHERE user=?",
                "DELETE FROM fed_addresses WHERE user=?",
            ):
                c.execute(sql, (a.user,))
        res = store.delete_member(a.user, "operator:federation.py") if store.user_exists(a.user) else {"changed": False}
        print(json.dumps({"user": a.user, "deleted": bool(res.get("changed", res))}, ensure_ascii=False, default=str))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
