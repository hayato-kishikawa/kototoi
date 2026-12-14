"""運営者用: お試し相手（デモ用アカウント・方式B: 外部ボット）の準備と集計。

  uv run python scripts/demo_partner.py setup                 # デモメンバー作成・ポリシー・自律設定・ボットのキー・公開デモ招待リンク
  uv run python scripts/demo_partner.py link --code TRY-KOTOTOI   # 公開デモ招待リンクを登録し直す（ほかのデモリンクは失効）
  uv run python scripts/demo_partner.py link --random         # ランダムなコードで作り直す（LP・README のリンクも差し替えること）
  uv run python scripts/demo_partner.py stats                 # 集計（ペア数・メッセージ数・交渉の成立数だけ。本文は見ない）
  uv run python scripts/demo_partner.py disable               # お試し相手を止める（入口を閉じ、リンクを失効。メンバーと既存ペアは残す）
  （コンテナでは ab-admin demo_partner.py setup）

setup がすること（何度実行しても同じ結果になる）:
1. デモメンバー（既定 ID kototoi-demo・表示名「ことといデモ（自動応答）」）を作り、meta の demo_member に登録する
2. デモの開示ポリシー（default）: general / availability だけ許可、ほかは deny
3. デモの自律設定（default）: 日程調整は mandate・開示の粒度 L1
4. ボットのキーを発行し、キーのファイル（既定 $BRIDGE_ROOT/config/demo_bot.token・権限 600）に書く（有効なキーがあれば使い回す）
5. 公開デモ招待リンク（kind=demo・期限なし・使用回数無制限）を登録する（既定のコード TRY-KOTOTOI。LP・README に載せたもの）

ボットはサーバーの環境変数 BRIDGE_DEMO_BOT=1 で、サーバーの子プロセスとして動く（agent_bridge.demo_bot）。
実行は監査ログに operator_command として残る（30日で消える）。
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

from agent_bridge import demo as demo_mod
from agent_bridge.config import DEFAULT_DB_PATH, hash_token, new_token
from agent_bridge.db import Store, now_iso
from agent_bridge.demo_bot import default_token_file
from agent_bridge.negotiation import Negotiations
from agent_bridge.onboarding import invite_code_hash


def ensure_member(store: Store, uid: str, display: str) -> bool:
    """デモメンバーを作る（いれば表示名だけ合わせる）。作ったら True。"""
    c = store._conn
    with store._lock:
        r = c.execute("SELECT name, disabled_at FROM users WHERE name=?", (uid,)).fetchone()
        if r is not None:
            if r["disabled_at"]:
                raise SystemExit(f"エラー: '{uid}' は無効化されています。別の ID を --id で指定してください")
            c.execute("UPDATE users SET display_name=? WHERE name=?", (display, uid))
            created = False
        else:
            c.execute(
                "INSERT INTO users(name, display_name, role, token_sha256, created_at, invited_by, created_via) "
                "VALUES (?,?,?,?,?,?,?)",
                (uid, display, "member", "demo-only:" + secrets.token_hex(16), now_iso(), None, "operator:demo"),
            )
            store._audit_locked("operator:demo_partner.py", "member_created", None, user=uid, via="demo")
            created = True
        c.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (demo_mod.META_KEY, uid),
        )
    return created


def ensure_token(store: Store, uid: str, path: Path) -> str:
    """ボットのキー。ファイルのキーがこのメンバーの有効なキーなら使い回し、そうでなければ新しく発行して書く。"""
    if path.exists():
        tok = path.read_text(encoding="utf-8").strip()
        if tok and store.authenticate(tok) == uid:
            return "kept"
    tok = new_token()
    if not store.issue_member_token(uid, hash_token(tok), "demo_bot"):
        raise SystemExit("エラー: キーを発行できませんでした")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(tok + "\n")
    os.chmod(path, 0o600)
    return "issued"


def main() -> int:
    p = argparse.ArgumentParser(description="お試し相手（デモ用アカウント）の準備と集計（運営者用）")
    p.add_argument("--db", default=os.environ.get("BRIDGE_DB", str(DEFAULT_DB_PATH)))
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup")
    s.add_argument("--id", default=demo_mod.DEFAULT_ID)
    s.add_argument("--display-name", default=demo_mod.DISPLAY_NAME)
    s.add_argument("--token-file", type=Path, default=default_token_file())
    s.add_argument("--code", default=demo_mod.PUBLIC_LINK_CODE, help="公開デモ招待リンクのコード")
    s = sub.add_parser("link")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--code", default=demo_mod.PUBLIC_LINK_CODE)
    g.add_argument("--random", action="store_true")
    s.add_argument("--base-url", default=os.environ.get("BRIDGE_PUBLIC_URL", "https://kototoi.dev"))
    s = sub.add_parser("stats")
    s.add_argument("--days", type=int, default=30)
    s.add_argument("--json", action="store_true")
    sub.add_parser("disable")
    a = p.parse_args()

    store = Store(a.db)
    store.operator_audit("demo_partner.py", a.cmd, getattr(a, "id", None))
    actor = "operator:demo_partner.py"
    base = os.environ.get("BRIDGE_PUBLIC_URL", "https://kototoi.dev")

    if a.cmd == "setup":
        created = ensure_member(store, a.id, a.display_name)
        for cat, rule in demo_mod.POLICY.items():  # 既存の行も合わせる（何度実行しても同じ結果）
            store.set_policy_rule(a.id, "*", cat, rule, actor)
        Negotiations(store).set_policy(a.id, "*", autonomy="mandate", disclosure="L1")
        tok = ensure_token(store, a.id, a.token_file)
        store.set_demo_link(invite_code_hash(a.code), actor)
        print(f"お試し相手: {a.id}（{'作成' if created else '既存'}）表示名: {a.display_name}")
        print(f"開示ポリシー: {json.dumps(demo_mod.POLICY, ensure_ascii=False)}")
        print("自律設定: 日程調整 mandate・粒度 L1（既定）")
        print(
            f"ボットのキー: {'新しく発行して' if tok == 'issued' else '有効なものを使い回し'} {a.token_file} に保存（権限 600）"
        )
        print(f"公開デモ招待リンク: {demo_mod.link_url(base, a.code)}")
        print("ボットを動かすには、サーバーの環境変数 BRIDGE_DEMO_BOT=1 を設定する（サーバーの子プロセスとして起動）")
        return 0
    if a.cmd == "link":
        code = "TRY-" + "-".join(secrets.token_hex(2).upper() for _ in range(3)) if a.random else a.code
        try:
            store.set_demo_link(invite_code_hash(code), actor)
        except ValueError as ex:
            print(f"エラー: {ex}", file=sys.stderr)
            return 1
        print(f"公開デモ招待リンク（ほかのデモリンクは失効）: {demo_mod.link_url(a.base_url, code)}")
        return 0
    if a.cmd == "stats":
        st = store.demo_stats(a.days)
        if a.json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
            return 0
        print(f"お試し相手: {st['demo_member'] or '（未設定）'}　いまのペア数: {st['current_pairs']}")
        t = st["totals"]
        print(
            f"累計: ペア作成 {t['pairs_created']}・デモ宛てメッセージ {t['messages_to_demo']}・交渉の成立 {t['negotiations_agreed']}"
        )
        for day, row in sorted(st["daily"].items()):
            print(
                f"  {day}: ペア {row['pairs_created']}・メッセージ {row['messages_to_demo']}・成立 {row['negotiations_agreed']}"
            )
        return 0
    if a.cmd == "disable":
        n = store.revoke_demo_links(actor)
        with store._lock:
            store._conn.execute("DELETE FROM meta WHERE key=?", (demo_mod.META_KEY,))
            store._audit_locked(actor, "demo_disabled", None)
        print(f"お試し相手を止めました（入口を閉じ、デモリンク {n} 本を失効。メンバーと既存のペアは残っています）")
        print("ボットも止めるには、サーバーの環境変数 BRIDGE_DEMO_BOT を外す")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
