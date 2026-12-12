#!/bin/sh
# v23: コンテナ（Fly.io など）での起動。実行時のデータは BRIDGE_ROOT（既定 /data、永続ボリューム）に置く。
#   $BRIDGE_ROOT/config/users.json   運営者のトークン（初回起動時に自動生成。権限 600）
#   $BRIDGE_ROOT/config/policies.json 開示ポリシーの初期値（初回起動時に自動生成）
#   $BRIDGE_ROOT/data/bridge.db       DB
# ボリュームは root 所有でマウントされるので、ここで所有者を直してから非 root ユーザーで起動する。
set -eu
ROOT="${BRIDGE_ROOT:-/data}"
mkdir -p "$ROOT/config" "$ROOT/data"
if [ "$(id -u)" = "0" ]; then
  chown -R app:app "$ROOT"
  chmod 700 "$ROOT" "$ROOT/config"
  exec setpriv --reuid=app --regid=app --init-groups /app/.venv/bin/python -m agent_bridge.server "$@"
fi
exec /app/.venv/bin/python -m agent_bridge.server "$@"
