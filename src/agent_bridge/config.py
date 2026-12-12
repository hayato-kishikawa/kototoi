"""users.json の読み込みとトークン生成。

users.json は git 管理外（.gitignore 済み）。形式:
{
  "users": [
    {"name": "hayato", "display_name": "Hayato (運営)", "role": "operator", "token": "..."},
    ...
  ]
}
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def find_project_root() -> Path:
    """プロジェクトのルート（実行時の config/・data/ を置く場所）を決める。

    1. 環境変数 BRIDGE_ROOT があればそれ（常駐サービスや、別の場所に置くとき用）
    2. このファイルから上に辿って、pyproject.toml と src/ がある最初のディレクトリ
       （src レイアウト: src/agent_bridge/config.py → リポジトリ直下。uv の editable install でもこの経路で見つかる）
    3. 見つからなければカレントディレクトリ
    """
    env = os.environ.get("BRIDGE_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    for d in Path(__file__).resolve().parents:
        if (d / "pyproject.toml").is_file() and (d / "src").is_dir():
            return d
    return Path.cwd()


PROJECT_ROOT = find_project_root()
DEFAULT_USERS_PATH = PROJECT_ROOT / "config" / "users.json"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "bridge.db"

# v7: 設定ファイルで定義するのは運営者だけ。他のメンバーは招待の交換時にサーバーが作る（事前登録しない）
PILOT_USERS = [
    {"name": "hayato", "display_name": "Hayato", "role": "operator"},
]


@dataclass(frozen=True)
class UserConfig:
    name: str
    display_name: str
    role: str
    token: str
    owner_token: str | None = None  # v2: 持ち主が承認画面にログインするための別トークン


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    # 256bit のランダムトークン。接頭辞で用途を判別しやすくする
    return "abr_" + secrets.token_urlsafe(32)


def new_owner_token() -> str:
    # エージェント用トークン(abr_)とは別系統。承認画面(/owner)でのみ有効、MCP では無効
    return "abo_" + secrets.token_urlsafe(32)


def _write_private(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def ensure_owner_tokens(path: Path = DEFAULT_USERS_PATH) -> list[str]:
    """v1 の users.json に owner_token が無いユーザーがいれば追記する（エージェント用トークンは変更しない）。

    Returns: owner_token を新規発行したユーザー名
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    added = []
    for u in data["users"]:
        if not u.get("owner_token"):
            u["owner_token"] = new_owner_token()
            added.append(u["name"])
    if added:
        _write_private(path, data)
    return added


def generate_users_file(path: Path = DEFAULT_USERS_PATH, force: bool = False) -> bool:
    """users.json を生成する。既存ファイルがあり force=False なら何もしない。

    Returns: 新規生成したら True
    """
    if path.exists() and not force:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"users": [{**u, "token": new_token(), "owner_token": new_owner_token()} for u in PILOT_USERS]}
    # 0600 で作成（トークンを他ユーザーから読めないように）
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(path, 0o600)
    return True


def load_users(path: Path = DEFAULT_USERS_PATH) -> list[UserConfig]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    users = [
        UserConfig(
            name=u["name"],
            display_name=u.get("display_name", u["name"]),
            role=u.get("role", "member"),
            token=u["token"],
            owner_token=u.get("owner_token"),
        )
        for u in data["users"]
    ]
    names = [u.name for u in users]
    if len(set(names)) != len(names):
        raise ValueError("users.json: name が重複しています")
    tokens = [u.token for u in users] + [u.owner_token for u in users if u.owner_token]
    if len(set(tokens)) != len(tokens) or any(len(t) < 32 for t in tokens):
        raise ValueError("users.json: token が重複しているか短すぎます（32文字以上）")
    return users
