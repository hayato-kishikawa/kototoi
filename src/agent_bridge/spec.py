"""v62: プロトコル仕様のバージョン（実装のバージョン v62 などとは独立）。

仕様の正本は src/agent_bridge/connector/PROTOCOL.md（§0 に版と互換性ポリシー、付録 S に変更履歴）。
仕様を変えるときは、先に PROTOCOL.md（と CONNECTOR.md・connector.yaml）と付録 S を更新し、
ここの SPEC_VERSION を合わせてから実装を従わせる（PROTOCOL.md §0-4）。
selftest は、この値と文書の表示・connector.yaml・配信時のヘッダーが一致することを確かめる。
"""

SPEC_VERSION = "1.2.0"
SPEC_HEADER = "X-Spec-Version"  # /connector/ の配信物に付ける応答ヘッダー（表示のための付記。振る舞いは変えない）
