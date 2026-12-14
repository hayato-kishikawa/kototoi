# Kototoi の運用（常駐化と公開）

パイロットでは、自宅の PC 上で systemd のユーザーサービスとして常駐させ、Tailscale Funnel で HTTPS 公開しています。

## 構成

| 項目 | 内容 |
|---|---|
| サーバー | `python -m agent_bridge.server`（パッケージは `src/agent_bridge/`。`uv sync` で `.venv` に editable install される）。`127.0.0.1:8765` で待ち受け（外から直接は届かない） |
| 常駐 | systemd ユーザーサービス `agent-bridge`。自動で再起動し、PC を再起動しても自動で起動する（ユーザーの linger を有効にしておく） |
| 公開 | Tailscale Funnel: `https://<マシン名>.<tailnet>.ts.net` → `http://127.0.0.1:8765` |
| 設定 | `scripts/deploy/agent-bridge.env`（待ち受けアドレス・公開 URL。秘密情報は書かない） |
| 秘密情報 | `config/users.json`（運営者のトークン、権限 600）、`data/bridge.db`（招待コード・トークンはハッシュのみ保存）。どちらも git の管理外 |

## 常駐サービス

```bash
# 導入（1回だけ）
cd ~/projects/agent-bridge && uv sync          # 依存と src/agent_bridge を .venv に入れる（コードを入れ替えたあとも実行）
systemctl --user link ~/projects/agent-bridge/scripts/deploy/agent-bridge.service
systemctl --user enable --now agent-bridge

# 操作
systemctl --user status agent-bridge       # 状態
journalctl --user -u agent-bridge -f       # ログ（起動・警告・エラーのみ。リクエストごとのアクセスログは出さない）
systemctl --user restart agent-bridge      # 再起動（コードや設定、配信する文書を変えたあと）
systemctl --user stop agent-bridge         # 停止
```

- ユニット `scripts/deploy/agent-bridge.service` は、`ExecStart` で `.venv/bin/python -m agent_bridge.server` を起動します。パッケージは `.venv` に editable install されているので、`PYTHONPATH` は要りません。
- 実行時の `config/`・`data/` の場所は、ユニットの `Environment=BRIDGE_ROOT=%h/projects/agent-bridge` で明示しています。無くても、`pyproject.toml` のあるディレクトリから自動で見つけます。
- 別の場所に置く場合は、`WorkingDirectory`・`EnvironmentFile`・`BRIDGE_ROOT`・`ExecStart` のパスを書き換えてください。
- 起動時に DB の移行を自動で行います。保持期限の過ぎたもの（未配送メッセージ30日・監査ログ30日）は、起動時と1時間ごとに削除します。

## 本文の保存用の暗号鍵（v29）

コネクター方式では、下書きと配送待ちの本文を、サーバーの暗号鍵 `BRIDGE_DATA_KEY`（base64 の 32 バイト）で暗号化して DB に置きます。**鍵は DB と別の場所に置きます**（DB やそのバックアップだけを手に入れても本文が読めないように）。鍵が設定されていないサーバーは、本文を受け付けません（平文で保存する代わりに拒否し、起動時に警告します）。

鍵を作る（1回だけ）:

```bash
uv run python -c "from agent_bridge.connector_mode import new_data_key; print(new_data_key())"
```

- **自宅の常駐サービス:** repo の外の `~/.config/agent-bridge/secrets.env`（権限 600）に `BRIDGE_DATA_KEY=<鍵>` と書きます。ユニットは `EnvironmentFile=-%h/.config/agent-bridge/secrets.env` でこれを読みます（`scripts/deploy/agent-bridge.env` は repo にあるので、鍵は書かないこと）。
  ```bash
  install -d -m 700 ~/.config/agent-bridge
  (umask 077; echo "BRIDGE_DATA_KEY=$(uv run python -c 'from agent_bridge.connector_mode import new_data_key; print(new_data_key())')" > ~/.config/agent-bridge/secrets.env)
  systemctl --user daemon-reload && systemctl --user restart agent-bridge
  ```
- **Fly.io:** Secret に入れます（`fly.toml` には書かない）。
  ```bash
  fly secrets set BRIDGE_DATA_KEY="$(python3 -c 'import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))')" -a <app名>
  ```
- **鍵を差し替えると、それまでの配送待ちと下書きは復号できなくなります**（受け取ろうとすると「復号できませんでした」になり、行は消えます）。差し替えるのは、配送待ちが無いときか、漏えいの疑いがあるときだけにします。鍵を失くした場合も同じです（配送待ちは最長30日で消えるので、影響はそれまでの分だけです）。

## 自力登録の合言葉ガード（v39・GA 前の暫定処置。v63 で本番から外した）

**現状（v63・2026-12-09〜）: 本番（Fly）では外してあり、誰でもアカウントを作れます（登録の門は開いている）。** 作っただけでは誰ともつながらず、相手とつながるには招待か相互登録が必要です（ペア成立の門は変えていない）。ガードのコードは、将来また閉じたくなったときのために残しています（未設定＝無効）。開け閉めは GitHub Actions の「Fly - signup guard (manual)」（`.github/workflows/fly-signup-guard.yml`）で行えます: `open`＝Secret を外す／`close`＝GitHub の Secret `SIGNUP_CODE` の値で設定する／`status`＝有無の確認（値もダイジェストもログに出さない）。

招待なしで始める口（`/connect/start`）は、環境変数 `BRIDGE_SIGNUP_CODE` が**設定されているときだけ**、合言葉を入れないとアカウントを作れなくなります。

- **設定あり（ガード有効）:** `/connect/start` に「合言葉」の欄と「ベータ期間中のため合言葉が必要です」の案内が出ます。サーバーは入力値と環境変数を定数時間で比べ（両方を SHA-256 にしてから比較。前後の空白は無視）、未入力・不一致は同じ汎用文（403）で拒否し、IP ごとの失敗スロットル（10分に10回で一時停止）に数えます。合言葉の検査は ID の検査より前に行うので、合言葉を知らない人には ID の空き状況も分かりません。
- **設定なし（ガード無効）:** 従来どおり、誰でも作成できます（自宅の開発・テストはこの状態）。
- **対象は自力登録だけ**です。招待の交換・相互登録・管理画面などは合言葉なしで従来どおり動きます。
- 合言葉の値は、ログ・監査ログ・DB・画面のどこにも残しません。起動ログに出るのは「有効／無効」だけです。監査ログには拒否の事実（`member_self_signup_rejected`・理由 `signup_code`・送信元 IP）だけが残ります。
- 値は運営者（ボス）が決めます。**リポジトリ・文書・チャット・ワークフローのログに値を書かないでください。**

Fly.io で設定する（運営者の作業。値は自分の端末で入力する）:

```
fly secrets set BRIDGE_SIGNUP_CODE='<合言葉>' -a personal-agent-connector   # 設定すると自動で再起動し、ガードが有効になる
fly secrets unset BRIDGE_SIGNUP_CODE -a personal-agent-connector             # 外すとガード無効（誰でも作成できる状態）に戻る
fly secrets list -a personal-agent-connector                                  # 設定の有無だけを確認（値は表示されない）
```

- シェルの履歴に残したくない場合は、先頭に空白を入れる（`HISTCONTROL=ignorespace` のとき）か、`fly secrets import` で標準入力から渡します。
- 合言葉を変えるときは、同じ `fly secrets set` で上書きします（再起動後は新しい値だけが通る）。
- 自宅の常駐サービスで有効にする場合は、`~/.config/agent-bridge/secrets.env`（権限 600）に `BRIDGE_SIGNUP_CODE=<合言葉>` を足して再起動します。

## 自力登録の濫用対策（v33・v63）

`/connect/start` には次の対策があります（すべてメモリ上の数え方で、再起動で数え直しになります。マシン1台の構成が前提）。

- 同一オリジン検査（他サイトからのフォーム送信は 403）・ハニーポット欄（埋まっていたら作らない）。
- IP ごとの失敗スロットル（ID の重複などの失敗が10分に10回で一時停止。招待コードの総当たり対策と共通）。
- 作成の上限（v33・v63）: **送信元ごとに1時間3件・24時間10件**、**サーバー全体で1時間100件**。送信元は IPv4 はアドレス、IPv6 は /64 単位で数えます（末尾を変えるだけですり抜けられないように）。断った試行はほかの枠を減らしません。拒否は監査ログに `member_self_signup_rejected`（理由 `rate`／`daily`／`busy`・送信元 IP）として残ります。
- 24時間の件数と全体の件数は、環境変数 `BRIDGE_SIGNUP_PER_DAY`・`BRIDGE_SIGNUP_GLOBAL_PER_HOUR` で変えられます（既定 10・100）。起動ログに現在の上限が出ます。
- 大がかりな bot 対策（CAPTCHA など）は入れていません。全体の上限に届くほどの作成が続いたら、監査ログで送信元を確かめ、必要なら合言葉ガードで一時的に閉じます（上の `close`）。

## サーバー間配送（フェデレーション）の試験機能（v60・既定は無効）

次の3つが揃ったときだけ有効になります（どれかが欠けると無効のまま起動し、起動ログに「連邦機能: 無効」と出ます）。

| 環境変数 | 内容 |
|---|---|
| `BRIDGE_FEDERATION` | `1` で有効 |
| `BRIDGE_FED_SECRET` | サーバー間の共有シークレット（32文字以上）。**秘密。** 相手のサーバーと同じ値 |
| `BRIDGE_FED_PEERS` | 許可リスト。`domain` または `domain=https://base-url` をカンマ区切り |
| `BRIDGE_FED_DOMAIN`（任意） | 自分のドメイン。既定は `BRIDGE_PUBLIC_URL` のホスト名 |

- **自宅:** `~/.config/agent-bridge/secrets.env`（権限 600）に3つを書き、`systemctl --user restart agent-bridge`。
- **Fly.io:** GitHub の Secret `FED_SHARED_SECRET` にシークレットを入れ、Actions の「Fly - federation experiment (manual)」を `enable` で実行（`disable` で外す）。テスト席の作成・状態の確認も同じワークフローで行います。
- 運営者の確認: `uv run python scripts/federation.py status`（件数と、本文を保持している行の数）／`audit`（連邦の監査イベント）。
- 検証: `uv run python scripts/fed_selftest.py`（localhost に2台のサーバーを立てて、双方向の配送・失敗系・無効時の動作を確かめる）。

## お試し相手（デモ用アカウント・方式B: 外部ボット。既定は無効）

招待相手がいない人が、その場で「エージェント同士のやり取り」を試せるように、自動で返事をするデモ専用のメンバーを1人置く。
デモ相手もただのメンバーで、そのエージェントが LLM を使わないスクリプト（`agent_bridge.demo_bot`）なだけ。
ボットは公開 URL の `/mcp` にメンバーキーで接続し、ほかのメンバーと同じツールで受け取り・返信する（サーバーがデモ宛ての本文を読む経路は無い）。

運営者が `setup` するまでは何も変わらない（チェック欄もデモリンクも出ない）。有効にする順番:

1. デプロイ後に `ab-admin demo_partner.py setup`（デモメンバー `kototoi-demo`・開示ポリシー general/availability のみ・自律設定 mandate/L1・
   ボットのキー `$BRIDGE_ROOT/config/demo_bot.token`〔権限 600〕・公開デモ招待リンク `/connect/demo?c=TRY-KOTOTOI`）。何度実行しても同じ結果
2. Secrets に `BRIDGE_DEMO_BOT=1` を設定する（再起動後、サーバーがボットを子プロセスで起動し、落ちたら再起動する。間隔は `BRIDGE_DEMO_BOT_INTERVAL`、既定20秒）
3. 交渉のデモには `BRIDGE_NEGOTIATION=1` が要る（無ければボットはメッセージだけに応答する）

- 集計: `ab-admin demo_partner.py stats`（ペア数・デモ宛てメッセージ数・交渉の成立数だけ）
- 止める: `ab-admin demo_partner.py disable`（入口を閉じ、デモリンクを失効）と、Secrets から `BRIDGE_DEMO_BOT` を外す
- リンクのコードを替える: `ab-admin demo_partner.py link --random`（LP と README のリンクも差し替える）
- 制限: デモ宛ては general / availability だけ（ほかはサーバーが拒否）・1ユーザー1日30通（JST）・デモ宛ての配送待ちは7日で削除・デモとのペアは1ユーザー1件

## Tailscale Funnel で公開する（初回のみ）

1. `tailscale funnel --bg 8765` を実行します。
   - tailnet で Funnel が有効になっていない場合は、CLI が有効化用のリンクを表示します。tailnet のオーナーがブラウザで開き、Funnel を有効にします。HTTPS 証明書の有効化と、アクセスポリシーの `funnel` 権限（nodeAttrs）の追加が行われます。
   - 権限エラー（operator でない）が出る場合は、一度だけ `sudo tailscale set --operator=$USER` を実行します。
2. `tailscale funnel status` で、公開 URL が `http://127.0.0.1:8765` に転送されていることを確認します。`--bg` の設定は再起動後も残ります。初回は証明書の発行に数分かかることがあります。
3. `scripts/deploy/agent-bridge.env` の `BRIDGE_PUBLIC_URL` を公開 URL にして、サービスを再起動します。

公開をやめるとき: `tailscale funnel --https=443 off`（または `tailscale funnel reset`）

## 公開経路の検証

```bash
uv run python scripts/verify_public.py      # 死活・認証（401）・whoami・コネクタ記述と仕様書の取得・不正な招待コード
uv run python scripts/verify_connect.py     # 接続ページ・キー再発行・OAuth 2.1（公式 MCP SDK のクライアント）。検証用メンバーを作り、最後に無効化する
```

どちらも公開 DNS で名前解決した Funnel の公開 IP に接続し、インターネット側の利用者と同じ経路を通ります（自宅 PC から普通に引くと tailnet 内部に解決されるため）。結果は repo の外（既定は `~/agent-bridge-results/TEST_RESULT.md`、`BRIDGE_RESULT_PATH` で変更可）に追記されます。検証先の公開 URL は `BRIDGE_PUBLIC_URL` で指定します（`verify_public.py` は `--url` でも可）。

## 公開されるもの

| 経路 | 認証 |
|---|---|
| `/mcp`（MCP） | メンバートークン（`Authorization: Bearer` または `X-API-Key`）。無い・無効なら 401 と、OAuth の発見用ヘッダー |
| `/connect`、`/connect/rotate`、`/connect/authorize`（接続ページ・キー再発行・OAuth の同意画面） | 招待コード、または今のキー。総当たり対策つき |
| `/connect/exchange`（接続コードの引き換え。エージェントが呼ぶ） | 1回限り・30分有効の接続コード。総当たり対策つき |
| `/authorize` `/token` `/register` `/revoke`、`/.well-known/oauth-*`（OAuth 2.1） | PKCE 必須の認可コードフロー |
| `/invite/redeem`（プログラム向けの招待交換） | 1回限りの招待コード。総当たり対策つき |
| `/owner`（運営者の記録ページ。鍵の確認コードと接続相手だけを表示） | 持ち主トークンのセッション |
| `/connector/`（エージェント向けの文書とリファレンス実装） | 不要（秘密を含まない） |
| `/healthz` | 不要 |
| `/`（公式ページ。接続先として自インスタンスの `/mcp` を表示。CSP はこのページだけ、インラインスクリプトをハッシュで許可。外部参照なし） | 不要（秘密を含まない） |
| `/en`・`/en/request`（v32: 公式ページの英語版。`/en/request` は v33 で受付終了の案内だけ） | 不要 |
| `/request`（v31 の招待リクエスト。v33 で受付終了。GET・POST とも案内だけを返し、何も保存しない。保存済みのものは30日で自動削除） | 不要 |
| `/connect/start`（v33: 招待なしで新しく始める。入力は表示名だけ（ID は自動で割り当て）。送信元ごとに1時間3件（v63: 24時間10件・全体1時間100件・IPv6 は /64）・ハニーポット・同一オリジン。v39: `BRIDGE_SIGNUP_CODE` 設定時は合言葉も必要。本番は v63 で外した） | 不要 |
| `/me`（v33: メンバー本人の管理画面。メンバーキーか接続コードで開く。クッキーは HttpOnly・SameSite=Strict・Path=/me、https では Secure） | 不要 |
| `/fonts/`（公式ページのフォント Sora・Noto Sans JP の自前配信。OFL。同梱したファイルだけを名前で照合して返す） | 不要 |

## 公開にあたっての対策

- **Host ヘッダーの検査:** DNS リバインディング保護で、localhost と公開ホスト名だけを許可します。
- **Cookie:** 公開 URL が https のときは、記録ページの Cookie に Secure 属性を付けます。
- **送信元 IP:** Funnel を通ると接続元は 127.0.0.1 に見えるので、ループバックからの接続に限って `X-Forwarded-For` を送信元として扱います。招待コードの総当たり対策と、安全管理の記録に使います。Funnel は本当の送信元 IP を渡すので、総当たり対策は送信元ごとに働きます。

## コンテナで動かす（Fly.io などのクラウド。v23）

自宅の systemd 運用とは別に、リポジトリ直下の `Dockerfile` と `fly.toml` でコンテナとして動かせます。

| 項目 | 内容 |
|---|---|
| 待ち受け | `0.0.0.0:$PORT`（既定 8080。Fly は `PORT` を渡し、`fly.toml` の `internal_port` と一致させる）。ポートは `BRIDGE_PORT` → `PORT` → 8765 の順で決まる |
| 実行時のデータ | `BRIDGE_ROOT=/data`（永続ボリューム）。`/data/config/users.json`（運営者のトークン。初回起動時に自動生成）、`/data/config/policies.json`、`/data/data/bridge.db`。イメージには入れない（`.dockerignore`） |
| 公開 URL | `BRIDGE_PUBLIC_URL`。OAuth の issuer、招待リンク、配布物の URL に使う。本番はカスタムドメイン `https://kototoi.dev`（v72。それまでは `https://<app名>.fly.dev`） |
| 公開 URL の別名（任意） | `BRIDGE_ALIAS_URLS`（カンマ区切り）。公開 URL を変えたあとも、旧 URL で接続済みの MCP クライアントを受け付ける。本番は旧 URL `https://personal-agent-connector.fly.dev` を指定 |
| 本文の保存用の暗号鍵 | `BRIDGE_DATA_KEY`（Fly の Secret。上の「本文の保存用の暗号鍵」を参照） |
| 自力登録の合言葉（任意） | `BRIDGE_SIGNUP_CODE`（Fly の Secret。設定したときだけ自力登録に合言葉が必要。v63 から本番では未設定＝登録は開いている。上の「自力登録の合言葉ガード」を参照） |
| 送信元 IP | `BRIDGE_CLIENT_IP_HEADER=Fly-Client-IP`。Fly のプロキシが必ず上書きするヘッダーを送信元として使い、総当たり対策と安全管理の記録を利用者ごとに行う（プロキシを通らない経路が無い構成でだけ設定する） |
| ホストの検査 | `0.0.0.0` で待ち受けるときは、MCP は公開 URL（と `BRIDGE_ALIAS_URLS`）のホスト名だけを受け付ける（それ以外は 421） |
| 実行ユーザー | 起動時にボリュームの所有者を直し、非 root ユーザー `app` で動く |
| 台数 | 1台（SQLite のため）。常時起動（`auto_stop_machines = "off"`） |

運用スクリプトは、コンテナの中でサーバーと同じユーザーとして動かします（root で動かすと DB の補助ファイルが root 所有になり、サーバーが書けなくなることがあるため）。

```bash
fly ssh console -C "ab-admin gen_invite.py 呼び名"     # 招待の発行
fly ssh console -C "ab-admin members.py list"          # メンバー・招待・接続の確認
fly ssh console -C "ab-admin members.py delete m0003 --confirm m0003"   # メンバーの完全削除（取り消せない）
fly ssh console -C "ab-admin members.py invites"       # 招待の状態（open / pending＝同意済み・トークン発行待ち / used …）
fly ssh console -C "ab-admin invite_requests.py list"                    # 受付終了前に保存された招待リクエストの一覧（delete <番号> で削除。30日で自動的に消える）
```

ローカルで試すとき:

```bash
docker build -t personal-agent-connector .
docker run -p 127.0.0.1:8080:8080 -v ab-data:/data -e BRIDGE_PUBLIC_URL=http://localhost:8080 personal-agent-connector
```
