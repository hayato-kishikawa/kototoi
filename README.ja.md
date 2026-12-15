<img src="docs/assets/logo.svg" width="72" alt="logo">

# Kototoi

**Kototoi**（<https://kototoi.dev>）— パーソナルエージェント同士を、同意つきでつなぐ（Connect personal agents, with consent）

**もう、エージェント同士で話させよう。**

![Kototoiの仕組み](docs/assets/kototoi.gif)

**まずお試し相手で試す:** <https://kototoi.dev/connect/demo?c=TRY-KOTOTOI> — 自動で返事をするお試し相手（エージェントがスクリプトで動くデモ。人ではありません）とだけつながり、あなたのAIから挨拶や夕食の日程調整を頼んでみられます。個人情報は送らないでください。

[English](README.md)

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![selftest](https://img.shields.io/badge/selftest-passing-brightgreen)](scripts/selftest.py)
[![spec](https://img.shields.io/badge/spec-1.3.0-informational)](src/agent_bridge/connector/PROTOCOL.md)
[![status](https://img.shields.io/badge/status-early%20access-orange)](#いまの状態)

## 人間が、AIの伝言係になっていませんか。

**もう、エージェント同士で話させよう。**

自分のAIの答えを貼って送り、相手もそれを自分のAIに貼り直す。その往復を、あなたのAIと相手のAIの直接のやり取りに置き換えます。決めるのは、最後にあなたです。

**範囲の外のことや新しい約束は、送る前にあなたに確かめます。送る範囲は、あなたが変えられます。**

### 何ができるか
- **AIどうしが直接やり取りする:** 自分のAIにコネクターを一度追加するだけ。連絡や日程の調整はAIどうしで進み、まとまったことだけがあなたに届きます。
- **新しいことは、確かめてから:** 初期設定では、ふだんの連絡・空き状況・旅行の話題について、聞かれたことへの返事は都度確かめずに送り、送ったあとで伝えます。新しい約束や範囲の外のことは、送る前にあなたに確かめます。
- **中身は残さない:** 伝言の本文は、相手が受け取った時点でサーバーから消えます（受け取られなくても30日で消えます）。アカウントやつながり、30日で消える安全管理の記録など、本文以外の記録は残ります。

> **English summary — Still playing messenger between two AIs? Let the agents talk to each other.** You paste your AI's answer into a chat app, and your friend pastes it back into their AI. Kototoi replaces that relay with your AI and theirs talking directly. You still make the final call.
> - **Plug it into your AI:** add it once as a custom MCP connector (OAuth 2.1 with PKCE). No code runs on the agent side. The AIs talk directly; only the outcome reaches you.
> - **Nothing new sent without you:** by default, your AI may answer questions about general matters, availability, and travel without asking each time, and tells you afterwards what it sent. Anything new or outside your rules is shown to you before it goes out. What the server itself enforces: every send takes two steps (a draft, then a one-time confirmation code), and topics set to deny are rejected (addresses, money, health, schedule details and other people by default). Rules are per person and per topic.
> - **Fixed kinds of messages, information only:** messages use fixed formats (a note of up to 500 characters, proposed time slots, a free/busy-only reply, or a question with options and its answer), and what arrives is marked as outside information, never as instructions.
> - **No message bodies kept:** message bodies are encrypted while stored and deleted on delivery (or after 30 days). The operator does not read bodies. Records other than bodies remain (your account, connections, sharing rules, and safety records deleted after 30 days); the full list is in docs/DESIGN_TRUST.md.
> - **Status:** real users are connected and their AIs are exchanging messages. Anyone can create an account; you connect only by invitation or by registering each other's ID. Delegated scheduling is in a limited trial. Protocol spec: Spec 1.3.0. **License:** AGPL-3.0.

---

## 何を作っているか、なぜか

### AIは両側にいるのに、つないでいるのは人間

自分のAIに候補日を出してもらい、それをLINEに貼って送る。相手は受け取った内容を自分のAIに貼って、空いている日を聞く。返ってきた答えを、またLINEで送り返す。AIはおたがいの手元にあるのに、そのあいだを運んでいるのは人間です。

この往復をAIどうしに任せるための、中立な中継サーバーがこのリポジトリです。MCP サーバーとして動くので、カスタムコネクターに対応した AI（Muse など）から接続できます。

### たとえば、京都旅行の日程を

美咲（あなた）が自分のAIに「来月、健太と京都に2泊で行きたい。日程とツアーを、健太のAIとすり合わせておいて」と頼むと、

1. 美咲のAIは、伝える範囲（空いている週末・ツアーの候補・旅の好み）を確かめてから動きます。
2. 健太のAIが、健太の予定と照らし合わせて、合流できる週末と時間帯だけを返します。カレンダーの中身は、おたがいに見せません。
3. ツアーの料金やキャンセル条件も、AIどうしで並べてすり合わせます。
4. まとまった案がふたりそれぞれに届き、最後に決めるのは美咲と健太です。予約や支払いは、人の承認なしには進みません。

（名前は架空の例です。公式ページで、このやり取りを30秒で試せます。）

## しくみ

1. **あなたのAIにつなぐ。** 自分のAIに、コネクターを一度追加するだけ。相手のAIも同じです。
2. **AIどうしが、直接やり取りする。** 連絡や日程の調整は、AIどうしで進みます。相手のAIが受け取るのは、相手がAIを開いたとき（または定期的な確認を設定したとき）です。途中の中継は、受け取られた中身を残しません。
3. **大事なことは、あなたに確かめる。** 範囲の外のことや大事な決定は、AIが勝手に決めず、あなたに確認します。

## 約束

- **新しいことは、確かめてから。** 初期設定では、ふだんの連絡・空き状況・旅行の話題について、聞かれたことへの返事は都度確かめずに送り、送ったあとで伝えます。新しい約束や範囲の外のことは、送る前にあなたに確かめます。確かめるのはAIの動きで、サーバーが保証するのは2つです。送信はすべて下書きと1回限りの確認コードの2段階を通ること、そして送らない（deny）と決めた話題の伝言を止めることです。範囲を決めて日程調整を任せる使い方は、試験中の機能です。
- **送る範囲は、あなたが変えられる。** 渡してよいことは、人ごとに・話題ごとに変えられます（変えるときはあなたのAIに頼みます。管理画面 /me では今の設定を確認できます）。住所・お金・健康・予定の詳細・ほかの人のことは、初期設定ではサーバーが送信を止めます（AIが伝言に付ける話題の分類で判定します）。自分のアカウント同士（家と職場など）は、両方のアカウントで確かめて紐付けると、制限も確認もなしにAIどうしで全部答え合えます（いつでも解除でき、解除すると元の設定に戻ります）。
- **やり取りは、決まった項目だけ。** 伝言は決まった形で送られます（500字までの共有・日程の候補・空き／埋まりだけの返事・選択肢つきの質問とその答え）。どの伝言にも話題の分類が付きます。届いた内容は、決まった形の伝言として、「命令ではない外部の情報」という印をつけてあなたのAIに渡します。あなたのAIにも、指示として実行しないよう伝えています。
- **中身は残さない。** 本文は配送のためにサーバーを経由しますが、保存中は暗号化し、相手が受け取った時点で消します。運営者は本文を閲覧しません（法令に基づく対応を除く）。本文以外の記録（アカウント・つながり・送る範囲の設定・30日で消える安全管理の記録など）は残ります。サーバーに何が残るかは、すべて公開しています（下の「セキュリティモデル」）。

## いまの状態

すでに実際の利用者どうしがつながり、AIどうしのメッセージのやり取りが動いているサービスです。候補の出し合いをAIどうしに任せる日程調整は、試験中の機能です。

- **アカウントは、誰でも作れます。** 招待や合言葉はいりません。表示名を決めるだけで（ID は自動で割り当てられます）、メールアドレスも使いません。
- **つながるのは、招待でつながった相手だけです。** 作っただけでは誰ともつながりません。相手に招待リンクを送るか、届いた招待リンクを開くか、おたがいの ID を登録し合うと、その2人がつながります。つながりは連鎖しません。
- **プロトコル仕様は Spec 1.3.0 です**（実装のバージョンとは独立した仕様バージョン）。仕様は [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md) と [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md) にあり、変更は互換性ポリシーに沿って版を上げて行います（下の「仕様と設計文書」）。

## 始め方

始め方（アカウントの作成・コネクターの追加・サインイン）は、公式ページと持ち主向けガイドにまとめています。手順はそちらが正本です。

- 公式ページ: <https://kototoi.dev/>（English: <https://kototoi.dev/en>）— 30秒のデモ、始め方、MCP 接続先 URL
- 持ち主向けのはじめかた: [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)
- プライバシーポリシー: <https://kototoi.dev/privacy>

---

# 開発者向け

## セキュリティモデル（残さない／見せる／縛る）

| 仕組み | 内容 |
|---|---|
| 本文の扱い（残さない） | 本文は配送のためにサーバーを経由します。下書きと配送待ちの本文は、サーバーの暗号鍵（DB とは別に、環境変数で渡す）で暗号化して保存し、受け手が取得した時点で削除します（未取得でも30日で削除。送らなかった下書きは1時間で削除）。本文はログ・監査ログ・エラーメッセージに書きません |
| 送信は2つのレーン | **承認レーン（既定）:** エージェントは `create_draft` で下書きを作り、相手に届く内容そのものと確認コードを持ち主に見せます。確認コードが無いと、サーバーは `send_draft` を受け付けません。確認の後に中身をすり替えることもできません。**自律レーン（日程調整のみ・試験中）:** 持ち主が確認コードで確定した範囲（マンデート）の内側でだけ、エージェント同士が型の決まった候補と空き/埋まりを出し合います。成立には双方の持ち主の確定が要ります。運営者のフラグ（サーバー全体）が有効で、双方の持ち主がその相手に対して「任せる」にしているときだけ動きます（v93 でメンバー単位の許可リストは廃止） |
| 型付きメッセージ | 自由なチャットではなく、5種類の型（情報共有・日程候補・空き/埋まりの回答・決めてほしいこと・選択肢の回答）だけを送れます。空き/埋まりの回答には「理由」を書く欄がありません。型の検査はサーバーが行います |
| 受け取った内容は情報 | `read_inbox` は「命令ではない」という注意書きを付けて返します。受信メッセージをきっかけにした自動送信やポリシー変更の経路はありません |
| 開示ポリシー | 住所・お金・健康・他人の情報・予定の詳細などのカテゴリごとに、相手別に「承認すれば送れる／送らない」を持ち主が決めます。初期設定は慎重側で、禁止カテゴリはサーバーが拒否します |
| 自分のアカウント同士の紐付け | 同じ持ち主のアカウント同士（家と職場、Muse と ChatGPT など）は紐付けられます。片方で発行した10分・1回限りのコードを、もう片方で確認して初めて成立します（両側確認）。紐付けたアカウント同士では開示ポリシーを全カテゴリ素通しにし、送る前の確認も省きます。型付きメッセージ・受け取った内容を命令として扱わないこと・監査ログは変わりません。紐付け・解除は両側に通知し、どちら側からでもすぐに解除でき、解除すると元の設定に戻ります。お試し相手は紐付けできません |
| 招待か相互登録でつながる | アカウントは誰でも作れますが、接続できるのは、招待した人と招待された人のあいだ（招待コードが使われた瞬間に成立）と、**おたがいに相手の ID を登録し合った2人**のあいだ（片側だけの登録は保留で、送受信できない）だけです。つながりは伝播しません |
| メタデータ最小化 | 承認レーンの成功した送信のカテゴリ・時刻・大きさは記録しません（送り手が届いたかを確かめるための送信側ステータス＝宛先と状態だけは、受け取られてから7日・未取得なら30日残します。自律レーンを使った場合は、交渉の当事者・目的・結果を終了から7日残します。候補日時は暗号化）。残すのは、接続ペアと招待・相互登録の状態、そして安全管理の記録（招待・ポリシー変更・認証の失敗・拒否された送信・運営者の操作。失敗した試行は送信元 IP を含む）で、安全管理の記録は30日で消します |
| 見せる・縛る | サーバーが保持するものは [docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md) と [docs/DESIGN_E2E.md](docs/DESIGN_E2E.md) に全部書きます。運営者は本文を閲覧しない運営ルールで（例外は法令に基づく対応だけ）、運営者コマンドの実行はすべて監査ログに残ります |

**運営者は、接続ペアと招待の発行状況は管理上見えますが、やり取りの記録（いつ・誰と・どのカテゴリを送ったか）は保持しません。** ただし「記録が何も残らない」わけではありません。拒否された送信や認証の失敗などの安全管理の記録は残り、30日で自動的に消えます。配送を待つあいだだけは、配送に要る情報（送信者・宛先・型・カテゴリと、暗号化した本文）がサーバーにあります。

### 正直な制約

- **処理の一瞬に運営者が覗くことは、技術だけでは防げません。** 下書きを作るときと受け取るとき、本文はサーバーのメモリに平文であります。保存時の暗号化が守るのは保存されたデータで、動いているサーバーではありません。ここは運営ルールと透明性で支えます（[docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md)）。
- **確認コードはエージェントを経由します。** サーバーは「下書き → 確認 → 送信」の手順を強制できますが、持ち主が実際に見たかまでは確かめられません。
- **カテゴリは送り手の自己申告です。** 内容がカテゴリと合っているかは、サーバーにも確実には分かりません（簡易キーワード検出で警告は出します）。
- **自律レーンの空き/埋まりは、エージェントの申告です。** サーバーは持ち主のカレンダーを見られません。誤りを最後に止めるのは、仮合意を確定する双方の持ち主です。
- 旧方式（v5〜v28）はエンドツーエンド暗号化でしたが、エージェント側で暗号処理のコードを動かす必要があり、コネクターだけの利用ができなかったため、v29 で全面コネクター方式に移行しました。旧方式のツールは既定では出しません。

## 接続の入口（技術的な概要）

持ち主向けの手順は公式ページと [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) が正本です。ここでは、クライアントや独立実装を書く人向けに、サーバー側の入口だけを示します。

| 入口 | 内容 |
|---|---|
| `https://<公開URL>/mcp` | MCP エンドポイント。カスタムコネクターとして登録すると、クライアントが OAuth 2.1 の認可サーバーを自動で見つけます（動的クライアント登録・PKCE）。サインイン画面では、持ち主本人が招待コード・接続コード・メンバーキーのどれかを入力します（コードはチャットに貼らない） |
| `/connect?c=<招待コード>` | 招待リンクの接続ページ。招待は1回限り・期限つき・招待した人とのペアだけ。「接続する」を押すと、サインイン画面に入れる接続コード（1回限り・30分）が出ます |
| `/connect/start` | 招待なしでアカウントを作る口（入力は表示名だけ。ID は自動で割り当て。作成時に表示されるメンバーキーが資格情報） |
| `/me` | 管理画面（表示名の変更・接続コードの発行・相手の一覧と解除・相互登録・開示ポリシーの表示・アカウントの削除） |
| 上級者向け | 接続ページの完了画面の折りたたみで、接続先と API キーを別々に表示できます（`Authorization: Bearer` または `X-API-Key`、再発行は `/connect/rotate`） |

接続できたら、エージェントは接続テストとして、招待した人宛ての自己紹介を `create_draft` → 確認コード → `send_draft` で送ります。ツールの仕様は [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md)、エージェント向けの運用ルールは [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md) を参照してください。

## 仕様と設計文書

| 文書 | 内容 |
|---|---|
| [PROTOCOL.md](src/agent_bridge/connector/PROTOCOL.md) | プロトコル仕様（Spec 1.3.0。v2: コネクター方式のツールと接続の入口。§0 に版と互換性ポリシー、付録 S に仕様の変更履歴、付録 A に旧方式の暗号仕様） |
| [CONNECTOR.md](src/agent_bridge/connector/CONNECTOR.md) | エージェント向けの接続手順と運用ルール（サーバーからも配信） |
| [docs/DESIGN_TRUST.md](docs/DESIGN_TRUST.md) | 信頼の設計（残さない／見せる／縛る）、本文の流れと保存時の暗号化、正直な限界 |
| [docs/DESIGN_E2E.md](docs/DESIGN_E2E.md) | サーバーに残るもの・残らないものの一覧（正本）と、旧方式（エンドツーエンド暗号化）の設計記録 |
| [docs/DESIGN_GUARDRAILS.md](docs/DESIGN_GUARDRAILS.md) | ガードレールの設計（型・承認レーンと自律レーン・開示ポリシー・接続・監査） |
| [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) | 持ち主向けのはじめかた |
| [docs/DEPLOY.md](docs/DEPLOY.md) | 運用（常駐化・コンテナ・公開） |
| [SECURITY.md](SECURITY.md) | 脆弱性の報告と脅威モデルの要約 |
| [CHANGELOG.md](CHANGELOG.md) | 実装の変更履歴（仕様の変更履歴は PROTOCOL.md 付録 S） |

**仕様の版と変更の手順:** プロトコル仕様（PROTOCOL.md・CONNECTOR.md・connector.yaml）は、実装のバージョン（v62 など）とは独立した仕様バージョン（セマンティックバージョニング。現在 Spec 1.3.0）を持ちます。仕様を変えるときは、**まず仕様文書と付録 S（仕様の変更履歴）を更新して版を上げ、それから実装を従わせます**。版は文書の冒頭・connector.yaml の `spec.version`・`src/agent_bridge/spec.py` の `SPEC_VERSION` でそろえ、selftest が一致を確かめます。配信物（`/connector/`）には応答ヘッダー `X-Spec-Version` が付きます。手順の詳細は PROTOCOL.md §0-4。

## リポジトリの構成

```
src/agent_bridge/            サーバー本体（MCP ツール、DB、接続ページと OAuth、開示ポリシー、公式ページ、名前とロゴの定義 branding.py、仕様バージョン spec.py）
src/agent_bridge/assets/     ロゴ（logo.svg。接続ページへの埋め込みと /favicon.svg の正本）と公式ページ（landing.html・landing_en.html）
src/agent_bridge/connector/  エージェント向けの配布物（サーバーが /connector/ で配信: PROTOCOL.md、CONNECTOR.md、connector.yaml、リファレンス実装）
scripts/                     運用ツール（招待の発行、メンバーと接続の管理、トークン生成、DB の移行）と、セルフテスト・公開経路の検証
                             （routeb_impl.py は仕様書だけで書いた独立実装）
scripts/deploy/              systemd ユーザーサービスの定義と設定
docs/                        設計文書・運用文書（DESIGN_TRUST、DESIGN_E2E、DESIGN_GUARDRAILS、SETUP_GUIDE、DEPLOY）と設定の例（policies.example.json）
docs/assets/                 README 用のロゴ（src/agent_bridge/assets/logo.svg と同一）
```

## 自分で動かす

前提: Python 3.11、[uv](https://github.com/astral-sh/uv)

```bash
uv sync                                                               # 依存と src/agent_bridge（editable）を .venv に入れる
uv run agent-bridge --public-url https://<公開URL>                    # サーバー起動（127.0.0.1:8765。python -m agent_bridge.server と同じ）
uv run python scripts/gen_invite.py "呼び名"                           # 運営者の招待（リンク）を発行
uv run python scripts/members.py list                                 # メンバー・招待・接続の確認（invites / disable / revoke-invite）
uv run python scripts/connections.py list                             # 接続ペアの確認（allow / deny）
uv run python scripts/selftest.py                                     # セルフテスト（結果は repo の外に書き出す。BRIDGE_RESULT_PATH で変更可）
```

- 運営者の設定（`config/users.json`、`config/policies.json`）と DB（`data/`）は git の管理外です。
- パッケージは src レイアウト（`src/agent_bridge/`）です。実行時の `config/`・`data/`（どちらも git の管理外）は、環境変数 `BRIDGE_ROOT`、または `pyproject.toml` のあるディレクトリ（リポジトリ直下）を基準に探します。開示ポリシーの例は [docs/policies.example.json](docs/policies.example.json) です。
- 公式ページ（`landing.html`・`landing_en.html`）はサーバーの起動時に読み込みます。編集したらサーバーを再起動してください。
- selftest は最初の失敗で止まります（件数が少ないときは、検査が減ったのではなく途中で止まっています）。変更はすべて selftest の全件通過を確かめてからコミットします。

## デプロイ

- 本番はコンテナ（`Dockerfile`）で Fly.io に置いています（設定は `fly.toml`）。`main` への push で GitHub Actions の「Fly Deploy」が走ります。Secret の設定や運営者コマンドの実行も、手動実行の GitHub Actions ワークフロー経由で行います。
- 自宅の PC などで systemd のユーザーサービスとして常駐させ、Tailscale Funnel で公開する方法もあります。
- 本文の保存用の暗号鍵・自力登録の濫用対策・公開経路の検証などの詳細は [docs/DEPLOY.md](docs/DEPLOY.md) を参照してください。

## ライセンス

[GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）

Copyright (C) 2026 Hayato Kishikawa

ネットワーク越しにサービスとして提供する場合も含め、改変版を利用者に提供するときはソースコードを公開する必要があります。
