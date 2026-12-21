<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · [한국어](README.ko.md) · **日本語**

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve は Linux サーバーの脆弱なパッケージを見つけて緊急度の順に並べ、サーバーがすでに使っているリポジトリから修正版をインストールします。パッチ後にサービスが動かなくなった場合は、自動で以前のバージョンに戻します。

> **状況：開発初期。** 脆弱性の検出、管理サーバー、単一サーバーでのパッチとロールバック、段階的な展開は動作します。パッチと 2 種類のロールバック（手動・自動）は、変更のたびに下記の対応ディストリビューションのコンテナで自動テストしており、実際の Ubuntu 24.04・AlmaLinux 9 検証用サーバーでも確認しました（サーバー 3 台での段階的な展開を含む）。**本番サーバーではまだ使用していません。** 本番環境ではまだ使わないでください。

## デモ

Ubuntu 24.04 での実際の実行画面です（時間は短縮）。scve が脆弱な nginx を見つけてパッチを当て、パッチ後のサービス確認が失敗すると、自動で以前のバージョンに戻します。

![scve デモ：パッチ、確認の失敗、自動ロールバック](docs/media/demo-rollback.svg)

セキュリティ担当者向けの Web 管理画面です（検証用サーバー 3 台で実際に動かしたデータ）。ライトテーマでは、今日の作業、承認待ち、2 段階を経て完了した段階的配布、サーバー 1 台のステップごとの記録、ロールバック、パッチポリシーを順に表示します。

![scve 管理画面、ライトテーマ](docs/media/manager-light.gif)

ダークテーマでは、緊急停止をオンにすると全画面に帯が表示される様子、ヘルスチェック失敗で停止しロールバックした配布、ロールバック一覧、サーバーのパッチ設定と保留、緊急停止の解除を表示します。

![scve 管理画面、ダークテーマ](docs/media/manager-dark.gif)

## インストール

Debian / Ubuntu：

```sh
curl -fsSL https://kwl3434.github.io/scve/scve-archive-keyring.gpg | sudo tee /usr/share/keyrings/scve-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/scve-archive-keyring.gpg] https://kwl3434.github.io/scve/apt stable main" | sudo tee /etc/apt/sources.list.d/scve.list
sudo apt update && sudo apt install scve
```

RHEL / Rocky Linux / AlmaLinux：

```sh
sudo curl -fsSL -o /etc/yum.repos.d/scve.repo https://kwl3434.github.io/scve/scve.repo
sudo dnf install scve
```

パッケージは `/usr/bin/scve` と systemd ユニット `scve-agent.service`、`scve-server.service` をインストールします。ユニットはエージェントの登録または最初の管理者の作成まで有効になりません。社内リポジトリに `.deb`/`.rpm` を置けば、scve 自体も他のパッケージと同じように配布・更新できます。

## ダウンロード

Linux（amd64、arm64）と Windows（amd64）向けの実行ファイルは [Releases](https://github.com/kwl3434/scve/releases) にあります。`SHA256SUMS` でファイルを確認できます。

## できること

- **検出** — インストール済みパッケージ（dpkg、rpm、CycloneDX SBOM）を読み、OSV の脆弱性情報と照合します。
- **優先度付け** — CISA KEV（実際に悪用されているか）と FIRST EPSS（悪用される確率）をもとに、*緊急*・*高*・*通常* と対応期限を決めます。
- **パッチ** — apt または dnf/yum で修正版をインストールします。社内リポジトリを優先し、公式リポジトリはサーバーから到達でき、許可した場合のみ使います。 脆弱性を修正する最も低いバージョンを選びます。リポジトリにすべての修正版がない場合は、到達できる最も高い修正版までインストールし、残りはリポジトリへの取り込みが必要と表示します。
- **ロールバック** — パッチの前後でサービスを確認します（systemd の状態、ポート、HTTP、独自のコマンド）。確認に失敗すると以前のバージョンに戻します。データベースなどデータを持つサーバーは自動では戻さず、担当者の確認が必要と表示します。
- **管理** — セキュリティ担当者向けの Web 管理画面（日本語・英語・韓国語）と、各サーバーのエージェント。管理サーバーが各サーバーに任意のコマンドを実行させることはできません。
- **段階的な展開と承認** — 優先度やグループごとにパッチポリシーを設定し、計画を承認（または開始時刻を予約）して、メンテナンス時間帯の中で署名済みジョブを段階的（カナリア → 10% → 50% → 全体）に展開します。1 台でも失敗すると展開を中断して自動ロールバックと保留を行い、緊急停止で新しいジョブを即座に止められます。各ホストで明示的にパッチ適用を許可した場合のみ実行されます。
- **閉域網** — 脆弱性情報はダウンロードの代わりにファイルから取り込めます。

## 対応する Linux ディストリビューション

変更のたびに、systemd が動くコンテナで以下のディストリビューションをテストします：doctor、脆弱性データ、スキャン、そしてリポジトリに nginx のバージョンが 2 つ以上あれば、パッチ・手動ロールバック・ヘルスチェック失敗後の自動ロールバック。

| ディストリビューション | バージョン | コンテナでのテスト |
|---|---|---|
| Debian | 12, 13 | パッチと 2 種類のロールバック |
| Ubuntu | 22.04, 24.04, 26.04 | パッチと 2 種類のロールバック |
| AlmaLinux | 8, 9, 10 | パッチと 2 種類のロールバック |
| Rocky Linux | 8, 9, 10 | 9, 10：パッチと 2 種類のロールバック · 8：スキャンのみ（nginx のバージョンが 1 つのみ） |
| RHEL | 8, 9, 10 | UBI 9 イメージ：スキャンのみ（nginx のバージョンが 1 つのみ）、サブスクリプション済み RHEL ホストでは未検証 |

Fedora や Oracle Linux などのその他のディストリビューションは、`scve doctor` と `scve scan` が理由を示して拒否します。詳細：[ディストリビューションテスト](test/distros/README.md)

## ビルド

Go が必要です（バージョンは `go.mod` を参照）。Web 管理画面は実行ファイルに組み込み済みです。

```sh
go build -o scve ./cmd/scve
```

Web 管理画面を作り直す場合：`cd web && npm ci && npm run build`

## クイックスタート

```sh
# 1. 脆弱性情報を取得（オフラインのサーバーでは scve db import ファイル）
scve db update

# 2. このサーバーを確認
scve doctor
scve scan

# 3. パッチで何が変わるかを事前に確認（何も変更しません）
sudo scve fix --plan

# 4. パッチ（サービス確認に失敗すると自動でロールバック）
sudo scve fix

# 直前のパッチを戻す、過去のパッチ一覧
sudo scve rollback --last
scve tx list
```

管理サーバーとエージェント：

```sh
scve serve init-admin
scve serve --listen :8443
sudo scve agent enroll --server https://manager:8443 --token トークン --allow-patch
# 登録済みホストで後からパッチ適用を有効・無効にする場合：
# sudo scve agent allow-patch on
sudo scve agent run
```

すべてのオプションは `scve` だけを実行すると表示されます。`--lang ja` を付けると日本語で表示します。

### `scve fix` の終了コード

| コード | 意味 |
|---|---|
| 0 | パッチ適用、すべての確認に合格 |
| 2 | 対象なし |
| 3 | 何も変更する前に拒否 |
| 4 | 確認に失敗し、以前のバージョンに戻した |
| 5 | ロールバック失敗、または担当者の確認が必要 |
| 1 | その他のエラー |

## ドキュメント

- [ユーザーマニュアル](docs/manual/ja/README.md)：インストール、脆弱性情報、サーバーの確認、パッチとロールバック、管理サーバーとエージェント、段階的な展開、トラブルシューティング

## ライセンス

[PolyForm Internal Use License 1.0.0](LICENSE)。社内業務のためであれば無料で使用・改変できます。scve の販売、他社へのサービス提供、他製品への組み込みには別途商用ライセンスが必要です。GitHub からご連絡ください。
