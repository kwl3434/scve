<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · [한국어](README.ko.md) · **日本語**

# scve

scve は Linux サーバーの脆弱なパッケージを見つけて緊急度の順に並べ、サーバーがすでに使っているリポジトリから修正版をインストールします。パッチ後にサービスが動かなくなった場合は、自動で以前のバージョンに戻します。

> **状況：開発初期。** 脆弱性の検出（M1）と管理サーバー（M2）は動作します。自動パッチとロールバック（M3a）はUbuntu 24.04 と AlmaLinux 9 の検証用サーバーで動作を確認しましたが、**本番サーバーではまだ使用していません。** 本番環境ではまだ使わないでください。

## デモ

Ubuntu 24.04 での実際の実行画面です（時間は短縮）。scve が脆弱な nginx を見つけてパッチを当て、パッチ後のサービス確認が失敗すると、自動で以前のバージョンに戻します。

![scve デモ：パッチ、確認の失敗、自動ロールバック](docs/media/demo-rollback.svg)

セキュリティ担当者向けの Web 管理画面です（検証用サーバー 8 台のサンプルデータ）。ライトテーマでは、今日の作業、リスク、CVE、アップグレード、資産、リポジトリの画面を順に表示します。

![scve 管理画面、ライトテーマ](docs/media/manager-light.gif)

ダークテーマでは、緊急キューの絞り込み、サーバーの検索と詳細、例外管理、監査ログ、韓国語への言語切り替えを表示します。

![scve 管理画面、ダークテーマ](docs/media/manager-dark.gif)

## ダウンロード

Linux（amd64、arm64）と Windows（amd64）向けの実行ファイルは [Releases](https://github.com/kwl3434/scve/releases) にあります。`SHA256SUMS` でファイルを確認できます。

## できること

- **検出** — インストール済みパッケージ（dpkg、rpm、CycloneDX SBOM）を読み、OSV の脆弱性情報と照合します。
- **優先度付け** — CISA KEV（実際に悪用されているか）と FIRST EPSS（悪用される確率）をもとに、*緊急*・*高*・*通常* と対応期限を決めます。
- **パッチ** — apt または dnf/yum で修正版をインストールします。社内リポジトリを優先し、公式リポジトリはサーバーから到達でき、許可した場合のみ使います。
- **ロールバック** — パッチの前後でサービスを確認します（systemd の状態、ポート、HTTP、独自のコマンド）。確認に失敗すると以前のバージョンに戻します。データベースなどデータを持つサーバーは自動では戻さず、担当者の確認が必要と表示します。
- **管理** — セキュリティ担当者向けの Web 管理画面（日本語・英語・韓国語）と、各サーバーのエージェント。管理サーバーが各サーバーに任意のコマンドを実行させることはできません。
- **閉域網** — 脆弱性情報はダウンロードの代わりにファイルから取り込めます。

対応：Debian、Ubuntu、RHEL、Rocky Linux、AlmaLinux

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
scve agent enroll --server https://manager:8443 --token トークン
scve agent run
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

- [M1 — 検出](docs/spec/m1-find.md)
- [M2 — サーバーと管理画面](docs/spec/m2-server.md)
- [M3 — パッチとロールバック](docs/spec/m3-patch.md)

## ライセンス

[PolyForm Internal Use License 1.0.0](LICENSE)。社内業務のためであれば無料で使用・改変できます。scve の販売、他社へのサービス提供、他製品への組み込みには別途商用ライセンスが必要です。GitHub からご連絡ください。
