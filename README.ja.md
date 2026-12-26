<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · [한국어](README.ko.md) · **日本語** · [繁體中文](README.zh-TW.md)

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve は Linux サーバーの脆弱なパッケージを見つけて緊急度の順に並べ、サーバーがすでに使っているリポジトリから修正版をインストールします。パッチ後にサービスが動かなくなった場合は、自動で以前のバージョンに戻します。Windows Server のセキュリティ更新のインストールや、修正したイメージの Kubernetes へのデプロイもでき、その場合も確認に失敗すると元に戻します。

> **状況：** 脆弱性の検出、管理サーバー、自動ロールバック付きのパッチ、段階的な展開まで完成しており、**十分にテストしています。** 変更のたびに 12 の Linux ディストリビューションで実際のアプリ 6 つ（nginx、Apache、OpenSSL、curl、Java、Node.js）を使い、パッチ、手動ロールバック、ヘルスチェック失敗後の自動ロールバックをテストしています。複数のホストにまたがる段階的な展開も、実際の Linux ホストでテストしました。Windows Server の更新と Kubernetes へのデプロイは後から追加した機能で、テスト範囲はまだ限られています。[検証環境](#対応ディストリビューションと検証環境)をご覧ください。
>
> **本番サーバーへの導入をお考えなら、お手伝いします。** インストール、ヘルスチェックの設定、最初の展開までサポートできます：[Issue でお問い合わせ](https://github.com/kwl3434/scve/issues/new?template=1-install-support.yml)

## デモ

Ubuntu 24.04 での実際の実行画面です（時間は短縮）。scve が脆弱な nginx を見つけてパッチを当て、パッチ後のサービス確認が失敗すると、自動で以前のバージョンに戻します。

![scve デモ：パッチ、確認の失敗、自動ロールバック](docs/media/demo-rollback.svg)

最初のサーバー登録から、問題のあるパッチを元に戻すまで、Web 管理画面を実際の Linux 検証サーバー 3 台で録画しました（待ち時間は短縮）。

![scve 管理画面のデモ：サーバー登録、通知、承認、段階的な展開、自動ロールバック、緊急停止](docs/media/demo.ja.gif)

デモに登場する機能：

1. **担当チームの登録**：チーム共用のメールアドレスを入力します。
2. **サーバーの登録**：そのまま実行できる登録コマンドを担当者にメールで送ります。
3. **脆弱性の確認**：サーバーごとの脆弱性を見て、担当チームを決めます。
4. **緊急通知**：悪用が確認された脆弱性が出ると、サーバーごとの対応をまとめてチームに 1 通送ります。
5. **今日の対応**：1 つの画面で確認し、CVE ごとの詳細も見られます。
6. **承認**：人が承認するまでパッチは適用しません。
7. **段階的な展開**：まず 1 台に適用し、正常な場合だけ次へ進みます。
8. **自動ロールバック**：確認に失敗すると旧バージョンに戻し、展開を止めます。動画の失敗は試験のため意図的に起こしたものです。
9. **緊急停止**：ボタン 1 つで全サーバーの新しいパッチを止めます。
10. **ポリシーと監査ログ**：社内ルールを設定し、誰が何をしたかを記録します。

## インストール

scve には 2 つのリリースチャネルがあります（[バージョンとチャネル](#バージョンとチャネル)を参照）。以下のコマンドは **stable（正式）** チャネルをインストールします。新機能をいち早く使うには、`stable` の代わりに `edge`、`scve.repo` の代わりに `scve-edge.repo` を使ってください。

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

## バージョンとチャネル

[![stable](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fstable.json)](https://github.com/kwl3434/scve/releases/latest) [![edge](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fedge.json)](https://github.com/kwl3434/scve/releases)

| チャネル | バージョンタグ | 含まれるもの | apt | dnf |
|---|---|---|---|---|
| **stable**（正式） | `vX.Y.Z`（例：`v1.0.0`） | 正式版。同じ正式版の系列には、修正だけをパッチバージョン（`v1.0.1`）として追加します。 | `stable` | `scve.repo` |
| **edge**（新機能） | `vX.Y.Z-beta.N`、`vX.Y.Z-rc.N`（以前は `-alpha.N`） | 新機能を準備でき次第いち早く提供します。正式版に入る前に変わることがあります。 | `edge` | `scve-edge.repo` |

バージョン番号は[セマンティック バージョニング](https://semver.org/lang/ja/)に従います：互換性のない変更は MAJOR、新機能は MINOR、修正は PATCH。1.0.0 より前は MINOR バージョンでも動作が変わることがあり、その場合はリリースノートに記載します。[Releases](https://github.com/kwl3434/scve/releases) では正式版が *Latest*、edge 版が *Pre-release* と表示されます。上のバッジは各チャネルの最新バージョンを常に表示します。 **edge は自動でリリースされます：** scve 自体の変更（ドキュメントやテストのみの変更を除く）が `main` にマージされるたびに、次の edge バージョン（`v0.4.0-beta.1`、`v0.4.0-beta.2`、…）とパッケージが公開されます。ただし、その変更のすべてのテストに合格した後に限ります。正式（stable）版は手動でリリースします。apt と dnf のリポジトリに置くのは最新の正式版 10 個と edge 版 5 個だけで、すべてのバージョンは Releases に残ります。

## ダウンロード

Linux（amd64、arm64）と Windows（amd64）向けの実行ファイルは [Releases](https://github.com/kwl3434/scve/releases) にあります。`SHA256SUMS` でファイルを確認できます。

## できること

- **検出** — インストール済みパッケージ（dpkg、rpm、CycloneDX SBOM）を読み、OSV の脆弱性情報と照合します。 `--libraries` を付けると、アプリケーションに含まれる Python、Node.js、Go、Java のライブラリも検出します（検出のみ）。 `--containers` を付けると、ホストで実行中のコンテナ（Docker、Podman、containerd、CRI-O）も読み取ります（検出のみ）。
- **優先度付け** — CISA KEV（実際に悪用されているか）と FIRST EPSS（悪用される確率）をもとに、*緊急*・*高*・*通常* と対応期限を決めます。
- **パッチ** — apt または dnf/yum で修正版をインストールします。社内リポジトリを優先し、公式リポジトリはサーバーから到達でき、許可した場合のみ使います。 脆弱性を修正する最も低いバージョンを選びます。リポジトリにすべての修正版がない場合は、到達できる最も高い修正版までインストールし、残りはリポジトリへの取り込みが必要と表示します。
- **ロールバック** — パッチの前後でサービスを確認します（systemd の状態、ポート、HTTP、独自のコマンド）。確認に失敗すると以前のバージョンに戻します。データベースなどデータを持つサーバーは自動では戻さず、担当者の確認が必要と表示します。
- **管理** — セキュリティ担当者向けの Web 管理画面（日本語・英語・韓国語・繁体字中国語）と、各サーバーのエージェント。管理サーバーが各サーバーに任意のコマンドを実行させることはできません。v0.9.0 以降、管理サーバーは root ではなく専用ユーザーで動作し、コマンド 1 つで[バックアップと復元](docs/manual/ja/README.md#管理サーバーのバックアップと復元)ができ、ユーザーは自分のパスワードを変更し、認証アプリを使う [2 段階認証](docs/manual/ja/README.md#2-段階認証)を有効にできます。
- **段階的な展開と承認** — 優先度やグループごとにパッチポリシーを設定し、計画を承認（または開始時刻を予約）して、メンテナンス時間帯の中で署名済みジョブを段階的（カナリア → 10% → 50% → 全体）に展開します。1 台でも失敗すると展開を中断して自動ロールバックと保留を行い、緊急停止で新しいジョブを即座に止められます。各ホストで明示的にパッチ適用を許可した場合のみ実行されます。
- **Windows Server** — Windows Server 2016～2025 で不足しているセキュリティ更新を検出します。担当者が承認すると累積更新プログラムをインストールして再起動し、ヘルスチェックに失敗した場合は更新を削除します。Windows ではすべての更新を削除できるとは限らないため、先にスナップショットまたはバックアップを作成してください。
- **Kubernetes** — 修正したイメージを Deployment、StatefulSet、DaemonSet にデプロイして監視し、正常な状態が続かない場合は以前のイメージに戻します。`scve k8s redeploy` コマンドまたは Web 管理画面（v0.8.0 以降）から実行できます。管理サーバーはクラスターへのアクセス権を持ちません。登録済みの Linux ホスト 1 台が代わりに `kubectl` を実行し、そのホストでデプロイを許可した場合のみ動作します。v0.9.0 以降、そのホストが受け付けるのは、コンテナがすでに使っているリポジトリか、許可した場所のイメージだけです。
- **閉域網** — 脆弱性情報はダウンロードの代わりにファイルから取り込めます。

## 対応ディストリビューションと検証環境

対応：Debian 12・13、Ubuntu 22.04・24.04・26.04、RHEL・AlmaLinux・Rocky Linux 8・9・10（amd64・arm64 バイナリを提供、テストは amd64）。Fedora や Oracle Linux などのその他のディストリビューションは、`scve doctor` と `scve scan` が理由を示して拒否します。

Windows Server 2016、2019、2022、23H2、2025（amd64）：OS の更新のみ対応し、アプリケーション、.NET、SQL Server は対象外です。

### 変更ごとの自動テスト

すべてのプルリクエストと `main` への変更で次を実行します。

- **単体テスト**（`go vet`、`go test`）と管理画面のテスト、Linux arm64 向けビルド
- **パッケージ：** `.deb` をビルドし、GitHub Actions のランナーにインストールして削除。実行中の管理サーバーとエージェントを再起動なしでアップグレード。続けて管理サーバーをバックアップし、削除してから復元
- **ライブラリとコンテナ：** 古い Python、Node.js、Go、Java のライブラリと、Docker・Podman で実行した古い公開イメージを検出できることを確認
- **Windows Server 2022・2025：** GitHub Actions のランナーで不足している更新を検出し、管理サーバーとサービスとして登録したエージェント経由でも確認（このテストでは更新をインストールしません）
- **Kubernetes：** 実際のクラスター（kind）で、正常なイメージはデプロイして元に戻し、問題のあるイメージは自動で元に戻ることを確認。Deployment は実際の管理サーバーとエージェント経由でもテストし、途中でエージェントを強制終了します。
- **コンテナ内の実際のディストリビューション：** 以下の各ディストリビューションを、新しい GitHub Actions ランナー（Ubuntu、amd64）上の特権 Docker コンテナで systemd とともに起動します。6 つのアプリを**そのディストリビューションのリポジトリにある最も古いバージョン**でインストールします：nginx、Apache（`apache2`/`httpd`）、OpenSSL、curl、Java（Debian 12 は OpenJDK 17、それ以外は 21）、Node.js（RHEL 系 8・9 は最新のモジュールストリーム nodejs:26）。続いて `scve doctor`、`scve db update`（そのディストリビューションの実際の OSV データ）、`scve scan` を実行し、アプリごとに `scve fix --plan`、ヘルスチェック付きの `scve fix`（nginx・Apache はサービスと Web ページ、それ以外はコマンド実行）、手動の `scve rollback --last`、インストール後にわざと失敗するヘルスチェックで起こす**自動ロールバック**をテストします。どちらのロールバックも古いバージョンと正常に動くアプリを復元できれば合格です。

最新の結果です。`main` が変わるたび、そして週に 1 回（scve が変わらなくてもリポジトリは変わるため）自動で更新されます。セルにマウスを重ねるとバージョンが表示され、[バージョン付きの表](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)と[テストの実行記録](https://github.com/kwl3434/scve/actions/workflows/distros.yml?query=branch%3Amain)も見られます。

[![最新のディストリビューションテスト結果](https://raw.githubusercontent.com/kwl3434/scve/test-results/distros/results.svg)](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)

✓ 計画・パッチ・手動ロールバック・自動ロールバックに合格 · – リポジトリにバージョンが 1 つしかなく、パッチ対象なし · ○ 新しいバージョンはあるが、OSV データにインストール済みバージョンのアドバイザリがないため、scve は正しく「修正対象なし」と判断 · ✗ 失敗

このテストで実際のバグを見つけて修正しました：AlmaLinux 8 のモジュールストリーム（nginx:1.14 と 1.22）、RHEL 系の Node.js ストリーム（nodejs:26）、8 系で dnf のロールバックが新しい推奨パッケージ（openssl-pkcs11）を入れてしまう問題。詳細：[ディストリビューションテスト](test/distros/README.md)

scve を構成するコードと開発ツールに既知の脆弱性がないか、週に 1 回と依存関係の変更時に検査します（`govulncheck`、`npm audit`）。

### 実機でのテスト

WSL 2 の Linux ホスト（Windows 11）で：

- Ubuntu 24.04・AlmaLinux 9：nginx のパッチ、手動ロールバック、ヘルスチェック失敗後の自動ロールバック
- 管理サーバーによる 3 台での段階的な展開（Ubuntu 24.04 が 2 台、AlmaLinux 9 が 1 台）：カナリアの後に次の段階、複数台の同時進行、ヘルスチェック失敗時にそのホストのロールバック・展開の停止・保留
- nginx の修正版の多くが欠けたリポジトリを使う Rocky Linux 9.8：到達できる最も高い修正版までパッチし、残りはリポジトリへの取り込みが必要と表示、手動・自動ロールバック
- 署名付き apt・dnf リポジトリから Ubuntu・AlmaLinux への scve のインストール

仮想 Windows Server 2022（Server Core、Hyper-V）で、管理サーバー経由：

- 累積更新プログラムを承認してインストールし、再起動後に適用を確認
- 再起動後にテスト用サービスが失敗すると、更新を削除して再び再起動し、展開を停止。以前のビルドとサービスが正常に戻ったことを確認

まだテストしていないもの：サブスクリプション済み RHEL ホスト、arm64 ホスト、2022 以外の Windows Server での再起動を伴う更新のインストールと削除、WSUS、マネージド Kubernetes クラスター（EKS、AKS、GKE など）、CRI-O。SUSE は対応予定です。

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

管理サーバーを動かしたままバックアップする（v0.9.0 以降。ジョブに署名する鍵が含まれるため、ファイルは安全に保管してください）：

```sh
sudo scve serve backup /root/scve-backup.tar.gz --data /var/lib/scve-server
```

修正したイメージを Kubernetes にデプロイする（`kubectl` が使えるコンピューターならどこでも）：

```sh
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
scve k8s undo ID
```

クラスターごとに登録済みの Linux ホスト 1 台を決め、管理画面からデプロイする場合（v0.8.0 以降）は、そのホストで実行します：

```sh
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
sudo scve agent allow-deploy on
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

- [ユーザーマニュアル](docs/manual/ja/README.md)：インストール、脆弱性情報、サーバーの確認、パッチとロールバック、Kubernetes、管理サーバーとエージェント、パスワード、2 段階認証、バックアップ、段階的な展開、Windows Server、トラブルシューティング

## ライセンス

[Apache License 2.0](LICENSE)。scve はオープンソースです。ライセンスの条件に従えば、誰でも使用、改変、配布、販売ができ、他の製品やサービスにも組み込めます。v0.10.0-beta.2 までのリリースは PolyForm Internal Use License 1.0.0 で公開しました。
