[English](../en/README.md) · [한국어](../ko/README.md) · **日本語**

# scve ユーザーマニュアル

## 1. scve でできること

scve は、システム管理者やセキュリティ担当者が Linux サーバーの脆弱なパッケージを見つけ、優先度を判断し、安全にパッチ適用するためのツールです。

現在利用できる機能は次のとおりです。

- **脆弱なパッケージの検出:** インストール済みパッケージ（`dpkg`、`rpm`、または CycloneDX JSON SBOM）を読み取り、OSV の脆弱性データと照合します。
- **優先度付け:** CISA KEV（実際の悪用確認）、FIRST EPSS（悪用確率）、CVSS スコアをもとに、各項目を `緊急 (urgent)`、`高 (high)`、`通常 (normal)` に分類し、対応期限を設定します。
- **リポジトリ提供状況の確認:** サーバーの `apt` または `dnf`/`yum` のリポジトリ設定とローカルキャッシュを確認し、修正版が内部リポジトリにあるか、外部リポジトリのみか、取り込みが必要かを判定します。
- **単一サーバーでのパッチ適用とロールバック:** 変更内容を事前に確認し、旧バージョンのパッケージを保存してから許可されたリポジトリより更新をインストールします。影響するサービスを再起動して一定時間（soak）ヘルスチェックを行い、失敗した場合は自動で元のバージョンに戻します。
- **管理サーバーとエージェント:** 複数サーバーのインベントリを HTTPS で集約し、日本語・英語・韓国語対応の Web 管理画面で管理できます。ロール別権限、チーム担当、例外管理、通知、監査ログを備えています。
- **閉域網対応:** インターネットからダウンロードする代わりに、オフラインのアーカイブから脆弱性データを取り込めます。

### 今後の予定

- **管理サーバーからの段階的ロールアウト（リング展開）:** 予定。
- **分離ネットワーク向けリレー（`scve relay`）:** 予定。
- **Windows ホスト対応:** 予定。

---

## 2. 要件と対応システム

### 対応 Linux ディストリビューション

| ディストリビューション | パッケージ管理ツール | OSV エコシステム表記 |
|---|---|---|
| Debian | `dpkg` / `apt` | `Debian:<メジャー>`（例: `Debian:12`） |
| Ubuntu（`.04` および `.10` リリース） | `dpkg` / `apt` | `Ubuntu:22.04:LTS`、`Ubuntu:24.04:LTS`、`Ubuntu:24.10` |
| Red Hat Enterprise Linux | `rpm` / `dnf` または `yum` | `Red Hat:enterprise_linux:<メジャー>`（例: `Red Hat:enterprise_linux:9`） |
| Rocky Linux | `rpm` / `dnf` または `yum` | `Rocky Linux:<メジャー>`（例: `Rocky Linux:9`） |
| AlmaLinux | `rpm` / `dnf` または `yum` | `AlmaLinux:<メジャー>`（例: `AlmaLinux:9`） |

### 機能ごとの要件

- **スキャン（`scve scan`、`scve doctor`）:** `/etc/os-release`（または `/usr/lib/os-release`）、パッケージ情報（`/var/lib/dpkg/status` または `rpm -qa`）、リポジトリ設定、ローカルリポジトリキャッシュの読み取り権限が必要です。
- **パッチ適用とロールバック（`scve fix`、`scve rollback`）:**
  - Linux のみ対応し、`root` 権限が必要です。
  - `apt`（`dpkg-query`、`apt-get`）、`dnf`（4 または 5）、または `yum` が必要です。
  - `systemd`（`systemctl`、`systemd-run`）が必要です。
  - 任意: 再起動が必要なサービスを自動検出するには `needrestart`（Debian/Ubuntu）または `needs-restarting`（RHEL 系）を導入してください。未導入の場合は `/etc/scve/checks.json` に定義されたサービスのみ再起動します。
  - `/var/lib/scve` に十分な空き容量（`ダウンロードサイズ × 2 + 200 MiB`）が必要です。
- **管理サーバー（`scve serve`）:** SQLite データベース（`scve.db`）、TLS 証明書、脆弱性データを保存する書き込み可能なディレクトリが必要です。
- **表示言語:** CLI は英語（`en`）、韓国語（`ko`）、日本語（`ja`）に対応します。`--lang ja` を指定するか、`SCVE_LANG`、`LC_ALL`、`LC_MESSAGES`、`LANG` を設定してください。

---

## 3. インストール

### 方法 A: リリースバイナリのダウンロード

1. [GitHub Releases](https://github.com/kwl3434/scve/releases) からアーキテクチャに合う Linux バイナリ（`amd64` または `arm64`）と `SHA256SUMS` をダウンロードします。
2. インストール前にチェックサムを確認します。

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

3. `PATH` の通った場所に配置し、バージョンを確認します。

```sh
sudo install -m 0755 scve /usr/local/bin/scve
scve version
```

### 方法 B: ソースからビルド

Go が必要です（バージョンは `go.mod` を参照してください）。Web 管理画面のファイルはバイナリに組み込み済みです。

```sh
go build -o scve ./cmd/scve
sudo install -m 0755 scve /usr/local/bin/scve
```

組み込みの Web 管理画面も再ビルドする場合は Node.js と npm が必要です。

```sh
cd web && npm ci && npm run build
cd ..
go build -o scve ./cmd/scve
```

---

## 4. 脆弱性データ

scve は 3 種類のデータを使用します。

- **OSV**（`https://storage.googleapis.com/osv-vulnerabilities/`）— ディストリビューションごとのパッケージ脆弱性情報
- **CISA KEV**（`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`）— 既知の悪用された脆弱性リスト
- **FIRST EPSS**（`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`）— 悪用確率スコア

### データの保存場所

scve は次の順でデータディレクトリを決定します。

1. `--data DIR` オプション
2. `SCVE_DATA` 環境変数
3. `/var/lib/scve`（書き込み可能な場合）
4. ユーザー設定ディレクトリ（Linux では `~/.config/scve`）

データディレクトリには次のファイルが保存されます。

- `osv/<ディストリビューション>.zip`（例: `osv/Debian.zip`、`osv/Ubuntu.zip`、`osv/AlmaLinux.zip`）
- `kev.json`
- `epss.csv`
- `meta.json`（更新日時、サイズ、SHA-256 ハッシュ、対象リリース一覧）

### オンライン更新

HTTPS 接続できるサーバーで、現在の OS リリース向けデータを取得します。

```sh
sudo scve db update
```

オフライン配布用バンドルの作成や管理サーバー向けに、特定のエコシステムを指定して取得することもできます。

```sh
scve db update --data ./vulndb --ecosystem Debian:12 --ecosystem Ubuntu:24.04:LTS --ecosystem "Rocky Linux:9"
```

保存済みファイル、更新日時（UTC）、サイズ、SHA-256 を確認します。

```sh
scve db status
```

### 閉域網でのオフライン取り込み

1. インターネット接続がある端末で必要なエコシステムを取得し、ZIP にまとめます。

```sh
scve db update --data ./bundle --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
cd bundle && zip -r ../vulndb-bundle.zip osv kev.json epss.csv
```

2. `vulndb-bundle.zip`（またはディレクトリごと）を閉域網のサーバーに転送し、取り込みます。

```sh
sudo scve db import vulndb-bundle.zip --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

単一ディストリビューション向けの OSV `all.zip` のみを取り込むこともできます（既存の `kev.json` と `epss.csv` は保持されます）。なお、スキャンには `kev.json` と `epss.csv` の両方が必要です。

---

## 5. サーバーの確認

### 事前チェック（`scve doctor`）

スキャン前にサーバーの状態を確認します。

```sh
scve doctor
```

閉域網のホストでは外部 HTTPS の到達確認を省略できます。

```sh
scve doctor --offline
```

`scve doctor` は次の項目を `OK`、`WARN`、`FAIL` で表示します。

- 対応 Linux ディストリビューションの判定
- インストール済みパッケージ一覧の読み取り可否
- データディレクトリの書き込み可否
- 脆弱性データベースの有無と経過時間（48 時間超で `WARN`）
- 有効なリポジトリと配置分類（`内部`、`外部`、`場所不明`）
- ローカルリポジトリキャッシュの有無
- OSV、KEV、EPSS への HTTPS 到達性（`--offline` 指定時は省略）

終了コード: すべて問題なければ `0`、引数エラーは `2`、`FAIL` が 1 件以上あれば `3`。

### 脆弱性スキャン（`scve scan`）

稼働中の Linux サーバーをスキャンします。

```sh
scve scan
```

よく使うオプション:

```sh
# .local、.internal、.corp、.lan 以外の社内ドメインを内部リポジトリとして扱う
scve scan --internal-suffix corp.example.com

# JSON レポートをファイルに出力（パーミッション 0600）
scve scan --json --out report.json

# ローカルシステムの代わりに CycloneDX JSON SBOM をスキャン
scve scan --sbom sbom.cdx.json

# マウントしたルートと出力済み RPM 一覧をスキャン
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' > rpm-qa.txt
scve scan --root /mnt/host --rpm-list rpm-qa.txt
```

`scve scan` は脆弱性が検出されても終了コード `0` で終了します（引数エラーは `2`、実行エラーは `3`）。

### 結果の読み方

一覧は優先度 → 対応期限（UTC）→ パッケージ名 → ID の順に並びます。

#### 優先度と対応期限

| 優先度 | 判定基準 | 既定の対応期限 |
|---|---|---|
| `緊急`（`urgent`） | CISA KEV に登録済み（実際の悪用あり） | 24 時間 |
| `高`（`high`） | EPSS ≥ 0.1（10%）または CVSS 基本スコア ≥ 9.0 | 7 日 |
| `通常`（`normal`） | その他の検出項目 | 30 日 |

#### リポジトリの分類と修正版の入手先

scve は外部ミラーへ通信せず、設定ファイルの URL からリポジトリ配置を分類します。

- **内部:** プライベート IP、ループバック、リンクローカルアドレス、ドットを含まないホスト名、`.local` / `.internal` / `.corp` / `.lan` ドメイン、`--internal-suffix` で指定したドメイン
- **外部:** ディストリビューション公式ミラーおよびその他のパブリックホスト
- **場所不明:** 解析できない URL や未展開の変数が残っている場合

ローカルキャッシュ（`/var/lib/apt/lists/*_Packages`、`/var/cache/{dnf,yum}/**/repodata/*primary.xml` または `.gz`）を参照し、修正版の入手先を判定します。

| 表の表示 | JSON の値 | 意味 |
|---|---|---|
| `内部リポジトリ` | `fixable-internal` | 有効な内部リポジトリに修正版があります |
| `外部リポジトリ` | `fixable-external` | 有効な外部リポジトリにのみ修正版があります |
| `取り込みが必要` | `needs-import` | 修正版は存在しますが、このホストの有効なリポジトリにはありません |
| `修正版の情報なし` | `no-fix` | 修正版が公開されていません |

表の下には、優先度別の件数、修正版の入手先別の件数、および何件のパッケージ更新で何件の CVE を解消できるかの集計が表示されます。

#### JSON 出力

`scve scan --json` はスキーマ `scve.report/v1` の単一 JSON ドキュメントを出力します。

```json
{
  "schema": "scve.report/v1",
  "generated_at": "2026-01-15T09:00:00Z",
  "host": { "os": "Ubuntu 24.04.1 LTS", "ecosystem": "Ubuntu:24.04:LTS" },
  "db": {
    "osv_updated_at": "2026-01-15T08:00:00Z",
    "kev_updated_at": "2026-01-15T08:00:00Z",
    "epss_updated_at": "2026-01-15T08:00:00Z"
  },
  "repos": [
    { "kind": "apt", "url": "https://repo.corp.local/ubuntu", "location": "internal", "enabled": true }
  ],
  "findings": [
    {
      "package": "nginx",
      "installed_version": "1.24.0-2ubuntu7",
      "id": "CVE-2025-0001",
      "advisories": ["UBUNTU-CVE-2025-0001"],
      "fixed_version": "1.24.0-2ubuntu7.1",
      "kev": true,
      "epss": 0.42,
      "priority": "urgent",
      "due": "2026-01-16T09:00:00Z",
      "fix": "fixable-internal"
    }
  ],
  "notes": []
}
```

---

## 6. 単一サーバーでのパッチ適用とロールバック

Linux サーバー上で CLI から直接パッチを適用し、ヘルスチェックに失敗したときは自動で以前のバージョンへ戻すことができます。

### 手順 1: `--plan` で事前確認する

変更を行う前に必ず計画を確認してください。`--plan` は読み取り専用で、パッケージの変更・ダウンロード・ロック取得を行わず、ローカルの `command` チェックも実行しません。

```sh
# 修正可能なすべての脆弱性を事前確認
sudo scve fix --plan

# 優先度、CVE、パッケージを絞り込んで確認
sudo scve fix --plan --priority urgent
sudo scve fix --plan --cve CVE-2025-0001
sudo scve fix --plan --package nginx --package openssl
```

計画には次の情報が表示されます。

- 対象パッケージ（`現在 -> 更新先`）とリポジトリ種別（内部 / 外部）
- パッケージ管理ツールが依存関係として追加で変更するパッケージ
- ロールバックの可否（許可されたリポジトリから現在のバージョンを保存できるか）
- 再起動予定のサービス（追加の対象はインストール後に検出）
- スキップされた項目と理由（例: `取り込みが必要`、`修正版の情報なし`）

`--json` を付けると機械可読な `scve.fix-plan/v1` 形式で出力します。

### 手順 2: ヘルスチェック設定ファイルを用意する（`/etc/scve/checks.json`）

`scve fix` を実行する前に、サービスの正常性を確認する設定を `/etc/scve/checks.json` に記述します。

ファイルのセキュリティ要件（満たさない場合、scve はパッチを拒否します）:

- `root` が所有する通常ファイルであること
- グループや他のユーザーに書き込み権限がないこと（`chmod 644` または `chmod 600`）
- 未知のフィールドを含まない正しい JSON であること

`/etc/scve/checks.json` の完全な例:

```json
{
  "stateful": false,
  "checks": [
    { "kind": "unit", "unit": "nginx.service" },
    { "kind": "port", "addr": "127.0.0.1:443" },
    { "kind": "http", "url": "https://127.0.0.1/healthz", "insecure": true },
    { "kind": "error_rate", "url": "http://127.0.0.1:8080/health", "max_pct": 1.0 },
    { "kind": "command", "argv": ["/usr/local/bin/check-app", "--quick"] }
  ],
  "hooks": {
    "pre_patch": ["/usr/local/sbin/take-lvm-snapshot.sh"],
    "post_rollback": ["/usr/local/sbin/notify-ops.sh"]
  }
}
```

所有者とパーミッションを設定します。

```sh
sudo chown root:root /etc/scve/checks.json
sudo chmod 600 /etc/scve/checks.json
```

#### 対応するチェック種別

| 種別（`kind`） | 項目 | 合格条件 |
|---|---|---|
| `unit` | `unit` | `systemctl is-active <unit>` が `active` を返す |
| `port` | `addr`（`ホスト:ポート`） | 3 秒以内に TCP 接続できる |
| `http` | `url`、任意 `insecure`（`true` で TLS 検証を省略） | 5 秒以内に HTTP GET が `200`〜`399` を返す |
| `error_rate` | `url`、`max_pct`（`0`〜`100`）、任意 `insecure` | 監視時間（soak）全体の失敗率 ≤ `max_pct` |
| `command` | `argv`（文字列配列、シェル未使用） | 30 秒以内に終了コード `0` で終了する（ローカルファイル専用） |

#### ローカルフック（`hooks`）

- `pre_patch`: パッケージのスナップショット取得後、ダウンロードとインストール前に実行されます（タイムアウト 30 分）。終了コードが 0 以外の場合、パッケージを変更せず中止します。
- `post_rollback`: ロールバック完了後に実行されます（タイムアウト 30 分）。
- いずれもシェルを介さず `argv` を直接実行します。

### 手順 3: パッチを適用する（`scve fix`）

```sh
sudo scve fix --priority urgent
```

既定では計画を表示した後に `この計画を適用しますか? [y/N]` と確認します。非対話環境では `--yes` を付けてください（端末がなく `--yes` もない場合は終了コード `3` で拒否されます）。

トランザクションの流れ:

1. **事前チェック:** `root` 権限、`/etc/scve/checks.json` の安全性、未完了トランザクションの有無、パッケージ DB の健全性、固定（hold）パッケージの有無（`apt-mark showhold` / `dnf versionlock` — scve は固定を解除しません）、空き容量（`ダウンロードサイズ × 2 + 200 MiB`）、適用前のヘルスチェック合格を確認します。
2. **スナップショットと `pre_patch` フック:** インストール済みパッケージと固定一覧を `/var/lib/scve/tx/<ID>/tx.json` に記録し、`pre_patch` フックを実行します。
3. **旧バージョンの保存:** 現在の `.deb` または `.rpm` ファイルを `/var/lib/scve/tx/<ID>/old/` に保存し、SHA-256 を記録します。保存できないパッケージがある場合は、`--no-rollback` を指定しない限り拒否されます。
4. **インストール:** 一時的な `systemd-run` ユニット経由で非対話インストールを実行し、既存の設定ファイルを維持します。
5. **サービス再起動:** 対象サービス（`needrestart` / `needs-restarting` とローカルの `unit` チェック対象）を再起動し、30 秒待機します。稼働中のカーネルは削除せず、自動再起動も行いません（再起動が必要な場合は通知を表示します）。
6. **監視時間（soak）とヘルスチェック:** 監視時間のあいだ 10 秒ごとに各チェックを実行します。

#### 監視時間（soak）

既定の監視時間は `5m` です。`--soak` で変更できます。

```sh
sudo scve fix --priority urgent --soak 10m --yes
```

監視時間中に同じチェックが 3 回連続で失敗するか、`error_rate` が `max_pct` を超えると失敗と判定し、ステートフル設定でなければ自動でロールバックします。

#### ステートフルサーバー

データベースなど、ダウングレードによって新しいバージョンが書き込んだデータを読み込めなくなる恐れがあるサーバーでは、`/etc/scve/checks.json` に `"stateful": true` を設定するか `--stateful` を指定します。

```sh
sudo scve fix --stateful --priority urgent
```

ステートフルサーバーで失敗した場合は **自動ロールバックを行いません。** 状態を `failed-needs-human` と記録して終了コード `5` で終了します。管理者が状況を確認し、安全と判断した場合に `sudo scve rollback <TX-ID>` で手動ロールバックを実行できます。

#### 内部専用リポジトリと外部リポジトリ

- 有効な **内部リポジトリ** が 1 つでもあるホストでは、既定で **内部リポジトリのみ** を使用します。
- `--internal-only` を付けると内部専用ポリシーを明示的に強制します。
- 外部リポジトリも許可する場合は `--allow-external` を指定します。
- 内部専用モードでは、`apt` の HTTP/HTTPS リダイレクトを無効化し、`dnf`/`yum` では `mirrorlist`/`metalink` や外部 `gpgkey` URL を持つリポジトリを除外します。

### 手動ロールバックとトランザクション一覧

過去のトランザクション一覧（新しい順）:

```sh
scve tx list
scve tx list --json
```

1 件の詳細表示（状態、パッケージ差分、不一致項目、再起動要否、イベント履歴）:

```sh
scve tx show <TX-ID>
scve tx show <TX-ID> --json
```

完了済み、担当者確認待ち、またはロールバック失敗のトランザクションを手動でロールバック:

```sh
sudo scve rollback --last
sudo scve rollback <TX-ID> --yes
```

手動ロールバックの条件:

- そのトランザクションで変更したパッケージが、すべてトランザクション終了時のバージョンのままであること。後から変更されたパッケージがある場合は、名前とバージョンを表示して拒否します。
- 旧バージョンのパッケージファイルは、完了済み直近 5 件または 30 日間のうち多く残る期間だけ保管されます。ファイルが削除済みの場合はロールバックできません。
- クラッシュや電源断で中断したトランザクションが残っている場合、`scve rollback`（および `scve agent run`）が先に復旧処理を実行します。

### `scve fix` / `scve rollback` の終了コード

| 終了コード | 意味 |
|---|---|
| `0` | パッチ適用およびすべてのヘルスチェックに合格（または `--plan` 成功） |
| `2` | 実行対象なし（適用対象がない、または `rollback --last` の対象がない） |
| `3` | 何も変更する前に拒否（非 root、設定ファイル不正、固定パッケージ、適用前チェック失敗、容量不足、端末なしで `--yes` 未指定、未完了トランザクションあり、手動ロールバック拒否） |
| `4` | インストールまたはチェック失敗により旧バージョンへ復元済み、または手動ロールバック成功 |
| `5` | ロールバック失敗（直ちにホストを確認してください）、またはステートフルホストの失敗により人の確認が必要 |
| `1` | その他のエラー（引数不正、未対応 OS、パッケージ管理ツールなし、記録書き込み失敗など） |

---

## 7. 管理サーバーとエージェント

管理サーバーは複数ホストのインベントリを集約して脆弱性を一元照合し、セキュリティ担当者や運用担当者向けの Web 管理画面を提供します。エージェント側にはインターネット接続や脆弱性データは不要です。

### 最初の管理者を作成する

サーバーを初めて起動する前に、最初の `admin` アカウントを作成します。

```sh
scve serve init-admin --data /var/lib/scve-server
```

端末のプロンプトに従って管理者名とパスワードを入力します。ユーザーがまだ 1 人も存在しない場合のみ実行できます。

### サーバーの起動と TLS

`scve serve` は常に HTTPS（TLS 1.2 以上）で待ち受けます。

**自動生成の自己署名証明書を使う場合**（初回起動時に `<data>/server.pem` を作成）:

```sh
scve serve --listen :8443 --data /var/lib/scve-server --public-url https://scve.corp.internal:8443
```

起動時にサーバー証明書の SHA-256 指紋が表示されます。

```text
サーバーの SHA-256 指紋 <64桁の16進数>
```

エージェント登録時にこの指紋を使用します。

**CA 署名済みの証明書を使う場合:**

```sh
scve serve --listen :8443 --data /var/lib/scve-server \
  --tls-cert /etc/scve/server.crt --tls-key /etc/scve/server.key \
  --public-url https://scve.corp.internal:8443
```

サーバーは `<data>/scve.db` に SQLite データベース、`<data>/vulndb` に脆弱性データを保存します。Web 管理画面（**管理 → 脆弱性データ**）から更新・取り込みを行うと全ホストが自動で再照合されます。CLI から `<data>/vulndb` を直接用意することもできます。

```sh
scve db update --data /var/lib/scve-server/vulndb --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

### エージェントの登録と実行

1. 管理者アカウントで Web 管理画面（`https://<サーバー>:8443`）にログインします。
2. **管理 → トークン** を開き、**登録トークンを作成** をクリックします（使い捨て、有効期限 24 時間、グループ指定可）。トークンは一度しか表示されないため、すぐにコピーしてください。
3. 各 Linux ホストでエージェントを登録します。

```sh
# サーバーが自己署名証明書を使っている場合（指紋を固定）
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <登録トークン> \
  --fingerprint <SHA256指紋> \
  --group web

# 信頼された CA 署名証明書を使っている場合
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <登録トークン> \
  --group web
```

登録すると、サーバー URL、ホスト固有トークン、固定指紋が `/etc/scve/agent.json`（パーミッション `0600`）に保存されます。

4. 登録状態を確認し、エージェントを起動します。

```sh
# 登録状態の確認
sudo scve agent status

# 1 回だけインベントリを送信して終了
sudo scve agent run --once

# 定期的に実行（既定間隔: 6h、ジッターとバックオフ再試行あり）
sudo scve agent run --interval 6h
```

### ユーザーロール

- **セキュリティ責任者（`admin`）:** すべての画面、ホスト、ユーザー、チーム、トークン、ポリシー、通知、脆弱性データを管理できます。
- **対応担当者（`remediator`）:** 所属チームが担当するホストのみ閲覧・操作できます。管理画面と監査ログは閲覧できず、担当チームの変更や全サーバー対象の例外作成はできません。
- **監査担当者（`auditor`）:** 管理画面と監査ログを含むすべての画面を閲覧のみで参照できます。

### Web 管理画面の各ページ

| 画面 | 用途 |
|---|---|
| **今日の対応** | 未対応の緊急件数、期限超過、取込待ち、24 時間以内に終了する例外の集計と、アップグレード単位でまとめた緊急リストを確認します。 |
| **リスク概況** | 過去 30 日間の優先度別未解決件数の推移、優先度別の平均修正時間（目標との比較）、期限超過ホスト一覧、CSV/JSON 出力を利用できます。 |
| **CVE詳細** | 個別の CVE を検索し、対象パッケージ、修正バージョン、最短対応期限、セキュリティ勧告、影響サーバー一覧の確認とポリシー例外の登録を行います。 |
| **アップグレード** | 未対応の脆弱性をパッケージ更新単位（対象 OS・パッケージ・修正版）でまとめ、1 回の更新で多くの CVE とホストを解消できる項目を把握します。 |
| **資産一覧** | 報告しているホストの一覧と集計カードを表示します。行を選ぶと詳細パネルが開き、脆弱なパッケージ、リポジトリ、インストール済みパッケージの確認、グループ・担当チームの編集、ホスト削除ができます。 |
| **リポジトリ・取込** | ホストが報告したリポジトリ一覧と、内部リポジトリにない修正パッケージの一覧を確認し、取込一覧を CSV でダウンロードします。 |
| **例外管理** | 有効期限と監査理由を指定して、特定ホストまたは全ホストに対する CVE の例外を登録・削除します。有効期間中は未対応件数から除外されます。 |
| **管理** | **ユーザー**、**チーム**、**トークン**（登録トークン、`閲覧`/`対応` API トークン）、**ポリシー**（高優先 EPSS 基準と優先度別期限）、**通知**（Webhook・Slack・メール通知先と送信エラー）、**脆弱性データ**（オンライン更新、`.zip` 取込）を管理します。 |
| **監査ログ** | すべての変更操作（日時、実行者、Web/API 経路、操作、対象、詳細）を新しい順に表示します。 |

---

## 8. トラブルシューティング

`scve doctor` でよく見られるエラー・警告と対処方法です。

| チェック結果 | 原因 | 対処方法 |
|---|---|---|
| `FAIL OS · -` | 未対応のディストリビューション、または `os-release` を読めない | `/etc/os-release`（または `--root`）を確認してください。Debian、Ubuntu、RHEL、Rocky Linux、AlmaLinux が対象です。 |
| `FAIL インストール済みパッケージ 0 件`（dpkg） | `/var/lib/dpkg/status` を読み取れない | `/var/lib/dpkg/status`（または `--root`）のパスと読み取り権限を確認してください。 |
| `FAIL インストール済みパッケージ 0 件`（RPM） | `/` 以外の `--root` で RPM 一覧がない | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` の出力を `--root` 直下に `rpm-qa.txt` として保存（`doctor` 用）するか、`scve scan --rpm-list ファイル` を指定してください。 |
| `FAIL データ保存先 · ...` | データディレクトリに書き込めない | `/var/lib/scve` への書き込み権限があるユーザーで実行するか、`--data DIR` または `SCVE_DATA` で書き込み可能なディレクトリを指定してください。 |
| `FAIL 脆弱性データベース` | 対象リリースの OSV・KEV・EPSS データがない | `scve db update`（オンライン）または `scve db import パス`（オフライン）でデータを用意してください。 |
| `WARN ... 48 時間以上前` | 脆弱性データが 2 日以上古い | `scve db update` または `scve db import` で最新データに更新してください。 |
| `FAIL` / `WARN` リポジトリエラーまたは `場所不明` | リポジトリ設定の誤り、有効リポジトリなし、未展開の URL 変数 | `/etc/apt/sources.list*` または `/etc/yum.repos.d/*.repo` を確認してください。内部リポジトリが `外部` と判定される場合は、`scve scan` と `scve fix` に `--internal-suffix <ドメイン>` を指定してください。 |
| `WARN ローカルに保存されたパッケージ一覧 0 件` | パッケージ管理ツールのキャッシュが空 | ローカルキャッシュを更新してください（`sudo apt-get update` または `sudo dnf makecache`）。 |
| `WARN ...primary.xml.zst をスキップしました` | RPM キャッシュが Zstandard 圧縮されている | ローカルスキャンでこの索引を読むには `.zst` ファイルを展開してください。 |
| `FAIL https://...`（通信確認） | 外部 HTTPS に到達できない、またはプロキシ設定ミス | ファイアウォールとプロキシ（`HTTPS_PROXY`）を確認してください。閉域網では `scve doctor --offline` を使い、`scve db import` でデータを取り込みます。 |

### その他のよくある問題

- **`scve fix` が `/etc/scve/checks.json` のエラーで拒否される:** JSON 形式と項目名を確認し、所有者と権限を `sudo chown root:root /etc/scve/checks.json && sudo chmod 600 /etc/scve/checks.json` に設定してください。
- **`scve fix` が未完了トランザクションにより拒否される:** `scve tx list` で中断した処理を確認し、`sudo scve rollback <TX-ID>`（または `sudo scve rollback --last`）で先に復旧してください。
- **自己署名証明書の管理サーバーへ `scve agent enroll` できない:** `scve serve` 起動時に表示された SHA-256 指紋を `--fingerprint <SHA256>` で指定してください。

---

## 9. ライセンス

scve は **PolyForm Internal Use License 1.0.0**（`https://polyformproject.org/licenses/internal-use/1.0.0`）のもとで提供されています。

概要:

- **無料で許可される利用:** ご自身および所属企業の社内業務目的であれば、無料で使用および改変できます。
- **商用ライセンスが必要な利用:** scve の配布・販売、第三者へのサービスとしての提供、他製品への組み込みには別途商用ライセンスが必要です。GitHub（`https://github.com/kwl3434/scve`）から作者へお問い合わせください。
- **免責:** 本ソフトウェアは無保証で現状のまま提供されます。
