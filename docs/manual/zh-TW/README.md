[English](../en/README.md) · [한국어](../ko/README.md) · [日本語](../ja/README.md) · **繁體中文**

# scve 使用手冊

## 1. scve 的功能

scve 協助系統管理員與資安負責人找出 Linux 伺服器上有漏洞的套件、判斷處理順序並完成修補。

scve 目前可以：

- **找出有漏洞的套件。** 讀取已安裝的套件（`dpkg`、`rpm` 或 CycloneDX JSON SBOM），並與 OSV 漏洞資料比對。
- **依緊急程度排序。** 依據 CISA KEV（已實際遭利用）、FIRST EPSS（遭利用的機率）與 CVSS 分數，將每個漏洞標示為 `urgent`、`high` 或 `normal`，並訂出處理期限。
- **檢查套件庫是否提供修正。** 查看伺服器設定的 `apt` 或 `dnf`/`yum` 套件庫與本機套件快取，判斷修正版本已在內部套件庫、只在外部套件庫，或需要匯入。
- **在單一伺服器上修補與復原。** 預覽變更、保存先前的套件版本、從允許的套件庫安裝更新、重新啟動受影響的服務，並在監看期間檢查服務是否健康；檢查失敗時自動復原。
- **提供管理伺服器與代理程式。** 透過 HTTPS 將各主機的套件清單集中到網頁管理介面（英文、韓文、日文與繁體中文），並提供角色權限、團隊分工、例外、通知與稽核記錄。
- **從管理伺服器分階段推出修補。** 依優先順序與群組設定修補政策，搭配核准流程、維護時段與階段（`金絲雀 → 10% → 50% → 全部`）。工作都經過簽署，每台主機必須自行允許；失敗時自動中止、復原並保留，也可以用緊急停止暫停所有主機。
- **更新 Windows Server。** 找出缺少的安全性更新，核准後安裝累積更新並重新開機；健康檢查失敗時移除該更新。
- **將修正後的映像檔部署到 Kubernetes。** 可以從命令列或管理伺服器操作；新的映像檔無法維持健康時，會換回先前的映像檔。
- **在離線環境中運作。** 漏洞資料可以從離線封存檔匯入，不必從網際網路下載。

### 規劃中

- **網路轉送（`scve relay`）：** 規劃中。

---

## 2. 需求與支援的系統

### 支援的 Linux 發行版

| 發行版 | 套件管理程式 | OSV 生態系格式 |
|---|---|---|
| Debian | `dpkg` / `apt` | `Debian:<major>`（例如 `Debian:12`） |
| Ubuntu（`.04` 與 `.10` 版本） | `dpkg` / `apt` | `Ubuntu:22.04:LTS`、`Ubuntu:24.04:LTS`、`Ubuntu:24.10` |
| Red Hat Enterprise Linux | `rpm` / `dnf` 或 `yum` | `Red Hat:enterprise_linux:<major>`（例如 `Red Hat:enterprise_linux:9`） |
| Rocky Linux | `rpm` / `dnf` 或 `yum` | `Rocky Linux:<major>`（例如 `Rocky Linux:9`） |
| AlmaLinux | `rpm` / `dnf` 或 `yum` | `AlmaLinux:<major>`（例如 `AlmaLinux:9`） |

### 各項功能的需求

- **掃描（`scve scan`、`scve doctor`）：** 可以讀取 `/etc/os-release`（或 `/usr/lib/os-release`）、已安裝套件的記錄（`/var/lib/dpkg/status` 或 `rpm -qa`）、套件庫設定與本機套件庫快取。
- **修補與復原（`scve fix`、`scve rollback`）：**
  - 僅限 Linux，並以 `root` 執行。
  - `apt`（`dpkg-query`、`apt-get`）、`dnf`（4 或 5）或 `yum`。
  - `systemd`（`systemctl` 與 `systemd-run`）。
  - 選用：`needrestart`（Debian/Ubuntu）或 `needs-restarting`（RHEL 系列），用來自動偵測需要重新啟動的服務。沒有這些工具時，scve 只會重新啟動 `/etc/scve/checks.json` 中指定的服務。
  - `/var/lib/scve` 有足夠的可用磁碟空間（`2 × 下載大小 + 200 MiB`）。
- **管理伺服器（`scve serve`）：** 可寫入的資料目錄，用來存放 SQLite（`scve.db`）、TLS 憑證與漏洞資料。
- **語言：** 命令列支援英文（`en`）、韓文（`ko`）、日文（`ja`）與繁體中文（`zh-TW`，v0.10.0 起）。請使用 `--lang en|ko|ja|zh-TW`，或設定 `SCVE_LANG`、`LC_ALL`、`LC_MESSAGES` 或 `LANG`。

---

## 3. 安裝

### 方法 A：下載發行的執行檔

1. 從 [GitHub Releases](https://github.com/kwl3434/scve/releases) 頁面下載符合您架構的執行檔（`linux/amd64` 或 `linux/arm64`）與 `SHA256SUMS`。
2. 安裝前先驗證總和檢查碼：

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

3. 將執行檔放到 `PATH` 中的目錄，並設為可執行：

```sh
sudo install -m 0755 scve /usr/local/bin/scve
scve version
```

### 方法 B：從原始碼建置

建置需要 Go（版本請見 `go.mod`）。網頁管理介面的檔案已內建於執行檔中。

```sh
go build -o scve ./cmd/scve
sudo install -m 0755 scve /usr/local/bin/scve
```

如果也要重新建置內建的網頁管理介面（需要 Node.js 與 npm）：

```sh
cd web && npm ci && npm run build
cd ..
go build -o scve ./cmd/scve
```

---

## 4. 漏洞資料

scve 結合三個資料來源：

- **OSV**（`https://storage.googleapis.com/osv-vulnerabilities/`）：各發行版的套件安全公告
- **CISA KEV**（`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`）：已知遭利用的漏洞
- **FIRST EPSS**（`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`）：遭利用機率的分數

### 資料存放位置

scve 依下列順序選擇資料目錄：

1. `--data DIR`
2. 環境變數 `SCVE_DATA`
3. `/var/lib/scve`（可寫入時）
4. 使用者設定目錄（Linux 上為 `~/.config/scve`）

資料目錄中存放：

- `osv/<Distribution>.zip`（例如 `osv/Debian.zip`、`osv/Ubuntu.zip`、`osv/AlmaLinux.zip`）
- `kev.json`
- `epss.csv`
- `meta.json`（時間戳記、大小、SHA-256 雜湊值與涵蓋的版本）

### 線上更新

在可以使用 HTTPS 的伺服器上，下載目前主機作業系統版本的資料：

```sh
sudo scve db update
```

如果也要比對程式語言套件（請見 `scve scan --libraries`），請加上 `--libraries`。除了作業系統的資料，還會下載 Python、Node.js、Go 與 Java 的資料（下載約 280 MB，儲存約 100 MB）。每次更新都要加上這個選項，否則這些資料會過時。

```sh
sudo scve db update --libraries
```

如果要涵蓋這台主機上執行的容器所用的系統（請見 `scve scan --containers`），請加上 `--containers`：

```sh
sudo scve db update --containers --libraries
```

下載指定版本的資料（例如準備離線封存檔，或供管理伺服器使用）：

```sh
scve db update --data ./vulndb --ecosystem Debian:12 --ecosystem Ubuntu:24.04:LTS --ecosystem "Rocky Linux:9"
```

查看已儲存的檔案、更新時間（UTC）、大小與 SHA-256 總和檢查碼：

```sh
scve db status
```

### 離線匯入（離線環境）

1. 在可以連上網際網路的電腦上，將需要的生態系下載到目錄中並壓縮：

```sh
scve db update --data ./bundle --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
cd bundle && zip -r ../vulndb-bundle.zip osv kev.json epss.csv
```

2. 將 `vulndb-bundle.zip`（或整個目錄）傳送到離線的伺服器並匯入：

```sh
sudo scve db import vulndb-bundle.zip --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

您也可以匯入單一生態系的 OSV 原始 `all.zip`（現有的 `kev.json` 與 `epss.csv` 維持不變），但掃描時必須同時有 KEV 與 EPSS 檔案。

---

## 5. 檢查伺服器

### 執行事前檢查（`scve doctor`）

執行 `scve doctor`，確認 scve 可以檢查這台伺服器：

```sh
scve doctor
```

在離線主機上，請略過對外 HTTPS 連線檢查：

```sh
scve doctor --offline
```

`scve doctor` 會針對以下項目顯示 `OK`、`WARN` 或 `FAIL`：

- 是否為支援的 Linux 發行版
- 是否有啟用中的自動更新程式（`unattended-upgrades`、`apt-daily-upgrade.timer`、`dnf-automatic.timer`、`dnf-automatic-install.timer`、`yum-cron`；偵測到時顯示 `WARN`）
- 能否讀取已安裝套件的清單
- 資料目錄能否寫入
- 漏洞資料庫是否存在且夠新（超過 48 小時為 `WARN`）
- 已啟用的套件庫與其分類（`internal`、`external` 或 `unknown`）
- 本機套件庫快取
- 能否以 HTTPS 連線到 OSV、KEV 與 EPSS（使用 `--offline` 時略過）

結束代碼：沒有任何檢查失敗時為 `0`，參數無效時為 `2`，有一項以上檢查為 `FAIL` 時為 `3`。

### 掃描漏洞（`scve scan`）

掃描執行中的 Linux 伺服器：

```sh
scve scan
```

常用選項：

```sh
# 指定不以 .local、.internal、.corp 或 .lan 結尾的內部網域
scve scan --internal-suffix corp.example.com

# 將 JSON 報告寫入檔案（以權限 0600 儲存）
scve scan --json --out report.json

# 掃描 CycloneDX JSON SBOM，而不是本機系統
scve scan --sbom sbom.cdx.json

# 以匯出的 RPM 清單掃描已掛載的檔案系統根目錄
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' > rpm-qa.txt
scve scan --root /mnt/host --rpm-list rpm-qa.txt

# 同時尋找應用程式的 Python、Node.js、Go 與 Java 程式庫
sudo scve scan --libraries

# 同時讀取這台主機上執行中的容器
sudo scve scan --containers --libraries
```

即使找到漏洞，`scve scan` 的結束代碼仍為 `0`（用法錯誤為 `2`，執行錯誤為 `3`）。

### 解讀結果

表格依序按照優先順序、期限（UTC）、套件名稱與 ID 排列。

#### 優先順序與期限

| 優先順序 | 規則 | 預設期限 |
|---|---|---|
| `緊急` | 列於 CISA KEV（已實際遭利用） | 24 小時 |
| `高` | EPSS ≥ 0.1（10%）或 CVSS 基本分數 ≥ 9.0 | 7 天 |
| `一般` | 其他所有漏洞 | 30 天 |

#### 套件庫分類與修正來源

scve 不會連線到遠端鏡像站，只依設定的套件庫 URL 分類：

- **內部：** 私有 IP 位址、回送位址、連結本機位址、不含網域的主機名稱、以 `.local`、`.internal`、`.corp`、`.lan` 結尾的網域，或符合 `--internal-suffix` 的網域。
- **外部：** 發行版的官方鏡像站與其他公開主機。
- **不明：** 無法解析的 URL，或含有未展開的套件庫變數。

scve 讀取主機的本機套件快取（`/var/lib/apt/lists/*_Packages` 與 `/var/cache/{dnf,yum}/**/repodata/*primary.xml` 或 `.gz`），回報修正來源：

| 狀態（表格） | JSON 值 | 意義 |
|---|---|---|
| `內部套件庫` | `fixable-internal` | 已啟用的內部套件庫提供修正版本 |
| `外部套件庫` | `fixable-external` | 只有已啟用的外部套件庫提供修正版本 |
| `需要匯入` | `needs-import` | 上游已有修正，但這台主機啟用的套件庫都未提供 |
| `尚無修正` | `no-fix` | 沒有已知的修正版本 |

表格下方會顯示各優先順序與各修正來源的合計，以及升級多少個套件可以修正多少個 CVE。

#### JSON 輸出

`scve scan --json` 會輸出一份結構描述為 `scve.report/v1` 的 JSON 文件：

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

#### 程式語言套件

`scve scan --libraries` 還會在伺服器的檔案中搜尋應用程式自帶的程式庫，並在第二個表格中列出每個程式庫的位置（JSON 中為 `library_findings`）。

| 類型 | 讀取的內容 |
|---|---|
| Python | 任何 `site-packages` 中的 `*.dist-info` 與 `*.egg-info`，包含虛擬環境 |
| Node.js | `node_modules` |
| Go | 編譯後程式內含的模組清單，以及建置所用的 Go 版本 |
| Java | `.jar`、`.war` 與 `.ear` 檔案中的 `pom.properties`，包含巢狀檔案 |

- **scve 絕不會變更這些套件。** 應用程式必須由負責人更新、測試後重新部署，而且往往需要換用程式庫的新主要版本。
- **不列出作業系統安裝的檔案。** 發行版會以自己的版本號碼提供修正，這些項目列在第一個表格。
- 不搜尋的範圍：容器（請見下文）、網路與虛擬檔案系統，以及下載快取（`.m2`、`.npm`、`.cache`）。
- 無法辨識沒有 `pom.properties` 的 Java 程式庫。
- 請以 `root` 執行：無法讀取的檔案只會在附註中顯示數量。

#### 執行中的容器

`sudo scve scan --containers` 還會讀取這台主機上執行中的容器，並列出每個映像檔的漏洞（JSON 中為 `containers`）。加上 `--libraries` 也會搜尋容器中的程式語言套件。

- **不會在容器內執行任何程式，也不需要容器工具。** scve 從外部讀取檔案，因此在 Docker、Podman、containerd 與 CRI-O 上的運作方式都相同；在 Kubernetes 節點上還會顯示 Pod 名稱。
- **可以讀取的系統：** Debian、Ubuntu、RHEL、AlmaLinux、Rocky Linux 與 Alpine，沒有 shell 的映像檔也可以。其他系統會附註列出。
- **使用相同映像檔的容器只讀取一次**，並合併列出。如果其中某個容器啟動後才安裝程式庫，則無法找到。
- **不列出映像檔中的核心套件**，例如 `linux-libc-dev`。容器使用主機的核心，因此不受這些漏洞影響。
- **不搜尋：** 磁碟區、已停止的容器，以及沒有執行中容器的映像檔。
- **scve 絕不會變更容器。** 請建置或下載較新的映像檔，再以新的映像檔重新啟動容器。表格顯示緊急與高的漏洞；JSON 則包含全部。

### Windows Server

scve 可以找出 Windows Server 2016、2019、2022、23H2 與 2025 缺少的安全性更新，方法是將系統的組建編號與 Microsoft 為每個 CVE 公布的組建比對。請從 Releases 頁面下載 `scve_…_windows_amd64.zip`，並以系統管理員身分執行：

```powershell
.\scve.exe db update
.\scve.exe scan
```

- **資料：** Microsoft Security Response Center 每月發布的文件。第一次更新會下載全部文件，需要一分鐘以上；之後只下載有變更的部分。離線使用時，請和 Linux 一樣複製資料目錄；生態系名稱例如 `Windows:Server 2022`。
- **結果：** 列出每個 CVE 與對應的更新，例如 KB5133464。通常一個累積更新就能修正幾乎所有 CVE。
- **修正來源：** scve 會查詢 Windows Update Agent 提供哪些更新。WSUS 伺服器視為內部套件庫，Microsoft 視為外部套件庫。
- **Hotpatch：** 使用 hotpatch 的主機會與 hotpatch 更新比對。
- **不涵蓋：** .NET、SQL Server、Exchange 與其他有獨立更新的產品、應用程式，以及 Windows 10 與 11。

搭配管理伺服器使用時，請將 `scve.exe` 放在只有系統管理員可以變更的資料夾，完成註冊後將代理程式安裝為服務：

```powershell
& 'C:\Program Files\scve\scve.exe' agent enroll --server https://manager:8443 --token TOKEN --fingerprint FINGERPRINT
& 'C:\Program Files\scve\scve.exe' agent install-service
```

代理程式的設定存放在只有系統管理員可以開啟的 `C:\ProgramData\scve`，並會寫入「應用程式」事件記錄。`agent remove-service` 可以移除服務。這個程式尚未經過程式碼簽署，Windows 可能會顯示警告。

---

## 6. 在單一伺服器上修補與復原

scve 可以直接從命令列修補單一 Linux 伺服器；服務檢查失敗時，會自動恢復先前的套件版本。

### 步驟 1：以 `--plan` 預覽

變更之前請務必先預覽。`--plan` 是唯讀的：不變更套件、不下載檔案、不取得交易鎖定，也略過本機的 `command` 檢查。

```sh
# 預覽所有可修正的漏洞
sudo scve fix --plan

# 只預覽緊急漏洞、指定的 CVE 或指定的套件
sudo scve fix --plan --priority urgent
sudo scve fix --plan --cve CVE-2025-0001
sudo scve fix --plan --package nginx --package openssl
```

計畫會顯示：

- 目標套件（`目前版本 -> 新版本`），以及來自內部或外部套件庫
- 套件管理程式會另外安裝、升級或移除的套件
- 能否復原（能否從允許的套件庫取得目前安裝的版本）
- 已知會重新啟動的服務（其他服務會在安裝後偵測）
- 略過的漏洞項目（例如 `needs-import` 或 `no-fix`）

加上 `--json` 可取得供程式讀取的輸出（`scve.fix-plan/v1`）。

### 步驟 2：設定健康檢查（`/etc/scve/checks.json`）

執行 `scve fix` 之前，請在 `/etc/scve/checks.json` 中設定 scve 該如何確認您的服務正常。

檔案安全規則（不符合時 scve 會拒絕修補）：

- 必須是屬於 `root` 的一般檔案
- 群組與其他使用者不得寫入（`chmod 644` 或 `chmod 600`）
- 必須是有效的 JSON，且沒有未知的欄位

`/etc/scve/checks.json` 的完整範例：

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

設定擁有者與權限：

```sh
sudo chown root:root /etc/scve/checks.json
sudo chmod 600 /etc/scve/checks.json
```

#### 支援的檢查種類

| 種類 | 欄位 | 通過條件 |
|---|---|---|
| `unit` | `unit` | `systemctl is-active <unit>` 傳回 `active` |
| `port` | `addr`（`host:port`） | 3 秒內成功建立 TCP 連線 |
| `http` | `url`，選用 `insecure`（`true` 會略過 TLS 驗證） | HTTP GET 在 5 秒內傳回狀態碼 `200`–`399` |
| `error_rate` | `url`、`max_pct`（`0`–`100`），選用 `insecure` | 監看期間失敗的 HTTP 檢查次數 ÷ 總次數 ≤ `max_pct` |
| `command` | `argv`（字串陣列，不經過 shell） | 30 秒內以代碼 `0` 結束（僅限本機檔案） |

#### 本機 hook

- `pre_patch`：在記錄套件狀態之後、下載或安裝套件之前執行（時限 30 分鐘）。結束代碼不是 0 時，會在變更任何套件之前中止交易。
- `post_rollback`：在復原完成後執行（時限 30 分鐘）。
- 兩種 hook 都直接以 `argv` 執行，不經過 shell。

### 步驟 3：套用修補（`scve fix`）

```sh
sudo scve fix --priority urgent
```

`scve fix` 預設會顯示計畫，並詢問 `要套用這個計畫嗎？[y/N]`。若不要互動詢問，請加上 `--yes`（沒有終端機又沒有 `--yes` 時，scve 會拒絕執行並以 `3` 結束）。

交易過程如下：

1. **事前檢查：** 確認具有 root 權限、`/etc/scve/checks.json` 有效、沒有未完成的交易、套件資料庫正常、目標套件未鎖定版本（`apt-mark showhold` 或 `dnf versionlock`；scve 絕不會解除鎖定）、可用磁碟空間足夠（`2 × 下載大小 + 200 MiB`），以及所有已設定的檢查在修補前都通過。
2. **記錄狀態與 `pre_patch` hook：** 將所有已安裝的套件與鎖定版本記錄到 `/var/lib/scve/tx/<tx-id>/tx.json`；如果設定了 `pre_patch`，接著執行。
3. **保存先前的版本：** 將目前安裝版本的 `.deb` 或 `.rpm` 檔案連同 SHA-256 摘要保存到 `/var/lib/scve/tx/<tx-id>/old/`。只要有任何一個無法保存，scve 就會拒絕執行，除非您加上 `--no-rollback`。
4. **安裝：** 透過暫時的 `systemd-run` 單元，以非互動方式安裝指定的目標版本，並保留現有的設定檔。
5. **重新啟動服務：** 重新啟動受影響的服務（`needrestart` / `needs-restarting` 偵測到的服務，以及符合的本機 `unit` 檢查），並等待 30 秒。scve 絕不會移除執行中的核心，也絕不會將主機重新開機；需要重新開機時會顯示通知。
6. **監看與健康檢查：** 在監看期間，每 10 秒執行一次所有檢查。

#### 監看時間

預設的監看時間為 `5m`。使用 `--soak` 可以變更：

```sh
sudo scve fix --priority urgent --soak 10m --yes
```

在監看期間，檢查連續失敗 3 次（或 `error_rate` 檢查超過 `max_pct`）即視為失敗。失敗時 scve 會自動復原，但標記為保存狀態資料的主機除外。

#### 保存狀態資料的伺服器

對於資料庫等保存狀態資料的伺服器，降低套件版本可能會損毀新寫入的資料，或無法讀取這些資料。請在 `/etc/scve/checks.json` 中設定 `"stateful": true`，或加上 `--stateful`：

```sh
sudo scve fix --stateful --priority urgent
```

保存狀態資料的伺服器發生失敗時，scve **不會**自動復原，而是將交易狀態設為 `failed-needs-human` 並以代碼 `5` 結束，由管理員調查後決定是否執行 `sudo scve rollback <tx-id>`。

#### 僅限內部套件庫與允許外部套件庫

- 如果伺服器至少啟用了一個**內部**套件庫，scve 預設**只使用內部套件庫**。
- 加上 `--internal-only` 可以明確限定只使用內部套件庫。
- 加上 `--allow-external` 也會允許外部套件庫。
- 在僅限內部的模式下，`apt` 會停用 HTTP/HTTPS 重新導向，`dnf`/`yum` 則會排除使用 `mirrorlist`/`metalink` 或外部 `gpgkey` URL 的套件庫。

### 手動復原與交易歷程

如果 apt 快取與套件庫都沒有舊版本，scve 會從驗證過的已安裝檔案重建復原用的 `.deb`，並保留本機的設定變更。如果其他檔案已變更，scve 會拒絕修補（只有在您接受無法復原時，才使用 `--no-rollback`）。

列出過去的交易（由新到舊）：

```sh
scve tx list
scve tx list --json
```

查看單一交易（狀態、套件差異、不符的項目、是否需要重新開機、事件記錄）：

```sh
scve tx show <tx-id>
scve tx show <tx-id> --json
```

復原狀態為完成、failed-needs-human 或 rollback-failed 的交易：

```sh
sudo scve rollback --last
sudo scve rollback <tx-id> --yes
```

手動復原的規則：

- 該交易變更過的每個套件，都必須仍是交易結束時的版本。如果之後又有變更，scve 會拒絕執行，並顯示套件與版本。
- 先前的套件檔案會保留最近 5 個已結束交易的份，或保留 30 天，以保留較多者為準。舊檔案已不存在時無法復原。
- 如果先前的交易因當機或斷電而中斷，`scve rollback`（與 `scve agent run`）會先自動處理該交易，再繼續執行。

### `scve fix` 與 `scve rollback` 的結束代碼

| 結束代碼 | 意義 |
|---|---|
| `0` | 已套用修補且所有健康檢查都通過（或 `--plan` 成功） |
| `2` | 沒有需要處理的項目（沒有適用的目標，或 `rollback --last` 沒有交易） |
| `3` | 在變更任何內容之前拒絕執行（不是 root、檢查設定檔不安全、套件已鎖定版本、修補前就不健康、磁碟空間不足、沒有終端機也沒有 `--yes`、有未完成的交易，或拒絕手動復原） |
| `4` | 健康檢查或安裝失敗，已恢復先前的版本；或手動復原成功 |
| `5` | 復原失敗（請立即檢查主機），或保存狀態資料的主機失敗，需要人工處理 |
| `1` | 其他錯誤（參數無效、作業系統不支援、沒有套件管理程式、交易記錄錯誤） |

### Kubernetes 工作負載

節點上的代理程式，或在節點上執行的 `scve scan --containers`，可以找出 Pod 的容器中有漏洞的套件，並顯示 Pod 與容器的名稱。您建置或選好修正後的映像檔之後，scve 可以負責部署，並在需要時換回原本的映像檔。scve 以您自己的存取權限使用 `kubectl`，因此可以在任何能使用 `kubectl` 的電腦上執行。

```sh
# 先查看，不變更任何內容
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
# 部署並監看，無法維持健康時換回
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
# 映像檔重新建置後，再次使用相同標籤（需要 imagePullPolicy Always）
scve k8s redeploy deployment/web -n shop --container app

scve k8s list
scve k8s undo ID
```

- **工作負載：** `deployment`、`statefulset` 與 `daemonset`。
- **等待：** 直到所有 Pod 都使用新的映像檔並就緒（`--timeout`，10 分鐘），之後繼續監看（`--soak`，5 分鐘）。
- **換回**先前的映像檔：當新的映像檔無法下載、不斷重新啟動、無法就緒，或就緒後又失去就緒狀態時。按下 Ctrl+C 也會換回。
- **以 readiness probe 判斷。** 沒有設定時，Kubernetes 只知道容器正在執行；scve 會提醒您這一點。
- **拒絕執行：** 由 Argo CD、Flux 或 Fleet 管理的工作負載（請在 Git 中變更映像檔）、由 operator 建立的工作負載、不健康的工作負載（請見下文），以及已暫停或需手動進行的推出。對於 Helm，scve 會提醒下次執行 `helm upgrade` 時會重新設定 chart 中的映像檔。
- **監看期間如果所有新的 Pod 都故障**，約 10 秒後就會換回。如果只有部分故障則會等待一分鐘，因為自動調整規模或 Pod 移動時，短時間內看起來也是如此。
- **不健康的工作負載：** 如果新的映像檔就是用來修復的，請加上 `--repair`。如果沒有幫助，scve 會換回先前的映像檔，並告訴您那個版本同樣不健康。
- **期間如果有其他人變更工作負載**，scve 會維持現狀並告知您。
- scve 以摘要（digest）記住先前的映像檔。如果節點每次都會重新下載某個標籤，換回時會改用摘要指定，因為該標籤可能已指向新的映像檔。

結束代碼：`0` 完成，`3` 拒絕執行或未確認，`4` 已換回先前的映像檔，`5` 無法換回，`1` 其他錯誤。記錄保存在執行命令的電腦上。若要從管理伺服器啟動部署，請見[從管理伺服器部署到 Kubernetes](#從管理伺服器部署到-kubernetes)。

---

## 7. 管理伺服器與代理程式

管理伺服器會收集多台 Linux 主機的套件清單、集中比對漏洞，並提供網頁介面給資安與維運團隊使用。代理程式不需要網際網路連線，也不需要本機的漏洞資料。

### 建立第一位管理員

第一次啟動伺服器之前，請先建立最初的 `admin` 帳號：

```sh
scve serve init-admin --data /var/lib/scve-server
```

依提示輸入管理員名稱與密碼。只有在尚無任何使用者時，才能執行這個命令。

### 啟動伺服器與設定 TLS

`scve serve` 一律使用 HTTPS（TLS 1.2 以上）。

**使用自動產生的自我簽署憑證**（第一次啟動時建立於 `<data>/server.pem`）：

```sh
scve serve --listen :8443 --data /var/lib/scve-server --public-url https://scve.corp.internal:8443
```

啟動時，scve 會顯示伺服器憑證的 SHA-256 指紋：

```text
Server SHA-256 fingerprint <64-hex-characters>
```

請保留這個指紋，註冊代理程式時需要使用。

**使用您自己由 CA 簽署的憑證：**

```sh
scve serve --listen :8443 --data /var/lib/scve-server \
  --tls-cert /etc/scve/server.crt --tls-key /etc/scve/server.key \
  --public-url https://scve.corp.internal:8443
```

伺服器的 SQLite 資料庫存放在 `<data>/scve.db`，簽署工作用的 Ed25519 金鑰存放在 `<data>/signing.key`（第一次啟動時自動建立，權限為 `0600`；權限更寬鬆時會拒絕啟動），漏洞資料則存放在 `<data>/vulndb`。在網頁管理介面更新或匯入漏洞資料（**系統管理 → 漏洞資料**）後，會自動重新比對所有主機。您也可以用命令列直接將資料放入 `<data>/vulndb`：

```sh
scve db update --data /var/lib/scve-server/vulndb --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

### 以服務執行

Linux 套件內含 `scve-server.service`。管理伺服器以使用者 `scve-server` 執行，這個使用者沒有其他權限：除了 `/var/lib/scve-server`，systemd 會將整個系統設為唯讀。

```sh
sudo scve serve init-admin --data /var/lib/scve-server
sudo systemctl enable --now scve-server
```

- **從 v0.9.0-beta.3 或更早的版本升級：** 管理伺服器先前以 root 執行，重新啟動之前仍會維持如此。升級後請重新啟動一次：`sudo systemctl restart scve-server`。systemd 會將現有資料的擁有者改為 `scve-server`。所有使用者都需要重新登入。
- **以 root 執行的命令**（例如 `sudo scve db update --data /var/lib/scve-server/vulndb`）會改以資料夾擁有者的身分繼續執行，因此管理伺服器仍能讀取這些檔案。
- **您自己的 TLS 金鑰**必須能由服務讀取：`sudo chgrp scve-server /etc/scve/server.key && sudo chmod 0640 /etc/scve/server.key`。scve 會在啟動時讀取金鑰。
- **其他選項**請以 `sudo systemctl edit scve-server` 設定。使用其他資料夾時，也要在該處加上 `ReadWritePaths=`，且資料夾必須屬於 `scve-server`。
- **錯誤：** `journalctl -u scve-server` 會顯示每個非預期錯誤的原因、對應的要求與程式位置，以及通知無法送出的原因。密碼、權杖與 webhook 位址不會寫入記錄。

### 登入限制

同一個名稱輸入錯誤密碼 5 次後，會封鎖該名稱的登入 15 分鐘，但只限於相同的來源位址。因此，即使有人猜測密碼，也無法讓管理員登不進來。過去 180 天內曾有使用者登入的瀏覽器會單獨計算，所以即使位於 Proxy 後方、所有人共用一個位址，仍然可以登入。無論如何都需要正確的密碼；變更密碼後，這項單獨計算就會失效。

另外，15 分鐘內每個位址最多可輸入錯誤密碼 30 次，每個名稱最多 50 次。

### 密碼

新密碼至少需要 12 個字元。不能只是在使用者名稱後加上幾個字元，也不能只重複少數幾個字元。v0.9 之前設定的密碼仍可使用。

- **變更自己的密碼：** 點選左下角您的名稱；在手機上請選擇 **更多 → 我的帳號**。您的其他登入與 API 權杖都會失效。
- **所有人都無法登入時：** 主機的管理員可以在管理伺服器執行期間設定新密碼。已停用的帳號也會重新啟用。

  ```sh
  sudo scve serve reset-password --data /var/lib/scve-server
  ```

  如果已輸入錯誤密碼五次，請等待 15 分鐘，或從其他位址登入。

### 雙重驗證

開啟後，即使密碼外洩，他人也無法登入，因為登入時還需要手機應用程式上的 6 位數驗證碼。不需要網際網路連線，在封閉網路中也能使用。每位使用者各自為自己的帳號開啟。

1. 在手機上安裝驗證器應用程式，例如 Google Authenticator 或 Microsoft Authenticator。
2. 開啟 **我的帳號**（左下角您的名稱），選擇 **開啟** 並輸入密碼。
3. 用應用程式掃描圖案，並輸入顯示的驗證碼。您的其他登入都會失效。
4. 將 10 組復原碼存放在安全的地方，不要放在同一支手機上。每組可以代替應用程式的驗證碼使用一次。

手機與管理伺服器的時間誤差必須在半分鐘以內。API 權杖與代理程式不需要驗證碼。

**手機遺失時：** 請用復原碼登入，在 **我的帳號** 中關閉後重新設定。如果也沒有復原碼，其他管理員可以在 **系統管理 → 使用者 → 編輯** 中代為關閉。如果所有人都無法登入，請使用上述的 `scve serve reset-password`，雙重驗證也會一併關閉。

### 備份與還原管理伺服器

```sh
sudo scve serve backup /root/scve-$(date +%F).tar.gz --data /var/lib/scve-server
```

備份時管理伺服器會繼續執行。**請勿直接複製執行中管理伺服器的資料夾：** 複製出來的資料庫可能已損毀，而且往往到需要時才會發現。

- **備份內容：** 資料庫（主機、計畫、使用者、設定、稽核記錄）、簽署工作的金鑰，以及自動產生的憑證。漏洞資料可以重新下載，因此不包含在內。您自己的 TLS 憑證與服務設定請另外備份。
- **妥善保管：** 取得這個檔案的人可以冒充您的管理伺服器。檔案只有擁有者可以讀取。請將它移到另一台機器。
- **每日備份：** 將命令放入 `/etc/cron.daily/scve-backup`，並加上刪除舊檔案的命令，例如 `find /root -maxdepth 1 -name 'scve-*.tar.gz' -mtime +14 -delete`。

若要在同一台或新的主機上還原，scve 的版本必須與備份時相同或更新：

```sh
sudo systemctl stop scve-server
sudo mv /var/lib/scve-server /var/lib/scve-server.old      # 如果有的話
sudo scve serve restore /root/scve-2026-01-31.tar.gz --data /var/lib/scve-server
sudo systemctl start scve-server
```

1. 如果管理伺服器的位址與先前相同，代理程式會自動重新連線。
2. **緊急停止為開啟狀態**，因為修補計畫是備份當時的內容。請檢查計畫後再解除。
3. 在 **系統管理 → 漏洞資料** 中載入漏洞資料。
4. 備份之後才註冊的主機，請重新註冊。

### 註冊與執行代理程式

1. 以管理員身分登入網頁管理介面（`https://<server>:8443`）。
2. 開啟 **系統管理 → 權杖 → 新增註冊權杖**。您可以指定主機群組。權杖只能使用一次、24 小時後失效，而且只會在畫面上顯示一次。
   - 若要以電子郵件寄送命令，請在 **寄送到（電子郵件）** 輸入主機負責人的地址；留空則由您自行複製權杖。寄送郵件需要為管理伺服器設定 `--public-url`，並在 **系統管理 → 通知** 中新增電子郵件目標。
   - 建立後請確認畫面顯示的收件者。郵件內容包含管理伺服器 URL、憑證的 SHA-256 指紋、權杖、群組（有設定時）、UTC 到期時間，以及註冊、啟動與檢查代理程式的命令。請勿轉寄，使用後請刪除。如果寄送失敗，管理伺服器會刪除權杖且不再重試。請檢查設定後建立新的權杖。
3. 在每台 Linux 伺服器上註冊代理程式：

```sh
# 伺服器使用自我簽署憑證時（固定指紋）
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --fingerprint <SHA256_FINGERPRINT> \
  --group web

# 伺服器使用由受信任 CA 簽署的憑證時
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --group web
```

這會將伺服器 URL、該主機專用的權杖、固定的 TLS 指紋、固定的 Ed25519 簽署公開金鑰（`server_key`）與本機的 `allow_patch` 設定（預設為 `false`）儲存到 `/etc/scve/agent.json`（權限 `0600`）。若要允許管理伺服器在這台主機上分階段推出修補，請在註冊時加上 `--allow-patch`，或之後執行 `sudo scve agent allow-patch on`（請見第 8 節）。

4. 確認註冊狀態並執行代理程式：

```sh
# 確認註冊狀態
sudo scve agent status

# 回報一次套件清單後結束
sudo scve agent run --once

# 持續執行（套件清單預設每 6h 回報；每 5m 查詢已簽署的修補工作）
sudo scve agent run --interval 6h
```

### 管理伺服器中的程式庫與容器

代理程式一律會回報作業系統的套件。管理員還可以讓代理程式尋找應用程式的程式庫與執行中的容器：**系統管理 → 政策 → 代理程式的檢查範圍**。兩者一開始都是關閉的。

- **代理程式會在下次回報時套用**，約需六小時以內。執行 `sudo systemctl restart scve-agent` 可以立即回報一次。
- **負載：** 第一次在大型磁碟上搜尋程式庫可能需要幾分鐘，並產生大量讀取。讀取容器只需要幾秒鐘。
- **資料：** 程式庫與容器需要各自的漏洞資料。缺少資料時，管理伺服器會在畫面上方顯示缺少的項目，並提供載入按鈕。
- **顯示位置：** 與其他漏洞列在相同的清單中，並標示應用程式或映像檔；寄給負責團隊的郵件也會包含。主機頁面會列出該主機的容器映像檔。
- **絕不修補：** 這些項目會標示為 *更新應用程式或映像檔*，而且不會建立計畫。由應用程式負責人更新並重新部署後，下次回報時就會結案。
- 相同的映像檔或程式庫清單，無論有多少台主機使用，都只計算一次。
- 關閉選項後，對應的漏洞項目也會移除。

不同版本的代理程式與管理伺服器可以搭配使用：0.7 之前的管理伺服器不會要求檢查，0.7 之前的代理程式也不會進行檢查。

### 升級管理伺服器與代理程式

請先[備份管理伺服器](#備份與還原管理伺服器)，再升級套件：

```sh
sudo apt update && sudo apt install --only-upgrade scve   # Debian, Ubuntu
sudo dnf upgrade scve                                     # RHEL, Rocky Linux, AlmaLinux
```

執行中的服務會自動換成新版本，不需要重新啟動：

- **管理伺服器：** 約 10 秒內完成。進行中的要求會先處理完畢，新的連線會稍候而不會失敗，使用者也會保持登入。30 秒後仍未完成的要求會中斷。
- **代理程式：** 主機上沒有執行中的修補時，約一分鐘內完成。

如果新的程式無法在主機上執行，舊版本會繼續運作。`journalctl -u scve-server -u scve-agent` 會顯示 `continuing as the newly installed version`。

0.6.0-beta.1 與更早的版本沒有這項功能。**從**這些版本升級後，請重新啟動一次：`sudo systemctl try-restart scve-server scve-agent`。請在沒有修補執行時進行。變更單元檔或其選項後也需要重新啟動。

### 使用者角色

- **資安負責人（`admin`）：** 可以存取所有畫面、主機、使用者、團隊、權杖、政策、通知與漏洞資料。
- **修補人員（`remediator`）：** 只能檢視與操作由自己所屬團隊負責的主機。無法開啟系統管理或稽核記錄、變更主機的負責團隊，或建立適用於所有主機的例外。
- **稽核人員（`auditor`）：** 可以檢視所有畫面，包含系統管理與稽核記錄，但無法變更。

### 網頁管理介面的頁面

| 頁面 | 用途 |
|---|---|
| **今日** | 每日總覽：未處理的緊急漏洞、逾期漏洞、等待匯入的套件、**待核准**、**復原與保留**、24 小時內到期的例外，以及依套件升級分組的緊急清單（附 **查看計畫** 或沒有計畫的原因）。 |
| **風險總覽** | 依優先順序的 30 天未處理漏洞趨勢、平均修正時間與政策目標的比較、逾期主機清單，以及將漏洞匯出為 CSV/JSON。 |
| **CVE 詳細資料** | 搜尋並查看單一 CVE：受影響的套件、修正版本、最早期限、廠商公告、受影響的主機清單，以及記錄政策例外。 |
| **核准** | 檢查等待核准的計畫、查看受影響的主機與目標版本，然後核准、排定開始時間，或填寫原因後拒絕。 |
| **推出** | 依階段追蹤進行中與已結束的推出、暫停/繼續/停止計畫，並開啟 **推出詳細資料** 查看各主機的時間軸。 |
| **復原** | 查看復原、失敗與保留中的項目；解除保留（管理員）、排程重試、記錄例外，或撰寫工單草稿。 |
| **資產** | 受管理主機的清單，附摘要數字與篩選條件。選擇主機後，側邊面板會顯示主機詳細資料、修補狀態（`allow_patch`、`stateful`、`reboot_required`、套件管理程式、自動更新程式、保留）、有漏洞的套件、套件庫、已安裝的套件、群組與負責團隊設定，以及移除主機。 |
| **套件庫與匯入** | 主機回報的套件庫，以及內部套件庫缺少的修正套件清單；可以下載 CSV 供匯入內部套件庫使用。 |
| **修補政策** | 檢視（所有角色）或設定（管理員）分階段推出的規則：優先順序、金絲雀主機數、各階段百分比、監看時間、外部套件庫、伺服器健康檢查與各群組的覆寫設定。 |
| **升級** | 依套件升級（生態系、套件、修正版本）分組的所有未處理漏洞，並顯示 **查看計畫** 或沒有計畫的原因。 |
| **例外** | 管理有期限的 CVE 例外（單一主機或所有主機），必須填寫到期日與供稽核的原因。生效中的例外會讓符合的漏洞項目不計為未處理。 |
| **系統管理** | 管理 **使用者**、**團隊**、**權杖**（註冊權杖與 `read`/`act` API 權杖）、**政策**（高 EPSS 門檻與各優先順序的期限）、**通知**（Webhook、Slack、SMTP 電子郵件目標與傳送失敗），以及 **漏洞資料**（線上更新或上傳 `.zip` 封存檔）。 |
| **稽核記錄** | 所有變更的記錄，由新到舊排列（時間、操作者、網頁/API 途徑、動作、對象與詳細資料）。 |

### 寄給主機負責人的緊急郵件

1. 在 **系統管理 → 通知** 中設定電子郵件目標。註冊郵件與團隊郵件會使用第一個電子郵件目標的 SMTP 設定、寄件者與語言，只有收件者不同。
2. 在 **系統管理 → 團隊** 中新增或編輯團隊，並在 **團隊電子郵件** 輸入一個共用信箱。請使用不含顯示名稱、最多 254 個字元的地址。清空即可停止寄送團隊郵件。請在 **資產** 中將主機指派給團隊。
3. 當套件清單回報或全面重新比對發現新的緊急問題時，每個受影響的團隊會針對該次結果收到一封郵件。郵件會列出其主機上所有未處理的緊急問題，並依主機、套件與修正版本分組。新的 CVE 會標示 **NEW**。不包含已修正的問題與生效中的例外。團隊不會收到每日摘要。
4. 將主機指派給另一個團隊時，該團隊也會收到主機上原有的未處理緊急問題。郵件會在一分鐘後寄出，因此連續指派多台主機時會合併為一封。第一次輸入團隊的電子郵件地址時也是如此。

請查看每項升級的最早期限與建議動作。您可能需要核准計畫、匯入套件、手動修補、啟用政策，或考慮緩解措施。推出進行中的項目不需要處理。寄送失敗的團隊郵件會重試。請在 **系統管理 → 通知** 中查看傳送失敗的項目。

### 電子郵件與 Slack 訊息

電子郵件與 Slack 目標會以各自設定的語言收到易讀的訊息。一分鐘內發生的事項會合併為一則訊息：

- **等待核准的計畫**，緊急計畫排在前面。期間已決定的計畫不會列出。
- **新的緊急漏洞**與**已逾期的漏洞**：每項套件升級列為一筆，附上主機、CVE、期限與建議動作。

推出中止、主機復原、緊急停止與每日摘要會立即送出，失敗時會附上原因。Webhook 目標則會以 JSON 個別收到每個事件。

---

## 8. 從管理伺服器分階段推出

管理伺服器可以將套件升級分階段推出到 Linux 主機群組。實際的變更與驗證仍由各主機在本機進行，使用的引擎與 `scve fix` 相同。

### 允許在主機上修補（`allow-patch`）

由伺服器發起的修補**預設為關閉**（`allow_patch: false`）。只有主機本身的 `/etc/scve/agent.json` 可以啟用，管理伺服器絕對無法從遠端開啟修補。

在註冊時啟用修補（需要 `root`）：

```sh
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <ENROLLMENT_TOKEN> \
  --fingerprint <SHA256_FINGERPRINT> \
  --group web \
  --allow-patch
```

或在已註冊的主機上，之後再開啟或關閉（需要 `root`）：

```sh
sudo scve agent allow-patch on
sudo scve agent allow-patch off
```

代理程式接收與驗證工作的方式：

- **簽署工作與固定金鑰：** 管理伺服器以自己的 Ed25519 金鑰（`<data>/signing.key`）簽署每項工作（`scve.job/v1`）。註冊時，代理程式會將伺服器的公開金鑰（`server_key`）固定在 `/etc/scve/agent.json`。註冊時未固定 `server_key` 的代理程式會繼續回報套件清單，但在以管理員簽發的新註冊權杖重新註冊之前，不會接受任何工作（重新註冊同一台機器會保留其歷程與保留狀態，並撤銷舊的代理程式權杖）。
- **輪詢間隔：** `scve agent run` 執行期間，代理程式每 **5 分鐘**（±30 秒隨機誤差）查詢一次 `GET /api/v1/agent/jobs`；有未完成的工作時改為每 **60 秒**一次，每次回報套件清單後也會查詢。
- **驗證與執行：** 代理程式會先對收到的原始位元組驗證 Ed25519 簽章，才開始解析內容，接著檢查 `machine_id`、有效時間（`issued_at` 的時鐘誤差在 5 分鐘以內；`not_after` = 簽發時間 + 監看時間 + 1 小時，最多 24 小時）與重複執行防護清單（`/var/lib/scve/jobs-seen.json`，在 `not_after` 之後保留 7 天）。工作由舊到新，一次執行一項。套用之前，代理程式會以 `GET /api/v1/agent/jobs/{id}` 再次確認（如果伺服器回覆 `cancelled` 就不會開始），並重新檢查本機的 `allow_patch` 與 `/etc/scve/checks.json`。伺服器的檢查會與本機檢查合併；`command` 檢查與 `pre_patch`/`post_rollback` hook 仍然**只能**來自 `/etc/scve/checks.json`。回報最終狀態後，代理程式會立即送出最新的套件清單。
- **自動更新程式與重新開機狀態：** 代理程式會偵測啟用中的自動更新程式（`unattended-upgrades`、`apt-daily-upgrade.timer`、`dnf-automatic.timer`、`dnf-automatic-install.timer`、`yum-cron`，無法判斷時為 `unknown`），並隨套件清單回報（`auto_updates`）。有啟用中的自動更新程式時，`scve doctor` 會發出警告，主機詳細資料會顯示它，包含該主機的計畫也會顯示提醒，因為其他更新程式可能會在 scve 之外變更套件。修補後需要重新開機時（例如核心更新），scve 絕不會將主機重新開機；代理程式會回報 `reboot_required`，管理伺服器則會在主機與「核准」畫面上顯示。

### 修補政策

修補政策決定哪些優先順序會建立計畫、是否需要核准、各階段的大小、監看時間（`soak`）、套件庫規則、伺服器健康檢查與各群組的設定。

管理員可以在 **修補政策** 畫面編輯政策（其他角色只能檢視），或使用 `GET /api/v1/policy` 與 `PUT /api/v1/policy`（需要管理員的網頁工作階段）。如果 JSON 無效、欄位未知或重複，或值無效，伺服器會以 HTTP `400` 拒絕，且不會變更任何內容。

伺服器接受的完整政策 JSON 範例：

```json
{
  "by_priority": {
    "urgent": "approval",
    "high": "approval",
    "normal": "off"
  },
  "canary": 1,
  "soak": "15m",
  "rings": [10, 50, 100],
  "external": false,
  "checks": [
    { "kind": "unit", "unit": "nginx.service" },
    { "kind": "http", "url": "http://127.0.0.1/healthz" }
  ],
  "groups": {
    "web": {
      "window": {
        "days": ["mon", "tue", "wed", "thu"],
        "start": "22:00",
        "end": "05:00",
        "tz": "Asia/Seoul"
      },
      "max_parallel": 5,
      "canary_hosts": ["web-01"],
      "by_priority": {
        "urgent": "auto"
      },
      "checks": [
        { "kind": "port", "addr": "127.0.0.1:443" },
        { "kind": "error_rate", "url": "http://127.0.0.1:8080/health", "max_pct": 1.0 }
      ]
    }
  }
}
```

#### 政策欄位與驗證

| 欄位 | 允許的值 | 預設值 | 說明 |
|---|---|---|---|
| `by_priority` | `urgent`、`high`、`normal` 各自對應 `auto`、`approval` 或 `off` | `urgent`：`approval`，`high`：`approval`，`normal`：`off` | 在管理員設定 `auto` 之前，不會自動核准任何項目。`off` 不會建立計畫。 |
| `canary` | 非負整數 | `1` | 階段 0（金絲雀）的主機數。`0` 會使用預設值 `1`。 |
| `soak` | 非負的 Go 時間長度（例如 `"15m"`），最長 `23h` | `""`（主機預設值 `5m`） | 安裝並重新啟動後，在每台主機上監看的時間。 |
| `rings` | 1 到 10 個介於 `1`–`100` 的整數，最後為 `100` | `[10, 50, 100]` | 金絲雀之後，每個階段占計畫主機的百分比；最後一個階段（`100`）包含其餘所有主機。 |
| `external` | `true` 或 `false` | `false` | 設為 `false` 時只使用內部套件庫；只能從外部或官方套件庫修正的漏洞不會有計畫。 |
| `checks` | `unit`、`port`、`http`、`error_rate` 檢查的陣列 | `[]` | 套用到所有群組。`port`、`http` 與 `error_rate` 只能針對回送位址（`localhost`、`127.0.0.1`、`::1`）。不接受 `command` 檢查（`400`）。 |
| `groups.<name>.window` | `{ "days": [...], "start": "HH:MM", "end": "HH:MM", "tz": "<IANA TZ>" }` | 無（任何時間） | `days` 使用 `mon`–`sun`（不可為空）；`tz` 必須是有效的 IANA 時區（不可為空或 `"Local"`）。 |
| `groups.<name>.max_parallel` | 非負整數 | `0`（無限制） | 在所有計畫中，這個群組同時可以有未完成（`sent` 或 `running`）工作的主機數上限。`0` 表示在目前階段內不限制。 |
| `groups.<name>.canary_hosts` | 主機名稱的陣列 | `[]` | 指定的主機會優先放入階段 0。 |
| `groups.<name>.by_priority` | 與最上層的 `by_priority` 相同 | 繼承 | 在這個群組中，覆寫特定優先順序的全域模式。 |
| `groups.<name>.checks` | 與最上層的 `checks` 相同 | `[]` | 對這個群組的主機，加在最上層的 `checks` 之後。 |

### 什麼是計畫

對於每個 `(group, ecosystem, package)` 組合，伺服器最多保有**一個未完成的計畫**。有來源套件名稱時使用該名稱，否則使用二進位套件名稱。

- **各主機的目標：** 計畫中的每台主機都有自己確切的二進位套件目標，也就是在其允許的套件庫所提供的版本中，能修正該套件所有未處理漏洞（優先順序模式不是 `off`）的最低可用版本。在 Debian 與 Ubuntu 上，由相同來源建置的所有已安裝二進位套件會一起升級到相同的來源版本。
- **計畫的優先順序：** 計畫所含漏洞中最高的優先順序。不包含模式為 `off` 的漏洞。
- **計畫狀態：** `needs-approval` → `approved` → `running` → `done`。其他狀態：`paused`（已暫停）、`halted`（有主機失敗）、`stopped`（由人員永久停止）、`rejected`（填寫原因後拒絕）、`superseded`（開始前已被取代）、`expired`（主機不再需要該升級）。
- **計畫中的主機狀態：** `pending` → `sent` → `running` → `done` | `rolled-back` | `failed`（`rollback-failed` 或 `failed-needs-human`）| `refused`（在變更任何內容之前拒絕）| `lost`（工作過期，未收到最終回報）| `skipped`（主機不再需要該升級、無法接受工作，或需要匯入）。
- **成員更新：** 在送出任何工作之前，只要套件清單或漏洞資料有變更，就會重新計算目標與階段分配。送出第一項工作之後，新加入的主機會放入最後一個尚未開始的階段（或其後的新階段），不再需要升級的主機則變為 `skipped`。

### 核准流程

政策模式為 `approval` 時，計畫一開始的狀態為 `needs-approval`。即使模式為 `auto`，在下列情況下伺服器**一律**需要人員核准（`needs-approval`）：

- 計畫中有主機回報 `stateful: true`
- 計畫中有主機的 `allow_patch` 為 `false`
- 計畫中的主機與套件有生效中的**保留**
- 計畫中有主機本身所含的最高優先順序需要 `approval`

對 `needs-approval` 狀態的計畫可以執行的動作：

- **核准**（`POST /api/v1/plans/{id}/approve`）：將計畫標記為 `approved`，在維護時段與政策允許時立即開始工作。
- **指定開始時間並核准**（`POST /api/v1/plans/{id}/approve`，內容為 `{"start_after": "<RFC3339 UTC>"}`；在介面上使用 **變更排程** → **核准並排程**）：在所選 UTC 時間或之後的第一個維護時段開始。
- **拒絕**（`POST /api/v1/plans/{id}/reject`，內容為 `{"reason": "..."}`）：將計畫標記為 `rejected`，並將必填的原因寫入稽核記錄。

各角色的權限：

- **資安負責人（`admin`）：** 可以核准、排程、拒絕、暫停、繼續或停止任何計畫。
- **修補人員（`remediator`）：** 可以看到至少包含一台由自己團隊負責之主機的計畫（主機清單只顯示自己的主機）。**只有當計畫中的所有主機都由自己的團隊負責時**，才能核准、拒絕、暫停、繼續或停止該計畫。如果之後有其他團隊的主機加入已核准的計畫，計畫會回到 `needs-approval`。
- **稽核人員（`auditor`）：** 只能檢視。

### 階段、失敗處理與保留

主機的排列順序為：先是群組的 `canary_hosts`，再依未處理的緊急漏洞由少到多，最後依主機 ID。階段 0（**金絲雀**）包含 `canary` 台主機（預設 `1`），之後依設定的各階段百分比進行（預設為 `10%`、`50%`、`100%`；無條件進位，非空的階段至少 1 台主機）。

階段的進行方式：

- **只有當階段 `n` 的所有主機都為 `done` 或 `skipped` 時**，階段 `n+1` 才會開始。
- `done` 表示主機已完成安裝、重新啟動受影響的服務，並在整段監看時間內通過所有健康檢查。

任何主機失敗時（`rolled-back`、`failed`、`refused` 或 `lost`）：

1. **在主機上自動復原：** 除非主機標記為 `stateful: true`，否則主機引擎會自動恢復先前的套件版本、重新啟動服務，並再次執行健康檢查。
2. **中止計畫：** 伺服器將計畫設為 `halted`、停止送出工作、取消仍為 `sent`（尚未開始）的工作，並將通知排入佇列（`rollout-halted`，有復原時另加 `host-rolled-back`）。其他主機上已是 `running` 的工作絕不會中途強制結束，而是由主機引擎安全完成。
3. **記錄保留：** 伺服器會為 `(host, package)` 記錄**保留**。保留生效期間，之後包含該主機與套件的每個計畫都需要人員核准（`needs-approval`），即使政策為 `auto` 也一樣。

解除保留的方式：

1. 在 **復原** 或 **推出詳細資料**（**主機時間軸**）中調查失敗的步驟與輸出，並修正根本問題。
2. 以管理員身分開啟 **復原**，在該項目上按一下 **解除保留**（或以管理員的網頁工作階段呼叫 `DELETE /api/v1/holds/{id}`）。解除保留會寫入稽核記錄，並保留復原歷程。
3. `halted` 的計畫本身無法繼續；必要時請停止該計畫。解除保留後（或有更新的目標版本發布後），伺服器會建立新的計畫。

### 維護時段與同時處理的主機

- **維護時段：** 在 `groups.<name>.window` 中依群組設定。只有當 `tz` 時區的目前時間位於時段內，且已到達 `start_after` 時，各階段才會送出並開始工作。如果 `end` 早於或等於 `start`，時段會跨越午夜（例如從 `mon`–`thu` 的 `22:00` 到隔天 `05:00`）。群組沒有設定時段時，工作可以隨時開始。
- **同時處理的主機（`max_parallel`）：** 限制群組中同時可以有多少台主機有未完成（`sent` 或 `running`）的工作，並跨**所有**計畫計算。`0`（或省略）表示在目前階段內**無限制**。即使沒有限制，金絲雀與每個階段仍必須完成後才會開始下一階段。

### 緊急停止

管理員可以隨時停止所有主機上新的修補：

- 按一下上方列的 **緊急停止** 並確認，可以選擇填寫原因（或以管理員的網頁工作階段呼叫 `POST /api/v1/emergency-stop`，內容為 `{"on": true, "reason": "..."}`）。
- 生效期間，每個頁面都會顯示紅色警示橫幅，說明由誰、何時（UTC）以及為什麼啟動。
- 不會再將新的工作送到任何主機，尚未開始（`sent`）的工作會取消（代理程式查詢 `GET /api/v1/agent/jobs/{id}` 時會收到 `cancelled`，因此不會開始）。主機上已是 `running` 的工作會由主機引擎正常完成。
- 按一下上方列的 **解除緊急停止**（或送出 `{"on": false, "reason": "..."}`），即可再次允許新的工作。啟動與解除都會寫入稽核記錄，並送出 `emergency-stop` 通知。

### 資安負責人在各畫面看到的內容

| 畫面 | 顯示內容與可執行的動作 |
|---|---|
| **今日** | 新增兩張動作卡片：**待核准**（數量，開啟 **核准**）與 **復原與保留**（保留中的數量，開啟 **復原**）。每筆緊急升級都會顯示 **查看計畫** 或沒有計畫的原因（`沒有計畫 · 政策已停用`、`沒有計畫 · 需要匯入`、`沒有計畫 · 外部套件庫已停用`、`沒有計畫 · 主機已停用修補` 或 `沒有進行中的計畫 · 請檢查政策與可用的套件`）。 |
| **升級** | 每筆套件升級也會顯示 **查看計畫**（連結到進行中的計畫）或沒有計畫的確切原因。 |
| **核准** | 篩選按鈕（**需要核准**、**緊急**、**需要重新開機**、**已決定**）與核准卡片。卡片顯示優先順序、KEV 與修正標記、群組、生態系、套件管理程式、需要重新開機的標記、政策要求核准的原因、維護時段、負責團隊、相關的 CVE、受影響的套件、階段預覽與可展開的各主機目標版本，並提供 **核准**、**變更排程**（指定 UTC 開始時間並核准）與 **拒絕**（必須填寫原因）動作。在手機上會先顯示摘要，按 **詳細資料** 可展開其餘內容。 |
| **推出** | 進行中與過去的計畫，可依狀態與群組篩選；顯示各階段的進度列（`金絲雀`、`階段 1`、`階段 2`…）、主機數與檢查通過的摘要。中止時會顯示失敗的階段、主機與檢查。另有 **暫停** / **繼續** / **停止** 控制項，以及 **主機時間軸** 的連結。 |
| **推出詳細資料** | 計畫摘要、可依階段篩選的主機表格，以及 **主機時間軸**。時間軸列出主機回報的每個步驟（`checking-before`、`snapshot`、`fetching`、`installing`、`restarting`、`checking`、復原步驟），附上時間戳記、目標版本、自動更新程式的提醒、保留與計畫的稽核歷程。 |
| **復原** | 復原、失敗與保留中項目的表格（可篩選 **僅顯示保留中**），顯示主機、套件版本歷程（`原版本 → 失敗的目標版本 → 恢復的版本`）、失敗的步驟與輸出，以及保留狀態。可執行的動作：**解除保留**（管理員）、**排程重試**（有等待中的新計畫時）、**標記例外**、**工單草稿**（只產生本機文字，不會送出任何內容），以及開啟主機時間軸。 |
| **修補政策** | 編輯時即時更新的白話 **政策摘要**、優先順序規則（`需要核准`、`自動`、`關閉`）、金絲雀主機數、各階段百分比、監看時間（`soak`）、外部套件庫開關、伺服器健康檢查（`服務執行中`、`連接埠開啟`、`HTTP 檢查`、`錯誤率`），以及各群組的規則表格（維護時段、同時處理的主機上限、金絲雀主機名稱、優先順序覆寫、群組健康檢查）。管理員可以編輯，其他角色只能檢視。 |
| **資產**（主機詳細資料面板） | **修補** 區段顯示 **允許修補**（`allow_patch`）、**保存狀態資料的主機**（`stateful`）、**需要重新開機**（`reboot_required`）、**套件管理程式**（`engine`）、**自動更新程式**（`auto_updates`，啟用時附警告），以及該主機保留中的項目。 |
| **上方列** | 僅限管理員的 **緊急停止** / **解除緊急停止** 按鈕；緊急停止生效期間，每個頁面都會顯示紅色警示橫幅。 |

### 在 Windows Server 上安裝更新

管理伺服器可以在 Windows Server 上安裝累積更新，計畫、階段、維護時段與緊急停止都和 Linux 相同。由於更新需要重新開機，還需要了解以下事項：

1. **在伺服器上允許**，請以系統管理員身分執行。兩個開關一開始都是關閉的，而且只能在這台伺服器上開啟：

```powershell
& 'C:\Program Files\scve\scve.exe' agent allow-patch on
& 'C:\Program Files\scve\scve.exe' agent allow-restart on
```

2. **核准計畫。** 無論政策如何設定，Windows 的計畫一律需要人員核准。
3. **重新開機：** scve 會在安裝完成一分鐘後將 Windows 重新開機，並在工作開始時的同一個維護時段內進行。大型更新可能比短的時段還久，請設定數小時的時段。

scve 對單一伺服器的處理方式：

- **之前：** 如果已在等待重新開機、未提供該更新，或健康檢查已經失敗，則拒絕執行。
- **重新開機之後：** 比對組建編號，並在監看時間內執行健康檢查。服務有五分鐘的啟動時間。
- **檢查失敗時：** 移除更新、再次重新開機，然後重新檢查。保存狀態資料的伺服器會維持現狀，留待人工處理。
- **請先建立快照或備份。** Windows 有時無法移除更新，例如執行 `DISM /ResetBase` 之後。這時 scve 會回報需要人工檢查，不會再變更其他內容。

**健康檢查**從 `C:\ProgramData\scve\checks.json` 讀取，格式與 Linux 相同。`unit` 為 Windows 服務的名稱，例如 `W3SVC`。不支援 hook。

**更新的來源：** 由伺服器的 Windows Update Agent 從 WSUS 取得；政策允許外部套件庫時，也可以從 Microsoft 取得。請關閉 Windows 的自動安裝，否則 Windows 可能會在計畫之外更新伺服器。需要接受授權條款的更新會遭到拒絕，必須由人員在 Windows Update 中接受。

### 從管理伺服器部署到 Kubernetes

管理伺服器可以顯示叢集的工作負載，並一次將修正後的映像檔部署到一個容器。管理伺服器絕不會取得叢集的存取權限：每個叢集由一台已註冊的 Linux 主機擔任*閘道*，代為執行 `kubectl`。兩個開關都只存在於該主機上，預設為關閉。

```sh
# 在閘道上執行，必須已安裝 kubectl。允許代理程式列出工作負載
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
# 另外允許管理伺服器透過這台主機變更映像檔
sudo scve agent allow-deploy on
# 另外允許來自其他登錄庫或儲存庫的映像檔
sudo scve agent allow-deploy on --image-from registry.corp/shop

# 取消允許
sudo scve agent allow-deploy off
sudo scve agent kubernetes off
```

- **kubeconfig** 必須屬於 root，且只有 root 可以寫入該檔案與其目錄。請只給予該帳號必要的權限：對 Deployment、StatefulSet、DaemonSet 與 Pod 的 `get` 與 `list`，對這三種工作負載的 `patch`；如果要部署 StatefulSet，還需要對 Pod 的 `delete`。
- **映像檔的允許來源：** 沒有 `--image-from` 時，只能來自容器目前使用的儲存庫。這項檢查由閘道自行進行，因此即使管理伺服器落入他人手中，也無法將不相關的映像檔帶入叢集。請指定登錄庫或其中的路徑，不要加標籤：`registry.corp:5000`、`registry.corp/shop`、`docker.io/library/nginx`。該路徑之下的所有內容也都允許。這個選項可以重複使用，之後再次執行會加入清單。`allow-deploy off` 會清除清單。換回先前的映像檔則一律允許。
- **重新註冊**，或變更 kubeconfig 或 context 後，部署會關閉，直到您再次允許。
- **會離開主機的資料：** 名稱、映像檔、Pod 數量與狀態。不包含環境變數、Secret 或註解（annotation）。

開啟 **修補與復原 → Kubernetes**。工作負載每 5 分鐘回報一次。如果有代理程式回報過使用該映像檔的容器，會一併顯示映像檔的未處理漏洞數；否則顯示為不明。

1. 選擇 **部署映像檔**，輸入修正後的映像檔並開始。管理員可以執行，修補人員則可以對其團隊的主機執行。計畫或排程都不會啟動部署。
2. 監看各個步驟。檢查與拒絕條件都和 `scve k8s redeploy` 相同；新的映像檔無法維持健康時，scve 會換回先前的映像檔。
3. **換回先前的映像檔** 可以復原工作負載最近一次完成的部署。

- **閘道一次處理一項部署。** 其他部署會等待，並顯示前面還有幾項。這段等待時間不計入期限，最多 4 小時；除此之外，15 分鐘內沒有開始的部署會過期。開始之前可以取消，開始之後則無法取消。
- 緊急停止會阻止新的部署，也包含換回先前映像檔的部署。
- **如果換回先前的映像檔失敗**，或工作負載因其他原因而不健康，請在該處選擇 **部署映像檔**，輸入可以正常運作的映像檔，並確認這是修復。閘道的 scve 必須為 v0.9 以上。修復無法復原，因為先前的映像檔本來就有問題。
- 如果上次回報之後有人變更了映像檔，閘道會拒絕執行，且不變更任何內容。
- 如果代理程式中斷，重新啟動後會換回先前的映像檔。如果發現不是自己所做的變更，則不會更動工作負載，並要求人工檢查。

---

## 9. 疑難排解

`scve doctor` 常見的失敗與警告，以及處理方式：

| 檢查輸出 | 原因 | 處理方式 |
|---|---|---|
| `FAIL 作業系統 · -` | 不支援的發行版，或無法讀取 `os-release` | 檢查 `/etc/os-release`（或 `--root`）。確認主機使用 Debian、Ubuntu、RHEL、Rocky Linux 或 AlmaLinux。 |
| `WARN 自動更新程式（...）可能會在 scve 之外變更套件。` | 有其他自動更新程式（`unattended-upgrades`、`apt-daily-upgrade.timer`、`dnf-automatic.timer`、`dnf-automatic-install.timer` 或 `yum-cron`）啟用中 | 如果只要由 scve 管理修補，請停用其他更新程式；否則請協調排程，避免在 scve 之外變更套件。 |
| `FAIL 已安裝套件 · 0`（dpkg） | 無法讀取 `/var/lib/dpkg/status` | 檢查 `/var/lib/dpkg/status`（或 `--root`）的路徑與讀取權限。 |
| `FAIL 已安裝套件 · 0`（RPM） | 掃描 `/` 以外的 `--root`，但沒有 RPM 清單 | 以 `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` 匯出清單，存成 `--root` 下的 `rpm-qa.txt`（供 `doctor` 使用），或對 `scve scan` 使用 `--rpm-list FILE`。 |
| `FAIL 資料目錄 · ...` | 資料目錄無法寫入 | 以可以寫入 `/var/lib/scve` 的權限執行，或以 `--data DIR` 或 `SCVE_DATA` 指定可寫入的目錄。 |
| `FAIL 漏洞資料庫` | 缺少這個版本的 OSV、KEV 或 EPSS 資料 | 針對這台主機的生態系執行 `scve db update`（線上）或 `scve db import PATH`（離線）。 |
| `WARN 最舊資料庫檔案的上次更新 ...`（超過 48 小時） | 漏洞資料已超過 2 天 | 以 `scve db update` 更新資料，或以 `scve db import` 匯入較新的封存檔。 |
| 已啟用的套件庫顯示 `FAIL` 或 `WARN` / 位置為 `不明` | 套件庫設定錯誤、沒有已啟用的套件庫，或 URL 含有未展開的變數 | 檢查 `/etc/apt/sources.list*` 或 `/etc/yum.repos.d/*.repo`。如果內部套件庫標示為 `外部`，請對 `scve scan` 與 `scve fix` 使用 `--internal-suffix <domain>`。 |
| `WARN 本機套件庫索引 · 0` | 套件管理程式的快取是空的 | 重新整理本機快取（`sudo apt-get update` 或 `sudo dnf makecache`）。 |
| `WARN 已略過 ...primary.xml.zst` | RPM 快取使用 Zstandard 壓縮 | 如果需要讓 `scve scan` 讀取該索引，請解壓縮 `.zst` 檔案。 |
| `FAIL https://...`（網路檢查） | 無法對外使用 HTTPS，或 Proxy 設定錯誤 | 檢查防火牆與 Proxy 設定（`HTTPS_PROXY`）；離線主機請執行 `scve doctor --offline`，並使用 `scve db import`。 |

### 分階段推出

- **沒有出現計畫：**
  - **該優先順序的政策為 `off`：** `normal` 預設為 `off`。請在 **修補政策** 中檢查全域的 `by_priority` 與主機群組的覆寫設定。
  - **`external` 為 `false`，但修正只存在於外部或官方套件庫：** 請將修正套件匯入內部套件庫（請見 **套件庫與匯入**），或在 **修補政策** 中啟用 **允許外部套件庫**（`"external": true`）。
  - **沒有主機允許修補：** 請在目標主機上啟用修補（`sudo scve agent allow-patch on`），並確認主機已回報套件清單。
  - **相同目標的先前計畫已拒絕或停止：** 拒絕或停止的決定會持續有效，直到出現更新的修正版本（如果先前是中止，則直到解除保留）。
- **主機已略過（`skipped`）：**
  - **`allow_patch` 已關閉：** 主機會顯示 `這台主機未啟用修補。`。請在該伺服器上執行 `sudo scve agent allow-patch on`。
  - **代理程式太舊，或沒有固定的 `server_key`：** 在支援簽署工作之前註冊的代理程式（或回報 `engine: none` 的代理程式）無法接受工作。請升級主機上的 `scve`，並以新的註冊權杖重新註冊（`--allow-patch`）。
  - **已由其他更新程式（或手動）修正：** 下次回報套件清單後，主機不再需要目標版本，會標示為 `skipped`。
  - **允許的套件庫沒有該套件（`needs-import`）：** 請將修正版本匯入主機的內部套件庫（或在適當時允許外部套件庫），並重新整理主機的套件快取（`apt-get update` / `dnf makecache`）。
- **計畫一直在等待（`approved`，或主機維持 `pending`）：**
  - **不在維護時段內（或 `start_after` 是未來的時間）：** 請在 **修補政策** 中檢查群組的 `window`（`days`、`start`、`end`、`tz`），以及計畫排定的 UTC 開始時間。
  - **已達 `max_parallel`：** 同一群組的其他主機在這個或其他計畫中，已有 `sent` 或 `running` 的工作。有空位時就會立即送出工作（或將 `max_parallel` 設為 `0`，不限制數量）。
  - **前一個階段尚未完成：** 階段 `n+1` 會等到階段 `n`（包含金絲雀）的所有主機完成整段監看時間（`done`）或已 `skipped`。
  - **緊急停止生效中，或主機忙碌：** 請查看上方是否顯示紅色的 **緊急停止生效中** 橫幅，或主機是否正在執行其他計畫的工作。

### 其他常見問題

- **`scve fix` 因 `/etc/scve/checks.json` 錯誤而拒絕執行：** 請確認檔案是只含支援欄位的有效 JSON、屬於 `root`，且群組與其他使用者不得寫入（`sudo chown root:root /etc/scve/checks.json && sudo chmod 600 /etc/scve/checks.json`）。
- **`scve fix` 因有未完成的交易而拒絕執行：** 執行 `scve tx list` 查看中斷的交易，然後執行 `sudo scve rollback <tx-id>`（或 `sudo scve rollback --last`）完成處理，再開始新的修補。
- **伺服器使用自我簽署的 TLS 憑證時，`scve agent enroll` 失敗：** 請加上 `--fingerprint <SHA256>`，使用 `scve serve` 啟動時顯示的指紋。
- **已註冊的主機沒有出現在管理伺服器中：** 新的管理伺服器沒有漏洞資料，還無法檢查主機。這時每個畫面上方都會顯示 **等待漏洞資料的主機**：請按 **從網際網路更新**，在離線環境中則使用 **匯入封存檔**。資料到達後約一分鐘內，主機就會出現。如果沒有顯示這項通知，請在主機上以 `journalctl -u scve-agent` 查看套件清單無法送達的原因。
- **變更後 `scve-server` 無法啟動：** `journalctl -u scve-server -n 20` 會顯示原因。如果憑證或金鑰出現 `permission denied`，表示使用者 `scve-server` 無法讀取該檔案：請見[以服務執行](#以服務執行)。
- **因映像檔來源而拒絕部署：** 請在閘道上以 `sudo scve agent allow-deploy on --image-from REGISTRY/PATH` 允許該來源。
- **`scve serve` 顯示缺少 `signing.key`：** 主機只接受以這把金鑰簽署的工作。請從備份取回該檔案。沒有備份時，請建立新的金鑰並重新註冊所有主機：`openssl rand -base64 32 | sudo install -m 0600 -o scve-server -g scve-server /dev/stdin /var/lib/scve-server/signing.key`。
- **`scve serve` 因 `signing.key` 的權限而拒絕啟動：** 請在伺服器的資料目錄中執行 `chmod 0600 signing.key`，限制 `<data>/signing.key` 的權限。

---

## 10. 授權

scve 是採用 **Apache License 2.0** 的開放原始碼軟體（`https://www.apache.org/licenses/LICENSE-2.0`）。

摘要：

- **允許的範圍：** 任何人都可以使用、修改、散布與銷售 scve，也可以納入其他產品或服務。
- **散布時：** 請附上授權條款全文與 `NOTICE` 檔案，保留著作權聲明，並標示您修改過的檔案。授權不包含將 scve 名稱作為商標使用的權利。
- **內含的其他軟體：** 每個下載檔案都附有 `THIRD_PARTY_NOTICES.txt`，列出 scve 內含的其他開放原始碼軟體及其授權條款。散布 scve 時，請一併附上此檔案。
- **擔保：** 本軟體依「現狀」提供，不附帶任何擔保，作者也不承擔任何責任。
- **先前的版本：** v0.10.0-beta.2 以前（含）的版本以 PolyForm Internal Use License 1.0.0 發行。
