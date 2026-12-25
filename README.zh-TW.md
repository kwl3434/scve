<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · **繁體中文**

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve 會找出 Linux 伺服器上有漏洞的套件，依緊急程度排序，並從伺服器原本使用的套件庫安裝修正版本。如果修補後服務無法正常運作，scve 會自動復原到先前的版本。scve 也能在 Windows Server 上安裝安全性更新，以及將修正後的映像檔部署到 Kubernetes；檢查失敗時，同樣會自動復原。

> **目前狀態：** 漏洞偵測、管理伺服器、可自動復原的修補，以及分階段推出都已完成，並經過**充分測試**。每次變更都會在 12 個 Linux 版本上，以 6 個實際的應用程式（nginx、Apache、OpenSSL、curl、Java、Node.js）測試修補、手動復原，以及健康檢查失敗後的自動復原。跨多台主機的分階段推出也已在實際的 Linux 主機上測試。Windows Server 更新與 Kubernetes 部署是較新的功能，測試範圍仍較有限。請參閱[支援的版本與測試方式](#支援的-linux-版本與測試方式)。
>
> **準備在正式環境的伺服器上安裝 scve 嗎？我們可以協助**安裝、設定健康檢查與進行最初的推出：[建立 Issue](https://github.com/kwl3434/scve/issues/new?template=1-install-support.yml)。可以使用繁體中文。

## 示範

在 Ubuntu 24.04 上的實際執行過程（時間已縮短）：scve 找到有漏洞的 nginx 並進行修補，安裝後健康檢查失敗，scve 便自動換回先前的版本。

![scve 示範：修補、健康檢查失敗、自動復原](docs/media/demo-rollback.svg)

網頁管理介面，從註冊第一台伺服器到復原有問題的修補，在三台實際的 Linux 測試伺服器上錄製（已剪去等待時間，畫面為英文）：

![scve 管理介面示範：註冊、通知、核准、分階段推出、自動復原、緊急停止](docs/media/demo.en.gif)

示範內容：

1. **新增負責團隊**：使用一個共用的電子郵件地址。
2. **註冊伺服器**：將可直接執行的命令寄給負責人。
3. **查看漏洞**：檢視每台伺服器的漏洞，並指派負責團隊。
4. **緊急通知**：出現已遭利用的漏洞時，每個團隊會收到一封郵件，列出各伺服器需要處理的事項。
5. **今日工作**：集中在一個畫面，並可查看每個 CVE 的詳細資料。
6. **核准**：在人員核准之前，不會進行任何修補。
7. **分階段推出**：先處理一台伺服器，維持健康才會繼續下一台。
8. **自動復原**：檢查失敗時換回舊版本並停止推出。示範中的失敗是刻意製造的。
9. **緊急停止**：按一個按鈕，就能停止所有伺服器上新的修補。
10. **政策與稽核記錄**：設定自己的規則，並記錄誰做了什麼。

## 安裝

scve 有兩個發行頻道（請參閱[版本與頻道](#版本與頻道)）。以下命令會安裝 **stable（正式版）** 頻道。若要搶先使用新功能，請將 `stable` 改為 `edge`，並將 `scve.repo` 改為 `scve-edge.repo`。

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

套件會安裝 `/usr/bin/scve`，以及 systemd 單元 `scve-agent.service` 與 `scve-server.service`（在註冊代理程式或建立第一位管理員之前不會啟用）。企業可以將 `.deb`/`.rpm` 複製到自己的內部套件庫，讓 scve 像其他套件一樣更新。

## 版本與頻道

[![stable](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fstable.json)](https://github.com/kwl3434/scve/releases/latest) [![edge](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fedge.json)](https://github.com/kwl3434/scve/releases)

| 頻道 | 版本標籤 | 內容 | apt | dnf |
|---|---|---|---|---|
| **stable**（正式版） | `vX.Y.Z`（例如 `v1.0.0`） | 正式發行版本。同一個正式版系列只會加入修正，以修訂版本（`v1.0.1`）發行。 | `stable` | `scve.repo` |
| **edge**（新功能） | `vX.Y.Z-beta.N`、`vX.Y.Z-rc.N`（先前為 `-alpha.N`） | 新功能完成後立即提供。在進入正式版之前仍可能變更。 | `edge` | `scve-edge.repo` |

版本號碼遵循[語意化版本](https://semver.org/lang/zh-TW/)：不相容的變更為 MAJOR，新功能為 MINOR，修正為 PATCH。在 1.0.0 之前，MINOR 版本仍可能改變行為，並會在版本說明中註明。在 [Releases](https://github.com/kwl3434/scve/releases) 頁面上，正式版標示為 *Latest*，edge 版標示為 *Pre-release*。上方的徽章會顯示各頻道的最新版本。**edge 會自動發行：** 每當有變更 scve 本身的內容（不含僅修改文件或測試）合併到 `main`，就會發行下一個 edge 版本（`v0.4.0-beta.1`、`v0.4.0-beta.2`…）與其套件，但必須先通過該次提交的所有測試。正式版由人工發行。apt 與 dnf 套件庫保留最新的 10 個正式版與 5 個 edge 版；所有版本都會保留在 Releases 頁面。

## 下載

Linux（amd64、arm64）與 Windows（amd64）的執行檔以及 `SHA256SUMS` 都在 [Releases](https://github.com/kwl3434/scve/releases) 頁面。

## 功能

- **尋找** — 讀取已安裝的套件（dpkg、rpm 或 CycloneDX SBOM），並與 OSV 漏洞資料比對。使用 `--libraries` 時，也會尋找應用程式自帶的 Python、Node.js、Go 與 Java 程式庫（僅偵測）。使用 `--containers` 時，也會讀取主機上執行中的容器（Docker、Podman、containerd、CRI-O；僅偵測）。
- **排序** — 依據 CISA KEV（已實際遭利用）與 FIRST EPSS（遭利用的機率），將每個漏洞標示為*緊急*、*高*或*一般*，並訂出處理期限。
- **修補** — 以 apt 或 dnf/yum 安裝修正版本。優先使用內部套件庫；只有在伺服器可以連線且您允許時，才會使用官方套件庫。scve 會選擇能修正漏洞的最低版本。如果套件庫無法提供全部修正，則安裝可取得的最高修正版本，並列出其餘需要匯入套件庫的項目。
- **復原** — 在修補前後檢查您的服務（systemd 狀態、連接埠、HTTP、自訂命令），檢查失敗時換回先前的版本。資料庫等保存狀態資料的主機絕不會自動復原，而是標示為需要人工處理。
- **管理** — 供資安團隊使用的網頁管理介面（英文、韓文、日文、繁體中文），以及每台伺服器上的代理程式。管理伺服器絕對無法讓主機執行任意命令。從 v0.9.0 起，它以專用使用者而非 root 執行，只要一個命令就能[備份或還原](docs/manual/en/README.md#back-up-and-restore-the-manager)，使用者也可以自行變更密碼，並透過驗證器應用程式開啟[雙重驗證](docs/manual/en/README.md#two-factor-sign-in)。
- **分階段推出** — 依優先順序與主機群組設定修補政策，檢查並核准計畫（或預約開始時間），在維護時段內以簽署過的工作分階段推出（金絲雀 → 10% → 50% → 全部）。任何失敗都會自動中止，並進行復原與保留；緊急停止可以停止所有新的工作。每台主機都必須明確允許後才會修補。
- **Windows Server** — 在 Windows Server 2016 到 2025 上尋找缺少的安全性更新。經人員核准後，安裝累積更新並重新開機；健康檢查失敗時會再移除該更新。Windows 並非所有更新都能移除，因此請先建立快照或備份。
- **Kubernetes** — 將修正後的映像檔部署到 Deployment、StatefulSet 或 DaemonSet 並進行監看，如果無法維持健康就換回先前的映像檔。可以使用 `scve k8s redeploy`，或透過網頁管理介面（v0.8.0 起）。管理伺服器絕不會取得叢集的存取權限；由一台已註冊的 Linux 主機代為執行 `kubectl`，而且必須先在該主機上允許部署。從 v0.9.0 起，該主機只接受來自容器目前使用的儲存庫，或您所允許位置的映像檔。
- **離線環境** — 漏洞資料可以從檔案匯入，不必下載。

## 支援的 Linux 版本與測試方式

支援：Debian 12、13；Ubuntu 22.04、24.04、26.04；RHEL、AlmaLinux 與 Rocky Linux 8、9、10（提供 amd64 與 arm64 執行檔；測試在 amd64 上進行）。在 Fedora、Oracle Linux 等其他發行版上，`scve doctor` 與 `scve scan` 會顯示清楚的訊息並拒絕執行。

Windows Server 2016、2019、2022、23H2、2025（amd64）：僅限作業系統更新，不包含應用程式、.NET 或 SQL Server。

### 每次變更的自動測試

每個 pull request 與 `main` 的每次變更都會執行：

- **單元測試**（`go vet`、`go test`）與網頁管理介面的測試，以及 Linux arm64 的建置。
- **套件：** 在 GitHub Actions 執行環境中建置、安裝並移除 `.deb`，並在不重新啟動的情況下升級執行中的管理伺服器與代理程式。接著備份管理伺服器、刪除後再還原。
- **程式庫與容器：** 必須能找到舊版的 Python、Node.js、Go 與 Java 程式庫，以及在 Docker 與 Podman 中執行的舊版公開映像檔。
- **Windows Server 2022 與 2025：** 在 GitHub Actions 執行環境中尋找缺少的更新，也透過管理伺服器與以服務執行的代理程式進行。這項測試不會安裝任何更新。
- **Kubernetes：** 在實際的叢集（kind）中，部署正常的映像檔並復原；有問題的映像檔則必須自動換回。也會透過實際的管理伺服器與代理程式，以 Deployment 進行相同的測試，包括在途中強制結束代理程式。
- **在容器中執行實際的發行版：** 以下每個版本都在全新的 GitHub Actions 執行環境（Ubuntu、amd64）中，於具特殊權限的 Docker 容器內啟動 systemd。以**該版本套件庫提供的最舊版本**安裝六個應用程式：nginx、Apache（`apache2`/`httpd`）、OpenSSL、curl、Java（Debian 12 為 OpenJDK 17，其他為 21）與 Node.js（RHEL 系列 8 與 9 使用最新的模組串流 nodejs:26）。接著執行 `scve doctor`、`scve db update`（該版本的實際 OSV 資料）與 `scve scan`，並對每個應用程式執行：`scve fix --plan`、附健康檢查的 `scve fix`（nginx 與 Apache 檢查服務與網頁，其他以命令檢查）、手動的 `scve rollback --last`，以及以安裝後必定失敗的健康檢查觸發的**自動復原**。兩種復原都必須恢復舊版本，且應用程式能正常運作。

最新結果會在 `main` 每次變更後以及每週自動更新一次（即使 scve 沒有變更，套件庫也會變更）。將游標移到儲存格上可查看版本，也可以開啟[含版本的表格](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)與[測試執行記錄](https://github.com/kwl3434/scve/actions/workflows/distros.yml?query=branch%3Amain)：

[![最新的發行版測試結果](https://raw.githubusercontent.com/kwl3434/scve/test-results/distros/results.svg)](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)

✓ 已完成計畫、修補、手動復原與自動復原 · – 套件庫只提供一個版本，沒有可修補的項目 · ○ 有較新的版本，但 OSV 資料中沒有已安裝版本的公告，因此 scve 正確判斷為沒有需要修正的項目 · ✗ 失敗。

這些測試已經找出並修正了實際的錯誤：AlmaLinux 8 的模組串流（nginx:1.14 與 1.22）、RHEL 系列的 Node.js（nodejs:26），以及 dnf 復原時安裝了新的弱相依套件（8 版的 openssl-pkcs11）。詳細資料：[發行版測試](test/distros/README.md)。

每週一次以及相依項目變更時，會檢查構成 scve 的程式碼與開發工具是否有已知的漏洞（`govulncheck`、`npm audit`）。

### 在實際主機上的測試

在 WSL 2 Linux 主機（Windows 11）上：

- Ubuntu 24.04 與 AlmaLinux 9：nginx 修補、手動復原，以及健康檢查失敗後的自動復原。
- 透過管理伺服器在 3 台主機上分階段推出（2 台 Ubuntu 24.04、1 台 AlmaLinux 9）：先進行金絲雀階段，再進入下一階段，並同時處理多台主機；健康檢查失敗時，該主機會復原、推出會中止，並進入保留狀態。
- 套件庫缺少大部分 nginx 修正的 Rocky Linux 9.8：scve 修補到可取得的最高修正版本，並回報其餘項目需要匯入，之後進行手動與自動復原。
- 在 Ubuntu 與 AlmaLinux 上，從已簽署的 apt 與 dnf 套件庫安裝 scve 本身。

在虛擬的 Windows Server 2022（Server Core、Hyper-V）上，透過管理伺服器：

- 核准並安裝累積更新，重新開機後確認已套用。
- 重新開機後測試服務失敗，scve 便移除該更新、再次重新開機並中止推出。先前的組建與服務都已恢復。

尚未測試：有訂閱的 RHEL 主機、arm64 主機、在 2022 以外的 Windows Server 上安裝與移除需要重新開機的更新、WSUS、受管理的 Kubernetes 叢集（例如 EKS、AKS 與 GKE）與 CRI-O。SUSE 已列入計畫。

## 建置

需要 Go（版本請見 `go.mod`）。網頁管理介面已內建於執行檔中。

```sh
go build -o scve ./cmd/scve
```

重新建置網頁管理介面：`cd web && npm ci && npm run build`。

## 快速開始

```sh
# 1. 下載漏洞資料（離線主機請使用：scve db import FILE）
scve db update

# 2. 檢查這台伺服器
scve doctor
scve scan

# 3. 查看修補會變更什麼（不會變更任何內容）
sudo scve fix --plan

# 4. 修補；服務檢查失敗時會自動復原
sudo scve fix

# 復原上一次修補，或列出過去的修補
sudo scve rollback --last
scve tx list
```

管理伺服器與代理程式：

```sh
scve serve init-admin
scve serve --listen :8443
sudo scve agent enroll --server https://manager:8443 --token TOKEN --allow-patch
# 之後也可以在已註冊的主機上啟用或停用修補：
# sudo scve agent allow-patch on
sudo scve agent run
```

在管理伺服器執行期間進行備份（v0.9.0 起；檔案內含簽署工作的金鑰，請妥善保管）：

```sh
sudo scve serve backup /root/scve-backup.tar.gz --data /var/lib/scve-server
```

將修正後的映像檔部署到 Kubernetes（在任何可以使用 `kubectl` 的電腦上）：

```sh
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
scve k8s undo ID
```

或者透過每個叢集一台已註冊的 Linux 主機，由管理伺服器執行（v0.8.0 起）：

```sh
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
sudo scve agent allow-deploy on
```

不加參數執行 `scve` 可查看所有選項。加上 `--lang zh-TW` 會以繁體中文顯示（v0.10.0 起）。若系統語系為 `zh_TW`，則會自動使用繁體中文。

### `scve fix` 的結束代碼

| 代碼 | 意義 |
|---|---|
| 0 | 已修補，且所有檢查都通過 |
| 2 | 沒有需要處理的項目 |
| 3 | 在變更任何內容之前拒絕執行 |
| 4 | 有檢查失敗，已恢復先前的版本 |
| 5 | 復原失敗，或需要人工檢查主機 |
| 1 | 其他錯誤 |

## 文件

- [使用手冊（英文）](docs/manual/en/README.md)：安裝、漏洞資料、掃描、修補與復原、Kubernetes、管理伺服器與代理程式、密碼、雙重驗證與備份、分階段推出、Windows Server、疑難排解。目前尚無繁體中文版。

## 授權

[PolyForm Internal Use License 1.0.0](LICENSE)。企業可以免費將 scve 用於自身的內部營運，也可以自行修改。若要銷售 scve、以服務形式提供給他人，或將其納入其他產品，則需要另外取得商業授權，請透過 GitHub 與作者聯絡。
