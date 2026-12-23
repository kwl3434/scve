[English](../en/README.md) · **한국어** · [日本語](../ja/README.md)

# scve 사용자 매뉴얼

## 1. scve가 하는 일

scve는 시스템 관리자와 보안 담당자가 Linux 서버의 취약한 패키지를 찾고, 우선순위를 정하고, 안전하게 패치할 수 있도록 돕는 도구입니다.

현재 제공하는 기능은 다음과 같습니다.

- **취약 패키지 탐지:** 설치된 패키지(`dpkg`, `rpm`, CycloneDX JSON SBOM)를 읽어 OSV 취약점 데이터와 대조합니다.
- **우선순위 분류:** CISA KEV(실제 악용 여부), FIRST EPSS(악용 확률), CVSS 점수를 바탕으로 각 취약점을 `긴급(urgent)`, `높음(high)`, `보통(normal)`으로 나누고 조치 기한을 정합니다.
- **저장소 제공 여부 확인:** 서버의 `apt` 또는 `dnf`/`yum` 저장소 설정과 로컬 캐시를 확인해 수정 버전이 내부 저장소에 있는지, 외부 저장소에만 있는지, 아니면 반입이 필요한지 알려 줍니다.
- **단일 서버 패치 및 자동 되돌리기:** 패치 계획을 미리 확인하고, 이전 버전 패키지를 백업한 뒤 허용된 저장소에서 업데이트를 설치합니다. 영향받는 서비스를 재시작하고 일정 시간(soak) 동안 상태를 검사해 이상이 생기면 이전 버전으로 자동 되돌립니다.
- **관리 서버와 에이전트:** 여러 서버의 패키지 정보를 HTTPS로 모아 한국어·영어·일본어를 지원하는 웹 관리 화면에서 관리합니다. 역할별 권한, 팀별 서버 담당, 예외 관리, 알림, 감사 기록을 지원합니다.
- **관리 서버에서의 단계별 배포:** 우선순위와 그룹별 패치 정책, 승인 절차, 작업 허용 시간, 단계별 배포(`카나리 → 10% → 50% → 전체`)를 지원합니다. 서명된 작업과 호스트별 패치 허용(opt-in), 실패 시 자동 중단·롤백·보류, 전체 긴급 중지를 제공합니다.
- **폐쇄망 지원:** 인터넷 연결 없이 파일로 취약점 데이터를 가져와(import) 사용할 수 있습니다.

### 예정된 기능

- **분리망용 중계기(`scve relay`):** 예정.
- **Windows 호스트 지원:** 예정.

---

## 2. 요구 사항 및 지원 시스템

### 지원 Linux 배포판

| 배포판 | 패키지 관리자 | OSV 생태계 형식 |
|---|---|---|
| Debian | `dpkg` / `apt` | `Debian:<주 버전>` (예: `Debian:12`) |
| Ubuntu (`.04`, `.10` 릴리스) | `dpkg` / `apt` | `Ubuntu:22.04:LTS`, `Ubuntu:24.04:LTS`, `Ubuntu:24.10` |
| Red Hat Enterprise Linux | `rpm` / `dnf` 또는 `yum` | `Red Hat:enterprise_linux:<주 버전>` (예: `Red Hat:enterprise_linux:9`) |
| Rocky Linux | `rpm` / `dnf` 또는 `yum` | `Rocky Linux:<주 버전>` (예: `Rocky Linux:9`) |
| AlmaLinux | `rpm` / `dnf` 또는 `yum` | `AlmaLinux:<주 버전>` (예: `AlmaLinux:9`) |

### 기능별 요구 사항

- **서버 점검(`scve scan`, `scve doctor`):** `/etc/os-release`(또는 `/usr/lib/os-release`), 설치 패키지 정보(`/var/lib/dpkg/status` 또는 `rpm -qa`), 저장소 설정 파일, 로컬 저장소 캐시에 대한 읽기 권한이 필요합니다.
- **패치와 되돌리기(`scve fix`, `scve rollback`):**
  - Linux 환경에서 `root` 권한으로 실행해야 합니다.
  - `apt`(`dpkg-query`, `apt-get`), `dnf`(4 또는 5), `yum` 중 하나가 필요합니다.
  - `systemd`(`systemctl`, `systemd-run`)가 필요합니다.
  - 선택 사항: 재시작이 필요한 서비스를 자동 감지하려면 `needrestart`(Debian/Ubuntu) 또는 `needs-restarting`(RHEL 계열)을 설치하세요. 설치되어 있지 않으면 `/etc/scve/checks.json`에 등록된 서비스만 재시작합니다.
  - `/var/lib/scve`에 충분한 여유 공간(`다운로드 크기 × 2 + 200 MiB`)이 필요합니다.
- **관리 서버(`scve serve`):** SQLite 데이터베이스(`scve.db`), TLS 인증서, 취약점 데이터를 저장할 쓰기 가능한 디렉터리가 필요합니다.
- **언어 설정:** CLI 출력은 영어(`en`), 한국어(`ko`), 일본어(`ja`)를 지원합니다. `--lang ko` 옵션을 주거나 `SCVE_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG` 환경 변수를 설정하세요.

---

## 3. 설치

### 방법 A: 배포 실행 파일 내려받기

1. [GitHub Releases](https://github.com/kwl3434/scve/releases) 페이지에서 아키텍처에 맞는 Linux 실행 파일(`amd64` 또는 `arm64`)과 `SHA256SUMS` 파일을 내려받습니다.
2. 설치 전에 체크섬을 검증합니다.

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

3. 실행 파일을 `PATH` 경로에 설치하고 버전을 확인합니다.

```sh
sudo install -m 0755 scve /usr/local/bin/scve
scve version
```

### 방법 B: 소스에서 빌드하기

Go가 필요합니다(버전은 `go.mod` 참고). 웹 관리 화면은 실행 파일 안에 이미 포함되어 있습니다.

```sh
go build -o scve ./cmd/scve
sudo install -m 0755 scve /usr/local/bin/scve
```

내장된 웹 관리 화면까지 다시 빌드하려면(Node.js와 npm 필요):

```sh
cd web && npm ci && npm run build
cd ..
go build -o scve ./cmd/scve
```

---

## 4. 취약점 데이터

scve는 세 가지 데이터를 함께 사용합니다.

- **OSV** (`https://storage.googleapis.com/osv-vulnerabilities/`) — 배포판별 패키지 취약점 정보
- **CISA KEV** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`) — 실제 공격에 악용된 취약점 목록
- **FIRST EPSS** (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`) — 취약점 악용 확률 점수

### 데이터 저장 위치

scve는 다음 순서로 데이터 디렉터리를 결정합니다.

1. `--data DIR` 옵션
2. `SCVE_DATA` 환경 변수
3. `/var/lib/scve` (쓰기 가능한 경우)
4. 사용자 설정 디렉터리 (Linux 기준 `~/.config/scve`)

데이터 디렉터리 안에는 다음 파일이 저장됩니다.

- `osv/<배포판>.zip` (예: `osv/Debian.zip`, `osv/Ubuntu.zip`, `osv/AlmaLinux.zip`)
- `kev.json`
- `epss.csv`
- `meta.json` (갱신 시각, 파일 크기, SHA-256 해시, 포함된 릴리스 목록)

### 온라인 갱신

HTTPS 통신이 가능한 서버에서 현재 OS 릴리스의 취약점 데이터를 내려받습니다.

```sh
sudo scve db update
```

언어 라이브러리도 확인하려면(`scve scan --libraries` 참고) `--libraries`를 붙이세요. 운영체제용 데이터와 함께 Python, Node.js, Go, Java용 데이터를 받습니다(약 280MB, 저장 용량 약 100MB). 갱신할 때마다 붙이지 않으면 이 데이터는 예전 상태로 남습니다.

```sh
sudo scve db update --libraries
```

이 서버에서 실행 중인 컨테이너의 운영체제용 데이터도 받으려면(`scve scan --containers` 참고) `--containers`를 붙이세요.

```sh
sudo scve db update --containers --libraries
```

폐쇄망 반입용 번들을 만들거나 관리 서버용으로 여러 배포판 데이터를 받으려면 `--ecosystem`을 지정하세요.

```sh
scve db update --data ./vulndb --ecosystem Debian:12 --ecosystem Ubuntu:24.04:LTS --ecosystem "Rocky Linux:9"
```

저장된 파일 목록과 갱신 시각(UTC), 크기, SHA-256 값을 확인합니다.

```sh
scve db status
```

### 폐쇄망 오프라인 반입

1. 인터넷이 연결된 장비에서 필요한 배포판의 데이터를 내려받아 압축합니다.

```sh
scve db update --data ./bundle --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
cd bundle && zip -r ../vulndb-bundle.zip osv kev.json epss.csv
```

2. `vulndb-bundle.zip` 파일(또는 폴더 자체)을 폐쇄망 서버로 옮긴 뒤 반입합니다.

```sh
sudo scve db import vulndb-bundle.zip --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

단일 배포판의 원본 OSV `all.zip` 파일만 가져올 수도 있습니다(기존 `kev.json`과 `epss.csv`는 유지됩니다). 단, 스캔을 실행하려면 `kev.json`과 `epss.csv`가 모두 있어야 합니다.

---

## 5. 서버 점검하기

### 사전 환경 점검 (`scve doctor`)

스캔 전에 서버 환경이 정상인지 확인합니다.

```sh
scve doctor
```

폐쇄망 서버에서는 외부 HTTPS 연결 확인을 건너뜁니다.

```sh
scve doctor --offline
```

`scve doctor`는 다음 항목을 `OK`, `WARN`, `FAIL`로 출력합니다.

- 지원하는 Linux 배포판 여부
- 활성 자동 업데이트 도구(`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, `yum-cron` 감지 시 `WARN` 출력)
- 설치된 패키지 목록 읽기 가능 여부
- 데이터 디렉터리 쓰기 가능 여부
- 취약점 데이터베이스 존재 여부 및 경과 시간(48시간 초과 시 `WARN`)
- 활성 저장소 목록과 위치 분류(`내부`, `외부`, `위치 미확인`)
- 로컬 저장소 캐시 상태
- OSV, KEV, EPSS 서버 HTTPS 연결 가능 여부(`--offline` 사용 시 생략)

종료 코드: 모든 항목 통과 시 `0`, 잘못된 인자 입력 시 `2`, `FAIL` 항목이 하나라도 있으면 `3`.

### 취약점 스캔 (`scve scan`)

현재 실행 중인 Linux 서버를 스캔합니다.

```sh
scve scan
```

자주 쓰는 옵션:

```sh
# .local, .internal, .corp, .lan 외에 사내 도메인을 내부 저장소로 지정
scve scan --internal-suffix corp.example.com

# 결과를 JSON 파일로 저장 (파일 권한 0600)
scve scan --json --out report.json

# 로컬 시스템 대신 CycloneDX JSON SBOM 파일 스캔
scve scan --sbom sbom.cdx.json

# 마운트된 루트 경로와 내보낸 RPM 목록으로 스캔
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' > rpm-qa.txt
scve scan --root /mnt/host --rpm-list rpm-qa.txt

# 프로그램에 들어 있는 Python, Node.js, Go, Java 라이브러리도 찾기
sudo scve scan --libraries

# 이 서버에서 실행 중인 컨테이너도 확인하기
sudo scve scan --containers --libraries
```

`scve scan`은 취약점이 발견되어도 종료 코드 `0`을 반환합니다(사용법 오류는 `2`, 실행 오류는 `3`).

### 결과 읽기

표는 우선순위 → 조치 기한(UTC) → 패키지 이름 → 취약점 ID 순으로 정렬됩니다.

#### 우선순위와 조치 기한

| 우선순위 | 기준 | 기본 조치 기한 |
|---|---|---|
| `긴급` (`urgent`) | CISA KEV 등재 (실제 공격에 악용됨) | 24시간 |
| `높음` (`high`) | EPSS ≥ 0.1(10%) 또는 CVSS 기본 점수 ≥ 9.0 | 7일 |
| `보통` (`normal`) | 그 밖의 취약점 | 30일 |

#### 저장소 분류와 수정판 제공 여부

scve는 외부 미러에 접속하지 않고 저장소 URL만으로 위치를 분류합니다.

- **내부:** 사설 IP, 루프백, 링크-로컬 주소, 단일 이름 호스트(점이 없는 호스트명), `.local` / `.internal` / `.corp` / `.lan` 도메인, `--internal-suffix`로 지정한 도메인
- **외부:** 배포판 공식 미러 및 기타 공인 호스트
- **위치 미확인:** 형식이 잘못된 URL이거나 치환되지 않은 변수가 남은 경우

로컬 패키지 캐시(`/var/lib/apt/lists/*_Packages`, `/var/cache/{dnf,yum}/**/repodata/*primary.xml` 또는 `.gz`)를 읽어 수정판 제공 여부를 판별합니다.

| 표 표시 | JSON 값 | 뜻 |
|---|---|---|
| `내부 저장소` | `fixable-internal` | 활성화된 내부 저장소에서 수정 버전을 제공합니다 |
| `외부 저장소` | `fixable-external` | 활성화된 외부 저장소에서만 수정 버전을 제공합니다 |
| `반입 필요` | `needs-import` | 수정 버전은 알려졌지만 이 서버의 활성 저장소에 없습니다 |
| `수정판 미확인` | `no-fix` | 알려진 수정 버전이 없습니다 |

표 아래에는 우선순위별 건수, 수정판 제공 여부별 건수, 그리고 몇 건의 패키지 업그레이드로 몇 개의 CVE를 해결할 수 있는지 요약이 출력됩니다.

#### JSON 출력 형식

`scve scan --json`은 `scve.report/v1` 스키마의 JSON 문서 하나를 출력합니다.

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

#### 언어 라이브러리

`scve scan --libraries`는 프로그램이 함께 가져온 라이브러리를 서버 파일에서 찾아, 발견한 위치와 함께 두 번째 표에 보여 줍니다(JSON에서는 `library_findings`).

| 종류 | 읽는 것 |
|---|---|
| Python | 가상 환경을 포함한 모든 `site-packages`의 `*.dist-info`, `*.egg-info` |
| Node.js | `node_modules` |
| Go | 컴파일된 프로그램에 들어 있는 모듈 목록과 빌드에 쓴 Go 버전 |
| Java | `.jar`, `.war`, `.ear` 안의 `pom.properties`(겹쳐 들어 있는 파일 포함) |

- **scve는 이 라이브러리를 바꾸지 않습니다.** 프로그램 담당자가 업데이트하고 시험한 뒤 다시 배포해야 하며, 라이브러리의 큰 버전을 올려야 할 때도 많습니다.
- **운영체제가 설치한 파일은 제외합니다.** 배포판은 자체 버전 번호로 취약점을 고치므로 첫 번째 표에서 다룹니다.
- 찾지 않는 곳: 컨테이너(아래 참고), 네트워크·가상 파일 시스템, 내려받기 캐시(`.m2`, `.npm`, `.cache`)
- `pom.properties`가 없는 Java 라이브러리는 알아보지 못합니다.
- `root`로 실행하세요. 읽지 못한 파일 수는 안내 문구로 알려 줍니다.

#### 실행 중인 컨테이너

`sudo scve scan --containers`는 이 서버에서 실행 중인 컨테이너도 읽어 이미지별로 결과를 보여 줍니다(JSON에서는 `containers`). `--libraries`를 함께 붙이면 그 안의 언어 라이브러리도 찾습니다.

- **컨테이너 안에서 아무것도 실행하지 않으며, 컨테이너 관리 프로그램도 필요 없습니다.** 밖에서 파일만 읽으므로 Docker, Podman, containerd, CRI-O에서 똑같이 동작합니다. Kubernetes 노드에서는 파드 이름도 보여 줍니다.
- **읽을 수 있는 시스템:** Debian, Ubuntu, RHEL, AlmaLinux, Rocky Linux, Alpine. 셸이 없는 이미지도 읽습니다. 그 밖의 시스템은 안내 문구와 함께 목록에 나옵니다.
- **같은 이미지를 쓰는 컨테이너는 한 번만 읽고** 함께 묶어 보여 줍니다. 시작한 뒤 그중 하나에만 설치한 라이브러리는 찾지 못합니다.
- **찾지 않는 것:** 볼륨, 멈춘 컨테이너, 실행 중인 컨테이너가 없는 이미지
- **scve는 컨테이너를 바꾸지 않습니다.** 새 이미지를 만들거나 받은 뒤 그 이미지로 컨테이너를 다시 시작하세요. 표에는 긴급과 높음만 나오고, JSON에는 모두 나옵니다.

### Windows Server

Windows Server 2016, 2019, 2022, 23H2, 2025에서 빠진 보안 업데이트를 찾습니다. 시스템의 빌드 번호를 Microsoft가 CVE마다 발표한 빌드와 비교합니다. Releases 페이지에서 `scve_…_windows_amd64.zip`을 받아 관리자 권한으로 실행하세요.

```powershell
.\scve.exe db update
.\scve.exe scan
```

- **데이터:** Microsoft 보안 대응 센터의 월별 문서를 씁니다. 처음에는 모두 받느라 1분 넘게 걸리고, 다음부터는 바뀐 것만 받습니다. 폐쇄망에서는 리눅스와 같이 데이터 폴더를 옮기면 됩니다. 이름은 `Windows:Server 2022`처럼 씁니다.
- **결과:** CVE마다 해결하는 업데이트(예: KB5133464)를 보여 줍니다. 보통 누적 업데이트 하나로 거의 모두 해결됩니다.
- **수정판 제공 여부:** Windows Update 에이전트에 받을 수 있는 업데이트를 물어봅니다. WSUS 서버는 내부 저장소로, Microsoft는 외부 저장소로 표시합니다.
- **핫패치:** 핫패치를 쓰는 서버는 핫패치 빌드와 비교합니다.
- **다루지 않는 것:** .NET, SQL Server, Exchange처럼 업데이트가 따로 있는 제품, 일반 프로그램, Windows 10과 11

관리 서버와 함께 쓰려면 관리자만 바꿀 수 있는 폴더에 `scve.exe`를 두고, 등록한 뒤 서비스로 설치하세요.

```powershell
& 'C:\Program Files\scve\scve.exe' agent enroll --server https://manager:8443 --token TOKEN --fingerprint FINGERPRINT
& 'C:\Program Files\scve\scve.exe' agent install-service
```

에이전트 설정은 관리자만 열 수 있는 `C:\ProgramData\scve`에 저장되고, 기록은 이벤트 뷰어의 응용 프로그램 로그에 남습니다. `agent remove-service`로 서비스를 제거합니다. 아직 프로그램에 코드 서명이 없어 Windows가 경고할 수 있습니다.

---

## 6. 단일 서버 패치와 되돌리기

Linux 서버에서 CLI로 직접 취약 패키지를 패치하고, 서비스 검사에 실패하면 이전 버전으로 자동 되돌릴 수 있습니다.

### 1단계: `--plan`으로 먼저 미리 보기

패치하기 전에 반드시 계획부터 확인하세요. `--plan`은 읽기 전용으로 동작하며 패키지를 바꾸거나 파일을 내려받지 않습니다. 작업 잠금도 걸지 않으며 로컬 `command` 검사도 실행하지 않습니다.

```sh
# 수정 가능한 모든 취약점 미리 보기
sudo scve fix --plan

# 우선순위, 특정 CVE, 특정 패키지만 골라서 미리 보기
sudo scve fix --plan --priority urgent
sudo scve fix --plan --cve CVE-2025-0001
sudo scve fix --plan --package nginx --package openssl
```

미리 보기에는 다음 정보가 표시됩니다.

- 변경될 패키지(`현재 버전 -> 대상 버전`)와 출처 저장소(내부/외부)
- 패키지 관리자가 의존성 때문에 함께 설치·변경·제거하는 패키지
- 되돌리기 가능 여부(허용된 저장소에서 현재 버전을 내려받을 수 있는지)
- 재시작 예정 서비스(추가 서비스는 설치 후 감지)
- 건너뛴 취약점과 이유(예: `반입 필요`, `수정판 미확인`)

`--json`을 붙이면 `scve.fix-plan/v1` 형식으로 출력합니다.

### 2단계: 상태 검사 설정 파일 만들기 (`/etc/scve/checks.json`)

`scve fix`를 실행하기 전에 `/etc/scve/checks.json`에 서비스 정상 여부를 확인할 항목을 적어 두세요.

파일 보안 규칙(지키지 않으면 패치를 거절합니다):

- `root` 소유의 일반 파일이어야 합니다.
- 그룹이나 다른 사용자에게 쓰기 권한이 없어야 합니다(`chmod 644` 또는 `chmod 600`).
- 알 수 없는 항목이 없는 올바른 JSON 형식이어야 합니다.

`/etc/scve/checks.json` 전체 예시:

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

소유자와 권한 설정:

```sh
sudo chown root:root /etc/scve/checks.json
sudo chmod 600 /etc/scve/checks.json
```

#### 지원하는 검사 종류

| 종류(`kind`) | 항목 | 통과 조건 |
|---|---|---|
| `unit` | `unit` | `systemctl is-active <unit>` 결과가 `active` |
| `port` | `addr` (`호스트:포트`) | 3초 안에 TCP 연결 성공 |
| `http` | `url`, 선택 `insecure` (`true`면 TLS 인증서 검증 생략) | 5초 안에 HTTP GET 응답 코드 `200`~`399` |
| `error_rate` | `url`, `max_pct` (`0`~`100`), 선택 `insecure` | 관찰 시간(soak) 전체 실패율 ≤ `max_pct` |
| `command` | `argv` (문자열 배열, 셸 미사용) | 30초 안에 종료 코드 `0` 반환(로컬 파일 전용) |

#### 로컬 훅(`hooks`)

- `pre_patch`: 현재 패키지 목록 스냅샷을 저장한 뒤, 패키지 내려받기와 설치 전에 실행합니다(제한 시간 30분). 0이 아닌 코드로 끝나면 아무것도 바꾸지 않고 중단합니다.
- `post_rollback`: 되돌리기가 끝난 뒤 실행합니다(제한 시간 30분).
- 두 훅 모두 셸을 거치지 않고 `argv` 그대로 직접 실행합니다.

### 3단계: 패치 적용 (`scve fix`)

```sh
sudo scve fix --priority urgent
```

기본적으로 계획을 보여 준 뒤 `이 계획대로 적용할까요? [y/N]`를 묻습니다. 자동화 환경에서는 `--yes`를 붙이세요(터미널이 없고 `--yes`도 없으면 종료 코드 `3`으로 거절합니다).

패치 작업은 다음 순서로 진행됩니다.

1. **사전 점검:** `root` 권한, `/etc/scve/checks.json` 안전성, 끝나지 않은 이전 작업 유무, 패키지 DB 상태, 고정(hold)된 패키지 여부(`apt-mark showhold` 또는 `dnf versionlock` — scve는 고정을 풀지 않습니다), 여유 디스크 공간(`다운로드 크기 × 2 + 200 MiB`), 패치 전 서비스 상태 검사를 확인합니다.
2. **스냅샷과 `pre_patch` 훅:** 설치된 패키지 전체 목록과 고정 목록을 `/var/lib/scve/tx/<작업ID>/tx.json`에 기록하고 `pre_patch` 훅을 실행합니다.
3. **이전 버전 저장:** 현재 설치된 버전의 `.deb` 또는 `.rpm` 파일을 `/var/lib/scve/tx/<작업ID>/old/`에 저장하고 SHA-256 해시를 기록합니다. 이전 버전을 저장할 수 없으면 `--no-rollback`을 지정한 경우에만 진행합니다.
4. **설치:** `systemd-run` 일회성 유닛으로 비대화형 설치를 수행하며 기존 설정 파일은 유지합니다.
5. **서비스 재시작:** 영향받는 서비스(`needrestart` / `needs-restarting`과 로컬 `unit` 검사 대상)를 재시작하고 30초 기다립니다. 실행 중인 커널은 절대 제거하지 않으며 자동 재부팅도 하지 않습니다(재부팅이 필요하면 안내만 출력합니다).
6. **관찰 시간(soak) 상태 검사:** 10초마다 설정된 검사를 반복 실행합니다.

#### 관찰 시간(soak)

기본 관찰 시간은 `5m`이며 `--soak`으로 바꿀 수 있습니다.

```sh
sudo scve fix --priority urgent --soak 10m --yes
```

관찰 시간 동안 검사가 연속 3회 실패하거나 `error_rate`가 `max_pct`를 넘으면 실패로 판단하고, 상태 유지(stateful) 서버가 아닌 경우 자동으로 이전 버전으로 되돌립니다.

#### 상태 유지(stateful) 서버

데이터베이스처럼 새 버전이 기록한 데이터를 이전 버전이 읽지 못할 수 있는 서버는 `/etc/scve/checks.json`에 `"stateful": true`를 넣거나 `--stateful`을 지정하세요.

```sh
sudo scve fix --stateful --priority urgent
```

상태 유지 서버에서는 실패가 발생해도 **자동으로 되돌리지 않습니다.** 작업 상태를 `failed-needs-human`으로 기록하고 종료 코드 `5`로 끝납니다. 관리자가 상태를 확인한 뒤 안전하다고 판단되면 `sudo scve rollback <작업ID>`로 수동 되돌리기를 실행할 수 있습니다.

#### 내부 전용 저장소와 외부 저장소

- 서버에 활성화된 **내부 저장소**가 하나라도 있으면 기본값은 **내부 저장소 전용**입니다.
- `--internal-only`를 붙이면 내부 저장소 전용 정책을 명시적으로 강제합니다.
- 외부 저장소까지 허용하려면 `--allow-external`을 붙이세요.
- 내부 전용 모드에서는 `apt`의 HTTP/HTTPS 리다이렉트를 차단하며, `dnf`/`yum`에서는 `mirrorlist`/`metalink`나 외부 `gpgkey` URL을 쓰는 저장소를 제외합니다.

### 수동 되돌리기와 작업 기록

apt 캐시와 저장소에 이전 버전이 없으면 scve가 설치된 파일을 검증해 현재 설정을 담은 되돌리기용 `.deb`를 다시 만들며, 설정 외의 파일이 바뀌었으면 패치를 거부합니다(되돌릴 수 없어도 괜찮을 때만 `--no-rollback`을 사용하세요).

지난 패치 작업 목록 보기(최신순):

```sh
scve tx list
scve tx list --json
```

특정 작업 상세 보기(상태, 패키지 변경 내역, 불일치 항목, 재부팅 필요 여부, 단계별 기록):

```sh
scve tx show <작업ID>
scve tx show <작업ID> --json
```

완료되었거나 실패한 작업을 수동으로 되돌리기:

```sh
sudo scve rollback --last
sudo scve rollback <작업ID> --yes
```

수동 되돌리기 규칙:

- 해당 작업이 남긴 패키지 버전이 그대로 유지되어 있어야 합니다. 그 뒤에 다른 작업이나 사람이 패키지를 바꿨다면 해당 패키지와 버전을 알리고 거절합니다.
- 이전 버전 패키지 파일은 최근 완료된 작업 5건 또는 30일 중 더 많이 남기는 기준만큼 보관됩니다. 파일이 이미 삭제되었다면 되돌릴 수 없습니다.
- 비정상 종료나 전원 끊김으로 중단된 작업이 있으면 `scve rollback`(및 `scve agent run`)이 먼저 복구를 마무리합니다.

### `scve fix`와 `scve rollback` 종료 코드

| 종료 코드 | 뜻 |
|---|---|
| `0` | 패치 완료 및 모든 검사 통과 (또는 `--plan` 성공) |
| `2` | 할 일 없음 (대상 패키지 없음, 또는 `rollback --last` 대상 없음) |
| `3` | 아무것도 바꾸기 전에 거절됨 (root 아님, 검사 파일 권한/형식 오류, 고정 패키지, 패치 전 상태 이상, 공간 부족, 터미널 없이 `--yes` 누락, 미완료 작업 존재, 수동 되돌리기 거절) |
| `4` | 설치 또는 검사 실패로 이전 버전으로 자동 복구됨, 또는 수동 되돌리기 성공 |
| `5` | 되돌리기 실패(즉시 서버 확인 필요) 또는 상태 유지 서버 실패로 사람 확인 필요 |
| `1` | 그 밖의 오류 (잘못된 인자, 미지원 OS, 패키지 관리자 없음, 작업 기록 쓰기 실패 등) |

### Kubernetes 워크로드

노드에 설치한 에이전트나 노드에서 실행한 `scve scan --containers`는 파드 안 컨테이너의 취약한 패키지를 찾고 파드와 컨테이너 이름을 보여 줍니다. 고친 이미지를 만들거나 고른 뒤에는 scve로 배포하고, 문제가 있으면 되돌릴 수 있습니다. 본인의 권한으로 `kubectl`을 쓰므로 `kubectl`이 되는 컴퓨터 어디서나 실행할 수 있습니다.

```sh
# 바꾸지 않고 먼저 확인하기
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
# 배포하고 지켜보다가 문제가 있으면 되돌리기
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
# 같은 태그의 이미지를 새로 만들었을 때 다시 받기 (imagePullPolicy Always 필요)
scve k8s redeploy deployment/web -n shop --container app

scve k8s list
scve k8s undo ID
```

- **대상:** `deployment`, `statefulset`, `daemonset`
- **기다리기:** 모든 파드가 새 이미지로 실행되고 준비될 때까지 기다린 뒤(`--timeout`, 10분) 지켜봅니다(`--soak`, 5분).
- **되돌리기:** 이미지를 받지 못하거나, 계속 다시 시작하거나, 준비되지 않거나, 준비됐다가 나빠지면 이전 이미지로 되돌립니다. Ctrl+C를 눌러도 되돌립니다.
- **준비 상태 검사(readinessProbe)가 기준입니다.** 없으면 Kubernetes는 컨테이너가 실행 중인지만 알 수 있고, scve가 이를 알려 줍니다.
- **거부하는 경우:** Argo CD, Flux, Fleet이 관리하는 워크로드(Git에서 이미지를 바꾸세요), 오퍼레이터가 만든 워크로드, 정상이 아닌 워크로드, 일시 정지했거나 수동으로 배포하는 워크로드. Helm으로 설치한 경우 다음 `helm upgrade` 때 차트의 이미지로 돌아간다고 알려 줍니다.
- **그사이 다른 사람이 바꾸면** scve는 건드리지 않고 알려 줍니다.
- 이전 이미지는 다이제스트로 기억합니다. 매번 새로 받는 태그는 이미 새 이미지를 가리킬 수 있어 다이제스트로 되돌립니다.

종료 코드: `0` 완료, `3` 거부 또는 취소, `4` 이전 이미지로 되돌림, `5` 되돌리지 못함, `1` 그 밖의 오류. 관리 서버에서 배포를 시작하는 기능은 없으며, 기록은 명령을 실행한 컴퓨터에 남습니다.

---

## 7. 관리 서버와 에이전트

관리 서버는 여러 Linux 서버의 패키지 정보를 모아 중앙에서 취약점을 대조하고, 보안·운영 담당자용 웹 관리 화면을 제공합니다. 에이전트 서버에는 인터넷 연결이나 취약점 데이터가 필요하지 않습니다.

### 첫 관리자 계정 만들기

관리 서버를 처음 실행하기 전에 최초 `admin` 계정을 만듭니다.

```sh
scve serve init-admin --data /var/lib/scve-server
```

터미널에서 관리자 이름과 비밀번호를 입력합니다. 사용자가 아직 없을 때만 실행할 수 있습니다.

### 서버 실행과 TLS 설정

`scve serve`는 항상 HTTPS(TLS 1.2 이상)로 동작합니다.

**자동 자체 서명 인증서 사용** (첫 실행 시 `<data>/server.pem` 생성):

```sh
scve serve --listen :8443 --data /var/lib/scve-server --public-url https://scve.corp.internal:8443
```

실행하면 서버 인증서의 SHA-256 지문이 출력됩니다.

```text
서버 SHA-256 지문 <64자리 16진수>
```

에이전트를 등록할 때 이 지문을 사용합니다.

**사내 CA 또는 공인 인증서 사용:**

```sh
scve serve --listen :8443 --data /var/lib/scve-server \
  --tls-cert /etc/scve/server.crt --tls-key /etc/scve/server.key \
  --public-url https://scve.corp.internal:8443
```

관리 서버는 `<data>/scve.db`에 SQLite 데이터베이스를, `<data>/signing.key`에 Ed25519 작업 서명 키를(첫 실행 시 권한 `0600`으로 자동 생성되며, 권한이 더 넓으면 시작을 거절합니다), `<data>/vulndb`에 취약점 데이터를 저장합니다. 웹 관리 화면(**관리 → 취약점 데이터**)에서 갱신·반입하면 모든 서버가 자동으로 다시 매칭되며, CLI로 `<data>/vulndb`를 직접 준비할 수도 있습니다.

```sh
scve db update --data /var/lib/scve-server/vulndb --ecosystem Ubuntu:24.04:LTS --ecosystem AlmaLinux:9
```

### 에이전트 등록과 실행

1. 웹 관리 화면(`https://<서버>:8443`)에 관리자로 로그인합니다.
2. **관리 → 토큰 → 등록 토큰 만들기**를 누릅니다. 필요하면 서버 그룹을 지정하세요. 토큰은 한 번만 쓸 수 있고 24시간 뒤에 만료됩니다. 화면에도 한 번만 표시됩니다.
   - 등록 명령을 메일로 보내려면 **받는 사람 이메일 (선택)**에 서버 담당자 주소를 입력하세요. 직접 복사하려면 비워 두세요. 메일을 보내려면 관리 서버의 `--public-url`과 **관리 → 알림**의 이메일 대상을 먼저 설정해야 합니다.
   - 발급 후 화면에 표시된 수신 주소를 확인하세요. 메일에는 관리 서버 주소, 인증서 SHA-256 지문, 토큰, 지정한 그룹, 만료 시각(UTC), 에이전트 등록·시작·상태 확인 명령이 들어 있습니다. 메일을 전달하지 말고 사용 후 삭제하세요. 발송에 실패하면 관리 서버가 토큰을 삭제하고 재시도하지 않습니다. 설정을 확인한 뒤 새 토큰을 만드세요.
3. 각 Linux 서버에서 에이전트를 등록합니다.

```sh
# 관리 서버가 자체 서명 인증서를 쓰는 경우 (지문 고정)
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <등록_토큰> \
  --fingerprint <SHA256_지문> \
  --group web

# 신뢰하는 CA 인증서를 쓰는 경우
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <등록_토큰> \
  --group web
```

등록에 성공하면 서버 주소, 호스트별 토큰, 고정된 TLS 지문, 고정된 Ed25519 서명 공개 키(`server_key`), 로컬 `allow_patch` 설정(기본값 `false`)이 `/etc/scve/agent.json`(권한 `0600`)에 저장됩니다. 이 서버에서 관리 서버의 단계별 배포를 허용하려면 등록할 때 `--allow-patch`를 붙이거나 등록 뒤 `sudo scve agent allow-patch on`을 실행하세요(8장 참고).

4. 등록 상태를 확인하고 에이전트를 실행합니다.

```sh
# 등록 여부 확인
sudo scve agent status

# 한 번만 보고하고 종료
sudo scve agent run --once

# 주기적으로 실행 (인벤토리 기본 간격: 6h, 서명된 패치 작업은 5분마다 확인)
sudo scve agent run --interval 6h
```

### 관리 화면에서 라이브러리와 컨테이너 보기

에이전트는 운영체제 패키지를 항상 보고합니다. 관리자는 프로그램의 라이브러리와 실행 중인 컨테이너도 찾게 할 수 있습니다: **관리 → 정책 → 에이전트가 찾을 대상**. 처음에는 둘 다 꺼져 있습니다.

- **에이전트는 다음 보고부터 따릅니다.** 최대 6시간쯤 걸립니다. 서버에서 `sudo systemctl restart scve-agent`를 실행하면 바로 보고합니다.
- **부담:** 디스크가 크면 라이브러리를 처음 찾을 때 몇 분 걸리고 디스크를 많이 읽을 수 있습니다. 컨테이너는 몇 초면 읽습니다.
- **데이터:** 라이브러리와 컨테이너에는 각각의 취약점 데이터가 필요합니다. 없는 데이터는 화면 위쪽에 이름이 나오고, 버튼으로 받을 수 있습니다.
- **보이는 곳:** 다른 취약점과 같은 목록에 프로그램 위치나 이미지 이름과 함께 나오고, 담당 팀 메일에도 들어갑니다. 서버 상세 화면에는 컨테이너 이미지 목록이 있습니다.
- **패치하지 않습니다.** *프로그램·이미지 업데이트 필요*로 표시되고 패치 계획은 만들어지지 않습니다. 담당자가 업데이트해 다시 배포하면 다음 보고 때 해결로 바뀝니다.
- 같은 이미지나 라이브러리 목록은 여러 서버에 있어도 한 번만 계산합니다.
- 기능을 끄면 해당 결과가 사라집니다.

버전이 다른 에이전트와 관리 서버도 함께 쓸 수 있습니다. 0.7 이전 관리 서버는 요청하지 않고, 0.7 이전 에이전트는 찾지 않습니다.

### 관리 서버와 에이전트 올리기

관리 서버의 데이터 폴더를 백업한 다음 패키지를 올립니다.

```sh
sudo apt update && sudo apt install --only-upgrade scve   # Debian, Ubuntu
sudo dnf upgrade scve                                     # RHEL, Rocky Linux, AlmaLinux
```

실행 중인 서비스는 재시작하지 않아도 스스로 새 버전으로 이어서 동작합니다.

- **관리 서버:** 약 10초 안에 바뀝니다. 처리 중인 요청을 먼저 끝내고, 새 접속은 실패하지 않고 잠깐 기다리며, 로그인도 유지됩니다. 30초가 지나도 끝나지 않은 요청은 끊습니다.
- **에이전트:** 그 서버에서 진행 중인 패치가 없을 때 약 1분 안에 바뀝니다.

새 프로그램이 그 서버에서 실행되지 않으면 옛 버전이 계속 동작합니다. `journalctl -u scve-server -u scve-agent`에 `continuing as the newly installed version`이 나오면 바뀐 것입니다.

0.6.0-beta.1과 그 이전 버전에는 이 기능이 없습니다. 이 버전들**에서** 올린 뒤에는 한 번 재시작하세요: `sudo systemctl try-restart scve-server scve-agent`. 진행 중인 패치가 없을 때 실행하세요. 유닛 파일이나 그 옵션을 바꾼 뒤에도 재시작해야 합니다.

### 사용자 역할

- **보안 담당자(`admin`):** 모든 화면과 서버, 사용자, 팀, 토큰, 정책, 알림, 취약점 데이터를 관리합니다.
- **조치 담당자(`remediator`):** 자신이 속한 팀이 담당하는 서버만 조회하고 조치합니다. 관리 화면과 감사 기록은 볼 수 없으며, 서버의 담당 팀 변경이나 전체 서버 예외 추가는 할 수 없습니다.
- **감사 담당자(`auditor`):** 관리 화면과 감사 기록을 포함해 모든 화면을 읽기 전용으로 봅니다.

### 웹 관리 화면 구성

| 화면 | 용도 |
|---|---|
| **오늘 할 일** | 긴급 미조치, 기한 초과, 반입 대기, **승인 대기**, **롤백 및 보류**, 24시간 내 만료 예정 예외 건수와 패키지 업그레이드 단위로 묶은 긴급 목록(**계획 보기** 또는 계획이 없는 이유 표시)을 보여 줍니다. |
| **위험 현황** | 최근 30일간 우선순위별 미해결 취약점 추이, 우선순위별 평균 조치 시간(목표 대비), 기한 초과 서버 목록, CSV/JSON 내보내기를 제공합니다. |
| **CVE 상세** | 특정 CVE를 검색해 대상 패키지, 해결 버전, 가장 빠른 기한, 공식 보안 권고, 영향받는 서버 목록을 확인하고 정책 예외를 등록합니다. |
| **승인** | 승인 대기 중인 패치 계획을 검토하고 영향 호스트와 목표 버전을 확인한 뒤 승인, 시작 시각 예약, 또는 사유를 적어 거절합니다. |
| **단계별 배포** | 진행 중이거나 완료된 단계별 배포를 단계(링)별로 추적하고 일시정지·재개·중지하며, **배포 상세**에서 호스트별 작업 기록을 확인합니다. |
| **롤백** | 롤백·실패 이력과 보류 중인 항목을 확인하고, 보류 해제(관리자), 재시도 예약, 예외 처리, 티켓 초안 작성을 수행합니다. |
| **서버 자산** | 보고 중인 서버 목록과 요약 지표를 보여 줍니다. 서버를 누르면 상세 패널이 열려 패치 정보(`allow_patch`, `stateful`, `reboot_required`, 패키지 관리자, 자동 업데이트 도구, 보류 목록), 취약 패키지, 저장소, 설치 패키지, 그룹·담당 팀 변경, 서버 삭제를 할 수 있습니다. |
| **저장소·반입** | 서버가 보고한 저장소 목록과 내부 저장소에 없어 반입이 필요한 패키지 목록을 확인하고, 반입 목록을 CSV로 내려받습니다. |
| **패치 정책** | 우선순위별 규칙, 카나리 수, 단계별 비율, 관찰 시간, 외부 저장소 허용 여부, 서버 상태 검사, 그룹별 규칙을 조회(모든 역할)하거나 편집(관리자)합니다. |
| **업그레이드** | 미조치 취약점을 패키지 업그레이드 단위(OS·패키지·해결 버전)로 묶어 보여 주며, **계획 보기** 또는 계획이 없는 이유를 표시합니다. |
| **예외 관리** | 만료일과 감사 사유를 적어 특정 서버 또는 전체 서버에 CVE 예외를 등록·삭제합니다. 예외 기간에는 미조치 건수에서 제외됩니다. |
| **관리** | **사용자**, **팀**, **토큰**(등록 토큰, `읽기`/`조치` API 토큰), **정책**(높음 EPSS 기준, 우선순위별 조치 기한), **알림**(웹훅·Slack·이메일 대상과 전송 실패 내역), **취약점 데이터**(온라인 갱신, `.zip` 반입)를 관리합니다. |
| **감사 기록** | 모든 변경 이력(시각, 수행자, 웹/API 경로, 작업, 대상, 상세)을 최신순으로 보여 줍니다. |

### 담당 팀에 긴급 조치 메일 보내기

1. **관리 → 알림**에서 이메일 대상을 설정하세요. 등록 안내와 팀 알림은 첫 번째 이메일 대상의 SMTP 설정, 발신 주소, 언어를 그대로 쓰고 수신 주소만 바꿉니다.
2. **관리 → 팀**에서 팀을 추가하거나 수정할 때 **팀 이메일**에 공용 주소 하나를 입력하세요. 표시 이름 없이 주소만 254자 이내로 입력합니다. 주소를 지우면 팀 알림이 중단됩니다. **서버 자산**에서 각 서버의 담당 팀을 지정하세요.
3. 서버가 인벤토리를 보내거나 전체 서버를 다시 검사할 때 새 긴급 취약점이 발견되면 해당 팀에 검사당 한 통씩 보냅니다. 담당 서버의 미해결 긴급 취약점을 서버, 패키지, 수정 버전별로 묶고 새 CVE에 **NEW**를 표시합니다. 해결했거나 예외가 적용 중인 항목은 제외합니다. 팀별 일일 요약은 보내지 않습니다.
4. 서버의 담당 팀을 새로 지정하거나 바꾸면, 그 서버에 이미 있던 긴급 취약점도 새 담당 팀에 보냅니다. 1분 뒤에 보내므로 서버 여러 대를 이어서 지정해도 한 통으로 갑니다. 팀 이메일을 처음 입력했을 때도 같습니다.

항목별로 가장 이른 기한과 권장 조치를 확인하세요. 계획 승인, 패키지 반입, 수동 패치, 정책 활성화 또는 완화 조치가 필요할 수 있습니다. 이미 배포 중이면 추가 조치는 필요 없습니다. 팀 메일 전송에 실패하면 자동으로 재시도합니다. 실패 내역은 **관리 → 알림**에서 확인하세요.

### 이메일과 Slack 알림

이메일과 Slack 대상에는 대상에 정한 언어로 읽기 쉬운 글을 보냅니다. 1분 안에 생긴 일은 한 통으로 묶습니다.

- **승인을 기다리는 계획**: 긴급한 계획이 먼저 나오고, 그사이 처리한 계획은 빠집니다.
- **새 긴급 취약점**과 **기한이 지난 취약점**: 패키지 업그레이드마다 서버, CVE, 기한, 할 일을 함께 보여 줍니다.

배포 중단, 서버 되돌림, 긴급 중지, 일일 요약은 바로 보내며, 실패했을 때는 원인도 적습니다. 웹훅 대상에는 모든 이벤트를 JSON으로 하나씩 보냅니다.

---

## 8. 관리 서버에서 단계별 배포

관리 서버는 여러 Linux 서버 그룹에 패키지 업그레이드를 단계별로 배포할 수 있습니다. 각 호스트는 `scve fix`와 같은 로컬 엔진으로 패치를 적용하고 검증합니다.

### 호스트에서 패치 허용 켜기 (`allow-patch`)

관리 서버에서 시작하는 패치는 **기본값이 꺼짐**(`allow_patch: false`)입니다. 호스트의 `/etc/scve/agent.json` 파일에서만 켤 수 있으며, 관리 서버가 원격으로 패치 허용을 켤 수는 없습니다.

에이전트를 등록할 때 함께 켜기(`root` 권한 필요):

```sh
sudo scve agent enroll \
  --server https://scve.corp.internal:8443 \
  --token <등록_토큰> \
  --fingerprint <SHA256_지문> \
  --group web \
  --allow-patch
```

이미 등록한 호스트에서 나중에 켜거나 끄기(`root` 권한 필요):

```sh
sudo scve agent allow-patch on
sudo scve agent allow-patch off
```

에이전트가 작업을 받고 검증하는 방식:

- **서명된 작업과 키 고정:** 관리 서버는 모든 작업(`scve.job/v1`)을 Ed25519 키(`<data>/signing.key`)로 서명합니다. 에이전트는 등록할 때 서버 공개 키(`server_key`)를 `/etc/scve/agent.json`에 고정합니다. 고정된 `server_key`가 없는 예전 등록 호스트는 인벤토리 보고는 계속하지만 작업을 받지 않으므로, 관리자가 발급한 새 등록 토큰으로 다시 등록해야 합니다(같은 서버를 다시 등록해도 기존 이력과 보류 기록은 유지되고 이전 에이전트 토큰은 폐기됩니다).
- **작업 확인 주기:** `scve agent run`이 실행되는 동안 에이전트는 **5분마다**(±30초 지터) `GET /api/v1/agent/jobs`로 작업을 확인합니다. 열린 작업이 있을 때는 **60초마다** 확인하며, 인벤토리를 보고한 직후에도 확인합니다.
- **검증과 실행:** 에이전트는 문서를 해석하기 전에 받은 바이트 그대로 Ed25519 서명을 검증하고, `machine_id`, 유효 시각(`issued_at` 시계 오차 5분 이내, `not_after` = 발급 시각 + 관찰 시간 + 1시간, 최대 24시간), 재사용 방지 목록(`/var/lib/scve/jobs-seen.json`, `not_after` 후 7일간 보관)을 확인합니다. 작업은 가장 오래된 것부터 **한 번에 하나씩** 실행합니다. 실제 적용 직전에 `GET /api/v1/agent/jobs/{id}`로 서버에 한 번 더 확인하며(서버가 `cancelled`로 답하면 시작하지 않습니다), 로컬 `allow_patch`와 `/etc/scve/checks.json`도 다시 검증합니다. 서버 검사와 로컬 검사를 합쳐 실행하며, `command` 검사와 `pre_patch`/`post_rollback` 훅은 여전히 호스트의 `/etc/scve/checks.json`에서만 옵니다. 최종 결과를 보고한 뒤에는 새 인벤토리를 즉시 전송합니다.
- **자동 업데이트 도구 감지와 재부팅 상태:** 에이전트는 활성 자동 업데이트 도구(`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, `yum-cron`, 확인할 수 없으면 `unknown`)를 감지해 인벤토리(`auto_updates`)에 보고합니다. 감지되면 `scve doctor`가 경고를 출력하고, 호스트 상세와 해당 호스트가 포함된 계획에도 다른 도구가 scve 밖에서 패키지를 바꿀 수 있다는 안내가 표시됩니다. 커널 업데이트처럼 재부팅이 필요한 패치에서도 scve는 자동 재부팅을 하지 않으며, 에이전트가 `reboot_required`를 보고해 관리 화면(호스트 상세 및 승인 화면)에 표시합니다.

### 패치 정책

패치 정책은 어떤 우선순위에 계획을 만들지, 승인 여부, 단계(링) 크기, 관찰 시간(`soak`), 저장소 규칙, 서버 상태 검사, 그룹별 설정을 정합니다.

관리자는 웹 화면의 **패치 정책**에서 정책을 편집하거나(다른 역할은 읽기 전용), 관리자 웹 세션으로 `GET /api/v1/policy`와 `PUT /api/v1/policy`를 호출해 설정합니다. 형식이 잘못되었거나 알 수 없는·중복된 항목, 허용 범위를 벗어난 값이 있으면 HTTP `400`으로 거절하고 아무것도 바꾸지 않습니다.

서버가 그대로 받아들이는 전체 정책 JSON 예시:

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

#### 정책 항목과 검증 규칙

| 항목 | 허용 값 | 기본값 | 설명 |
|---|---|---|---|
| `by_priority` | `urgent`, `high`, `normal` → `auto`, `approval`, `off` | `urgent`: `approval`, `high`: `approval`, `normal`: `off` | 관리자가 `auto`로 바꾸기 전에는 자동 승인되지 않습니다. `off`는 계획을 만들지 않습니다. |
| `canary` | 0 이상의 정수 | `1` | 0단계(카나리)에 배치할 호스트 수입니다. `0`은 기본값 `1`을 뜻합니다. |
| `soak` | 0 이상 `23h` 이하의 Go 시간 문자열(예: `"15m"`) | `""` (호스트 기본값 `5m`) | 설치 및 재시작 후 각 호스트에서 상태를 관찰하는 시간입니다. |
| `rings` | `1`~`100` 사이 정수 1~10개, 마지막은 반드시 `100` | `[10, 50, 100]` | 카나리 이후 각 단계에 할당할 비율(%)이며, 마지막 `100`은 남은 호스트 전체입니다. |
| `external` | `true` 또는 `false` | `false` | `false`이면 내부 저장소만 쓰며, 외부 공식 저장소에만 수정판이 있는 항목은 계획을 만들지 않습니다. |
| `checks` | `unit`, `port`, `http`, `error_rate` 검사 배열 | `[]` | 모든 그룹에 적용합니다. `port`, `http`, `error_rate`는 루프백(`localhost`, `127.0.0.1`, `::1`)만 허용합니다. `command` 검사는 거절됩니다(`400`). |
| `groups.<이름>.window` | `{ "days": [...], "start": "HH:MM", "end": "HH:MM", "tz": "<IANA 시간대>" }` | 없음(시간 제한 없음) | `days`는 `mon`~`sun`(빈 배열 불가), `tz`는 유효한 IANA 시간대여야 합니다(빈 값과 `"Local"` 불가). |
| `groups.<이름>.max_parallel` | 0 이상의 정수 | `0` (무제한) | 이 그룹의 모든 계획을 합쳐 동시에 `sent`/`running` 상태일 수 있는 최대 호스트 수입니다. `0`은 현재 단계 안에서 무제한입니다. |
| `groups.<이름>.canary_hosts` | 호스트명 배열 | `[]` | 지정한 호스트를 0단계(카나리)에 우선 배치합니다. |
| `groups.<이름>.by_priority` | 최상위 `by_priority`와 동일 | 기본값 상속 | 이 그룹에서 특정 우선순위의 동작만 덮어씁니다. |
| `groups.<이름>.checks` | 최상위 `checks`와 동일 | `[]` | 이 그룹 호스트에 최상위 `checks` 뒤에 이어 붙여 적용합니다. |

### 계획(Plan)이란 무엇인가요

관리 서버는 `(그룹, 생태계, 패키지)` 조합마다 끝나지 않은 계획을 **최대 하나** 유지합니다(소스 패키지가 있으면 소스 패키지 기준, 없으면 바이너리 패키지 기준).

- **호스트별 목표 버전:** 계획 안의 각 호스트는 자신의 허용된 저장소가 제공하는 버전 중, 정책이 `off`가 아닌 미해결 취약점을 모두 고치는 가장 낮은 버전을 개별 목표(`targets`)로 받습니다. Debian/Ubuntu에서는 같은 소스 패키지에서 나온 설치 바이너리가 공통 소스 버전으로 함께 올라갑니다.
- **계획 우선순위:** 포함된 취약점 중 가장 높은 우선순위입니다. 정책이 `off`인 우선순위 취약점은 제외됩니다.
- **계획 상태:** `needs-approval`(승인 대기) → `approved`(승인됨) → `running`(실행 중) → `done`(완료). 그 외에 `paused`(일시정지됨), `halted`(실패로 중단됨), `stopped`(중지됨), `rejected`(거절됨), `superseded`(다른 계획으로 대체됨), `expired`(만료됨)가 있습니다.
- **계획 안의 호스트 상태:** `pending`(대기 중) → `sent`(전송됨) → `running`(실행 중) → `done`(완료) | `rolled-back`(롤백 완료) | `failed`(`rollback-failed` 또는 `failed-needs-human`) | `refused`(적용 전 호스트가 거부) | `lost`(작업 기한 만료) | `skipped`(더 이상 필요 없음, 패치 비활성, 또는 반입 필요).
- **대상 갱신:** 첫 작업이 전송되기 전에는 인벤토리나 취약점 데이터가 갱신될 때마다 목표 버전과 단계 배치를 다시 계산합니다. 첫 작업이 나간 뒤 새로 합류한 호스트는 아직 시작하지 않은 마지막 단계(또는 그다음 새 단계)에 들어가며, 더 이상 업그레이드가 필요 없는 호스트는 `skipped`가 됩니다.

### 승인 절차

정책 모드가 `approval`이면 계획은 `needs-approval` 상태로 생성됩니다. 정책 모드가 `auto`라도 다음 조건 중 하나에 해당하면 **항상** 사람 승인이 필요합니다(`needs-approval`).

- 계획에 포함된 호스트 중 하나라도 `stateful: true`를 보고한 경우
- 계획에 포함된 호스트 중 하나라도 `allow_patch: false`인 경우
- 계획에 포함된 `(호스트, 패키지)`에 활성 **보류(hold)**가 있는 경우
- 계획에 포함된 호스트의 자체 최고 우선순위가 `approval` 모드인 경우

`needs-approval` 상태의 계획에서 할 수 있는 작업:

- **승인** (`POST /api/v1/plans/{id}/approve`): 계획을 `approved`로 바꾸어 작업 허용 시간과 정책이 맞으면 바로 시작합니다.
- **시작 시각 지정 승인** (`POST /api/v1/plans/{id}/approve`에 `{"start_after": "<RFC3339 UTC>"}` 전달, 웹 화면에서는 **일정 변경** → **예약 승인**): 지정한 UTC 시각 이후 처음으로 열리는 작업 허용 시간에 시작합니다.
- **거절** (`POST /api/v1/plans/{id}/reject`, `{"reason": "..."}` 필수): 계획을 `rejected`로 바꾸고 사유를 감사 기록에 남깁니다.

역할별 권한:

- **보안 담당자(`admin`):** 모든 계획을 승인·예약·거절·일시정지·재개·중지할 수 있습니다.
- **조치 담당자(`remediator`):** 자신의 팀이 담당하는 호스트가 하나라도 포함된 계획을 볼 수 있으며(호스트 목록은 담당 호스트만 표시), **계획의 모든 호스트가 자기 팀 소속일 때만** 승인·거절·일시정지·재개·중지할 수 있습니다. 조치 담당자가 승인한 계획에 다른 팀 호스트가 나중에 합류하면 계획은 자동으로 다시 `needs-approval`로 돌아갑니다.
- **감사 담당자(`auditor`):** 읽기 전용입니다.

### 단계별 배포(링), 실패 시 동작, 보류와 해제

호스트는 그룹의 `canary_hosts`를 맨 앞에 두고, 이어서 미해결 긴급 취약점이 적은 순 → 호스트 ID 순으로 정렬합니다. 0단계(**카나리**)에 `canary`대(기본 1대)를 배치한 뒤, `rings` 비율(기본 `10%`, `50%`, `100%` — 올림 계산, 비어 있지 않은 단계는 최소 1대)에 따라 나눕니다.

단계 진행 규칙:

- 다음 단계(`n+1`)는 **앞 단계(`n`)의 모든 호스트가 `done` 또는 `skipped`일 때만** 시작합니다.
- `done`은 설치와 서비스 재시작을 마치고 관찰 시간(`soak`) 전체 동안 상태 검사를 통과했다는 뜻입니다.

호스트가 하나라도 실패(`rolled-back`, `failed`, `refused`, `lost`)하면 다음과 같이 동작합니다.

1. **호스트 자동 롤백:** `stateful: true` 호스트가 아니면 호스트 엔진이 자동으로 이전 패키지 버전으로 되돌리고, 서비스를 재시작한 뒤 상태 검사를 다시 실행합니다.
2. **계획 중단(`halted`):** 서버는 계획을 `halted` 상태로 바꾸어 추가 작업 전송을 멈추고, 아직 시작하지 않은 `sent` 작업을 취소하며, 알림(`rollout-halted`, 롤백 시 `host-rolled-back`)을 대기열에 넣습니다. 다른 호스트에서 이미 `running` 중인 작업은 중간에 끊지 않고 호스트 엔진이 안전하게 마무리합니다.
3. **보류(hold) 기록:** 서버는 해당 `(호스트, 패키지)`에 **보류**를 기록합니다. 보류가 남아 있는 동안 이 호스트와 패키지가 포함된 이후 계획은 `auto` 정책이라도 항상 담당자 승인(`needs-approval`)이 필요합니다.

보류를 해제하는 방법:

1. **롤백** 화면이나 **배포 상세**(**호스트 작업 기록**)에서 실패 단계와 출력을 확인하고 원인을 해결합니다.
2. 관리자가 **롤백** 화면에서 해당 항목의 **보류 해제**를 누릅니다(또는 관리자 웹 세션으로 `DELETE /api/v1/holds/{id}` 호출). 보류 해제는 감사 기록에 남으며 기존 롤백 이력은 그대로 유지됩니다.
3. `halted` 상태의 계획은 재개할 수 없으므로 필요하면 중지하세요. 보류를 해제하거나 더 높은 수정 버전이 나오면 서버가 새 계획을 만듭니다.

### 작업 허용 시간과 동시 작업 호스트 수

- **작업 허용 시간(`window`):** 그룹별로 `groups.<이름>.window`에 설정합니다. 현재 시각(`tz` 기준)이 허용 시간 안이고 `start_after` 이후일 때만 작업을 전송하고 시작합니다. `end`가 `start`보다 이르거나 같으면 자정을 넘기는 구간으로 처리합니다(예: `mon`~`thu`의 `22:00`~`05:00`). 허용 시간을 지정하지 않으면 시간 제한 없이 실행합니다.
- **동시 작업 호스트 수(`max_parallel`):** 해당 그룹의 **모든 계획**을 합쳐 동시에 `sent` 또는 `running` 상태일 수 있는 최대 호스트 수입니다. `0`이거나 생략하면 현재 단계 안에서 **무제한**입니다. 무제한으로 설정해도 카나리와 각 단계가 끝나야 다음 단계로 넘어갑니다.

### 긴급 중지

관리자는 언제든 전체 서버의 새 패치 배포를 즉시 멈출 수 있습니다.

- 상단 바의 **긴급 중지** 버튼을 누르고 확인합니다(사유 선택 입력, 또는 관리자 웹 세션으로 `POST /api/v1/emergency-stop`에 `{"on": true, "reason": "..."}` 전송).
- 긴급 중지가 켜져 있는 동안 모든 화면 상단에 누가, 언제(UTC), 어떤 사유로 켰는지 보여 주는 빨간 경고 배너가 표시됩니다.
- 모든 호스트에 새 작업이 전송되지 않으며, 아직 시작하지 않은 `sent` 작업은 취소됩니다(에이전트가 `GET /api/v1/agent/jobs/{id}`로 확인할 때 `cancelled` 응답을 받아 시작하지 않습니다). 이미 `running` 중인 작업은 호스트 엔진이 안전하게 끝냅니다.
- 다시 허용하려면 관리자가 상단 바의 **긴급 중지 해제**를 누릅니다(`{"on": false, "reason": "..."}`). 켜기와 해제 모두 감사 기록에 남고 `emergency-stop` 알림을 보냅니다.

### 각 관리 화면에서 담당자가 보는 내용

| 화면 | 표시 내용과 가능한 작업 |
|---|---|
| **오늘 할 일** | **승인 대기**(건수, **승인** 화면으로 이동)와 **롤백 및 보류**(활성 보류 건수, **롤백** 화면으로 이동) 카드 2개가 추가되었습니다. 긴급 업그레이드 행마다 **계획 보기** 또는 계획이 없는 이유(`계획 없음 · 정책에서 패치 꺼짐`, `계획 없음 · 패키지 반입 필요`, `계획 없음 · 외부 저장소 사용 불가`, `계획 없음 · 호스트에서 패치를 허용하지 않음`, `진행할 계획 없음 · 정책과 사용 가능한 패키지를 확인하세요`)를 표시합니다. |
| **업그레이드** | 각 패키지 업그레이드 행에도 **계획 보기** 또는 계획이 없는 이유가 표시됩니다. |
| **승인** | 필터(**승인 대기**, **긴급**, **재부팅 필요**, **검토 완료**)와 승인 카드가 표시됩니다. 우선순위, KEV·저장소 배지, 그룹, 대상 OS, 패키지 관리자, 재부팅 필요 표시, 승인 필요 사유, 작업 허용 시간, 담당 팀, 관련 CVE, 영향받는 패키지, 단계별 미리보기, 호스트별 목표 버전, **승인**·**일정 변경**(UTC 시작 시각 예약 승인)·**거절**(사유 필수) 버튼을 제공합니다. |
| **단계별 배포** | 상태·그룹 필터와 함께 진행 중·종료된 계획 카드를 보여 줍니다. 단계별 진행률(**카나리**, **1단계**, **2단계**, …), 호스트 수와 검사 통과 요약, 중단 시 실패한 단계·호스트·검사 정보를 담은 경고 상자, **일시정지**·**재개**·**중지** 버튼, **호스트별 작업 기록** 링크를 제공합니다. |
| **배포 상세** | 계획 요약과 단계별 필터가 있는 호스트 목록, **호스트 작업 기록** 타임라인(`checking-before`, `snapshot`, `fetching`, `installing`, `restarting`, `checking`, 롤백 단계와 시각·상세), 호스트별 목표 버전, 자동 업데이트 도구 안내, 보류 링크, 계획 감사 기록을 보여 줍니다. |
| **롤백** | 롤백·실패 이력과 보류 목록(**보류 중인 항목만** 필터 지원)을 표로 보여 줍니다. 호스트, 패키지 및 버전 이력(`기존 → 실패 대상 → 복구 버전`), 실패 단계와 출력, 보류 상태를 표시하며 **보류 해제**(관리자), **재시도 예약**(새 대기 계획이 있을 때), **예외 처리**, **티켓 초안**(복사용 로컬 텍스트만 생성), 호스트 작업 기록 링크를 제공합니다. |
| **패치 정책** | 편집할 때마다 즉시 갱신되는 쉬운 말 **정책 요약**, 우선순위별 규칙(**승인 필요**, **자동 승인**, **사용 안 함**), 카나리 호스트 수, 단계별 비율, 관찰 시간(`soak`), 외부 저장소 허용 체크박스, 서버 상태 검사(**서비스 실행 확인**, **포트 연결 확인**, **HTTP 검사**, **오류율**), 그룹별 규칙 표(작업 허용 시간, 동시 작업 호스트 수, 카나리 호스트 이름, 우선순위 덮어쓰기, 그룹별 상태 검사)를 제공합니다. 관리자는 편집할 수 있고 다른 역할은 읽기 전용입니다. |
| **서버 자산** (호스트 상세 패널) | **패치 정보** 구역에 **패치 허용**(`allow_patch`), **상태 저장 호스트**(`stateful`), **재부팅 필요**(`reboot_required`), **패키지 관리자**(`engine`), **자동 업데이트 도구**(`auto_updates`, 감지 시 경고 안내 포함), 해당 호스트의 보류 목록이 표시됩니다. |
| **상단 바** | 관리자 전용 **긴급 중지** / **긴급 중지 해제** 버튼과, 긴급 중지가 켜졌을 때 모든 화면에 나타나는 빨간 경고 배너가 표시됩니다. |

### Windows Server에 업데이트 설치하기

리눅스와 같은 계획, 단계별 배포, 유지보수 시간, 긴급 중지로 Windows Server에 누적 업데이트를 설치할 수 있습니다. 업데이트에는 재부팅이 필요하므로 다음을 알아 두세요.

1. **서버에서 허용하기.** 관리자 권한으로 실행합니다. 처음에는 둘 다 꺼져 있고, 해당 서버에서만 켤 수 있습니다.

```powershell
& 'C:\Program Files\scve\scve.exe' agent allow-patch on
& 'C:\Program Files\scve\scve.exe' agent allow-restart on
```

2. **계획 승인하기.** 정책과 관계없이 Windows 계획은 항상 사람의 승인을 기다립니다.
3. **재부팅:** 설치가 끝나면 1분 뒤 Windows를 재부팅합니다. 작업은 유지보수 시간 안에 시작합니다. 큰 업데이트는 오래 걸릴 수 있으니 유지보수 시간을 몇 시간 이상으로 잡으세요.

서버 한 대에서 scve가 하는 일:

- **설치 전:** 이미 재부팅을 기다리는 중이거나, 받을 수 없는 업데이트이거나, 상태 검사가 이미 실패하면 시작하지 않습니다.
- **재부팅 후:** 빌드 번호를 확인하고 관찰 시간 동안 상태 검사를 합니다. 서비스가 시작될 시간을 5분 줍니다.
- **검사에 실패하면:** 업데이트를 제거하고 다시 재부팅한 뒤 또 확인합니다. 상태 유지(stateful) 서버는 그대로 두고 사람에게 알립니다.
- **먼저 스냅숏이나 백업을 만드세요.** `DISM /ResetBase`를 실행한 경우처럼 Windows가 업데이트를 제거하지 못할 때가 있습니다. 이때 scve는 사람이 확인해야 한다고 알리고 더는 바꾸지 않습니다.

**상태 검사**는 `C:\ProgramData\scve\checks.json`에서 읽으며 형식은 리눅스와 같습니다. `unit`에는 `W3SVC` 같은 Windows 서비스 이름을 씁니다. 훅은 지원하지 않습니다.

**업데이트를 받는 곳:** 서버의 Windows Update 에이전트가 WSUS에서 받고, 정책에서 외부 저장소를 허용하면 Microsoft에서도 받습니다. Windows의 자동 설치는 끄세요. 켜 두면 계획과 관계없이 업데이트될 수 있습니다. 사용 조건 동의가 필요한 업데이트는 설치하지 않으며, 사람이 Windows Update에서 직접 동의해야 합니다.

---

## 9. 문제 해결

`scve doctor`에서 자주 발생하는 오류·경고와 해결 방법입니다.

| 점검 결과 | 원인 | 조치 방법 |
|---|---|---|
| `FAIL 운영체제 · -` | 지원하지 않는 배포판이거나 `os-release`를 읽을 수 없음 | `/etc/os-release`(또는 `--root`)를 확인하세요. Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux만 지원합니다. |
| `WARN 자동 업데이트 도구(...)가 scve와 별개로 패키지를 변경할 수 있습니다.` | 다른 자동 업데이트 도구(`unattended-upgrades`, `apt-daily-upgrade.timer`, `dnf-automatic.timer`, `dnf-automatic-install.timer`, `yum-cron`)가 켜져 있음 | scve로만 패치를 관리하려면 해당 도구를 끄고, 함께 쓰려면 작업 시간이 겹치지 않도록 조정하세요. |
| `FAIL 설치된 패키지 0개` (dpkg) | `/var/lib/dpkg/status`를 읽지 못함 | `/var/lib/dpkg/status`(또는 `--root`) 경로와 읽기 권한을 확인하세요. |
| `FAIL 설치된 패키지 0개` (RPM) | `/` 외의 `--root`를 점검할 때 RPM 목록 파일이 없음 | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` 결과를 `--root` 아래 `rpm-qa.txt`로 저장(`doctor`용)하거나 `scve scan --rpm-list 파일`로 지정하세요. |
| `FAIL 데이터 폴더 · ...` | 데이터 디렉터리에 쓰기 권한이 없음 | `/var/lib/scve`에 쓰기 권한이 있는 계정으로 실행하거나 `--data DIR` 또는 `SCVE_DATA`로 쓰기 가능한 경로를 지정하세요. |
| `FAIL 취약점 데이터베이스` | 이 배포판의 OSV, KEV, EPSS 데이터가 없음 | `scve db update`(온라인) 또는 `scve db import 경로`(오프라인)로 데이터를 준비하세요. |
| `WARN ... 48시간 초과` | 취약점 데이터가 2일 이상 오래됨 | `scve db update` 또는 `scve db import`로 최신 데이터를 반영하세요. |
| `FAIL` / `WARN` 저장소 오류 또는 `위치 미확인` | 저장소 설정 파일 오류, 활성 저장소 없음, 치환되지 않은 URL 변수 | `/etc/apt/sources.list*` 또는 `/etc/yum.repos.d/*.repo`를 확인하세요. 사내 저장소가 `외부`로 표시되면 `scve scan`과 `scve fix`에 `--internal-suffix <도메인>`을 지정하세요. |
| `WARN 로컬 저장소 색인 0개` | 로컬 패키지 캐시가 비어 있음 | 패키지 캐시를 갱신하세요(`sudo apt-get update` 또는 `sudo dnf makecache`). |
| `WARN ...primary.xml.zst 건너뜀` | RPM 캐시가 Zstandard 압축 형식임 | 로컬 스캔에서 해당 색인을 읽으려면 `.zst` 파일의 압축을 푸세요. |
| `FAIL https://...` (네트워크 확인) | 외부 HTTPS 연결 불가 또는 프록시 설정 오류 | 방화벽과 프록시(`HTTPS_PROXY`)를 확인하세요. 폐쇄망에서는 `scve doctor --offline`을 사용하고 `scve db import`로 데이터를 가져오세요. |

### 단계별 배포 문제 해결

- **계획이 나타나지 않음:**
  - **해당 우선순위의 정책이 꺼져 있음(`off`):** 기본값에서 `normal`(보통)은 `off`입니다. **패치 정책**에서 전체 `by_priority`와 해당 그룹의 우선순위 덮어쓰기 설정을 확인하세요.
  - **수정판이 외부 공식 저장소에만 있는데 `external`이 `false`임:** 수정 패키지를 내부 저장소에 반입(**저장소·반입** 참고)하거나, 정책상 허용된다면 **패치 정책**에서 **외부 저장소 허용**(`"external": true`)을 켜세요.
  - **패치를 허용한 호스트가 없음:** 대상 호스트에서 `sudo scve agent allow-patch on`을 실행하고 인벤토리가 보고되었는지 확인하세요.
  - **같은 대상 버전에 대해 이미 거절·중지된 계획이 있음:** 더 높은 수정 버전이 나오거나(중단된 계획은 보류가 해제될 때까지) 새 계획이 만들어지지 않습니다.
- **호스트가 건너뜀(`skipped`)으로 표시됨:**
  - **`allow_patch`가 꺼져 있음:** `이 호스트에는 패치가 활성화되어 있지 않습니다.`가 표시됩니다. 해당 서버에서 `sudo scve agent allow-patch on`을 실행하세요.
  - **에이전트가 너무 오래됐거나 고정된 `server_key`가 없음:** 서명된 작업 지원 전에 등록했거나 `engine`이 `none`인 호스트는 작업을 받을 수 없습니다. 호스트의 `scve` 실행 파일을 최신 버전으로 바꾸고 새 등록 토큰으로 다시 등록하세요(`--allow-patch` 포함).
  - **다른 자동 업데이트 도구(또는 수동 작업)로 이미 해결됨:** 다음 인벤토리 보고에서 대상 버전이 이미 충족되면 `skipped`로 전환됩니다.
  - **허용된 저장소에 패키지가 없음(`needs-import`):** 내부 저장소에 패키지를 반입하거나 외부 저장소를 허용한 뒤 호스트의 패키지 캐시(`apt-get update` / `dnf makecache`)를 갱신하세요.
- **계획이 대기(`approved` / 호스트 `pending`) 상태에서 진행되지 않음:**
  - **작업 허용 시간이 닫혀 있거나 `start_after`가 아직 도래하지 않음:** **패치 정책**의 그룹 `window`(`days`, `start`, `end`, `tz`)와 계획에 예약된 시작 시각(UTC)을 확인하세요.
  - **그룹의 동시 작업 호스트 수(`max_parallel`)에 도달함:** 같은 그룹의 다른 호스트나 다른 계획에서 `sent`/`running` 작업이 진행 중입니다. 자리가 나면 자동으로 이어지며, 제한을 없애려면 `max_parallel`을 `0`으로 설정하세요.
  - **이전 단계(링)가 아직 끝나지 않음:** 카나리를 포함해 앞 단계의 모든 호스트가 관찰 시간까지 마치고 `done` 또는 `skipped`가 되어야 다음 단계가 시작됩니다.
  - **긴급 중지가 켜져 있거나 호스트가 다른 계획의 작업을 실행 중임:** 상단에 빨간 **긴급 중지 중** 배너가 떠 있는지, 또는 해당 호스트에 다른 계획의 열린 작업이 있는지 확인하세요.

### 그 밖의 자주 겪는 문제

- **`scve fix`가 `/etc/scve/checks.json` 오류로 거절됨:** JSON 형식과 항목 이름을 확인하고, 소유자와 권한을 `sudo chown root:root /etc/scve/checks.json && sudo chmod 600 /etc/scve/checks.json`으로 맞추세요.
- **`scve fix`가 끝나지 않은 작업 때문에 거절됨:** `scve tx list`로 중단된 작업을 확인한 뒤 `sudo scve rollback <작업ID>`(또는 `sudo scve rollback --last`)로 복구를 먼저 마무리하세요.
- **자체 서명 인증서를 쓰는 관리 서버에 `scve agent enroll`이 실패함:** `scve serve` 시작 시 출력된 SHA-256 지문을 `--fingerprint <SHA256>` 옵션으로 전달하세요.
- **등록한 서버가 관리 화면에 나타나지 않음:** 새 관리 서버에는 취약점 데이터가 없어 아직 서버를 검사할 수 없습니다. 모든 화면 위쪽에 **취약점 데이터를 기다리는 서버** 안내가 나오면 **인터넷에서 갱신**을 누르세요. 폐쇄망에서는 **데이터 파일 반입**을 쓰세요. 데이터를 받으면 1분쯤 안에 서버가 나타납니다. 안내가 없으면 대상 서버에서 `journalctl -u scve-agent`로 보고가 전달되지 않은 이유를 확인하세요.
- **`scve serve`가 `signing.key` 권한 오류로 시작되지 않음:** 서버 데이터 디렉터리에서 `chmod 0600 signing.key`로 서명 키 권한을 제한하세요.

---

## 10. 라이선스

scve는 **PolyForm Internal Use License 1.0.0**(`https://polyformproject.org/licenses/internal-use/1.0.0`)을 따릅니다.

요약:

- **무료 허용 범위:** 본인과 소속 회사의 내부 업무 목적이라면 무료로 사용하고 수정할 수 있습니다.
- **별도 상업 라이선스 필요:** scve를 배포·판매하거나, 제3자에게 서비스 형태로 제공하거나, 다른 제품에 포함하려면 별도의 상업 라이선스가 필요합니다. GitHub(`https://github.com/kwl3434/scve`)를 통해 저자에게 문의하세요.
- **보증 및 책임:** 이 소프트웨어는 어떠한 보증 없이 있는 그대로 제공됩니다.
