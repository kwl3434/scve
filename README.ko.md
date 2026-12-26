<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · **한국어** · [日本語](README.ja.md) · [繁體中文](README.zh-TW.md)

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve는 리눅스 서버에서 취약한 패키지를 찾아 얼마나 급한지 순서를 매기고, 서버가 이미 쓰는 저장소에서 고친 버전을 설치합니다. 패치 뒤 서비스가 멈추면 스스로 이전 버전으로 되돌립니다. Windows Server의 보안 업데이트를 설치하고 고친 이미지를 Kubernetes에 배포할 수도 있으며, 이때도 검사에 실패하면 되돌립니다.

> **상태:** 취약점 찾기, 관리 서버, 자동 되돌리기가 있는 패치, 단계별 배포까지 완성했고 **충분히 시험했습니다.** 변경이 있을 때마다 리눅스 12개 배포판에서 실제 앱 6개(nginx, Apache, OpenSSL, curl, Java, Node.js)로 패치, 수동 되돌리기, 상태 검사 실패 뒤 자동 되돌리기를 시험합니다. 여러 서버에 나눠 배포하는 단계별 배포도 실제 리눅스 서버에서 시험했습니다. Windows Server 업데이트와 Kubernetes 배포는 나중에 추가되어 시험 범위가 더 좁습니다. [검증 환경](#지원-배포판과-검증-환경)을 참고하세요.
>
> **운영 서버에 설치하실 계획이라면 도와드립니다.** 설치, 상태 검사 설정, 첫 배포까지 지원할 수 있습니다: [이슈로 문의](https://github.com/kwl3434/scve/issues/new?template=1-install-support.yml)

## 데모

Ubuntu 24.04에서 실제로 돌린 화면입니다(시간은 줄였습니다). scve가 취약한 nginx를 찾아 패치하고, 패치 뒤 서비스 검사가 실패하자 스스로 이전 버전으로 되돌립니다.

![scve 데모: 패치, 검사 실패, 자동 되돌리기](docs/media/demo-rollback.svg)

첫 서버 등록부터 잘못된 패치를 되돌리기까지, 웹 관리 화면을 실제 리눅스 시험 서버 3대에서 녹화했습니다(기다리는 시간은 줄였습니다).

![scve 관리 화면 데모: 서버 등록, 알림, 승인, 단계별 패치, 자동 되돌리기, 긴급 중지](docs/media/demo.ko.gif)

데모에 나오는 기능:

1. **담당 팀 등록**: 팀이 함께 쓰는 메일 주소를 넣습니다.
2. **서버 등록**: 바로 실행할 수 있는 등록 명령을 담당자에게 메일로 보냅니다.
3. **취약점 확인**: 서버마다 어떤 취약점이 있는지 보고 담당 팀을 정합니다.
4. **긴급 알림**: 실제 공격에 쓰인 취약점이 나오면 서버별로 할 일을 모아 팀마다 메일 한 통을 보냅니다.
5. **오늘 할 일**: 한 화면에서 보고, 취약점마다 자세한 내용을 확인합니다.
6. **승인**: 사람이 승인하기 전에는 패치하지 않습니다.
7. **단계별 패치**: 먼저 한 대를 패치하고, 정상일 때만 다음 서버로 넘어갑니다.
8. **자동 되돌리기**: 점검이 실패하면 옛 버전으로 되돌리고 배포를 멈춥니다. 영상의 실패는 시험용으로 일부러 일으켰습니다.
9. **긴급 중지**: 버튼 하나로 모든 서버의 새 패치를 멈춥니다.
10. **정책과 감사 기록**: 회사 규칙을 정하고, 누가 무엇을 했는지 남깁니다.

## 설치

scve는 배포 채널이 두 개입니다([버전과 채널](#버전과-채널) 참고). 아래 명령은 **stable(정식)** 채널을 설치합니다. 새 기능을 먼저 쓰려면 `stable` 대신 `edge`, `scve.repo` 대신 `scve-edge.repo`를 쓰세요.

Debian / Ubuntu:

```sh
curl -fsSL https://kwl3434.github.io/scve/scve-archive-keyring.gpg | sudo tee /usr/share/keyrings/scve-archive-keyring.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/scve-archive-keyring.gpg] https://kwl3434.github.io/scve/apt stable main" | sudo tee /etc/apt/sources.list.d/scve.list
sudo apt update && sudo apt install scve
```

RHEL / Rocky Linux / AlmaLinux:

```sh
sudo curl -fsSL -o /etc/yum.repos.d/scve.repo https://kwl3434.github.io/scve/scve.repo
sudo dnf install scve
```

패키지는 `/usr/bin/scve`와 서비스 `scve-agent.service`, `scve-server.service`를 설치합니다. 서비스는 에이전트를 등록하거나 첫 관리자를 만들기 전까지 켜지지 않습니다. 회사에서는 `.deb`/`.rpm` 파일을 내부 저장소에 올려 두고, scve 자체도 다른 패키지처럼 배포·업데이트할 수 있습니다.

## 버전과 채널

[![stable](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fstable.json)](https://github.com/kwl3434/scve/releases/latest) [![edge](https://img.shields.io/endpoint?url=https%3A%2F%2Fkwl3434.github.io%2Fscve%2Fbadges%2Fedge.json)](https://github.com/kwl3434/scve/releases)

| 채널 | 버전 태그 | 들어가는 것 | apt | dnf |
|---|---|---|---|---|
| **stable**(정식) | `vX.Y.Z` (예: `v1.0.0`) | 정식 버전. 같은 정식 버전 줄에는 수정만 패치 버전(`v1.0.1`)으로 추가합니다. | `stable` | `scve.repo` |
| **edge**(신규 기능) | `vX.Y.Z-beta.N`, `vX.Y.Z-rc.N` (예전 `-alpha.N`) | 새 기능을 준비되는 대로 먼저 냅니다. 정식 버전에 들어가기 전에 바뀔 수 있습니다. | `edge` | `scve-edge.repo` |

버전 번호는 [유의적 버전](https://semver.org/lang/ko/)을 따릅니다: 호환되지 않는 변경은 MAJOR, 새 기능은 MINOR, 수정은 PATCH. 1.0.0 전에는 MINOR 버전에서도 동작이 바뀔 수 있고, 그때는 릴리스 노트에 적습니다. [Releases](https://github.com/kwl3434/scve/releases)에서 정식 버전은 *Latest*, edge 버전은 *Pre-release*로 표시됩니다. 위 배지는 각 채널의 최신 버전을 항상 보여 줍니다. **edge는 자동으로 배포됩니다:** scve 자체가 바뀐 변경(문서나 시험만 바꾼 것 제외)이 `main`에 머지될 때마다 다음 edge 버전(`v0.4.0-beta.1`, `v0.4.0-beta.2`, …)과 패키지가 나옵니다. 단, 그 변경의 모든 시험이 통과한 뒤에만 나옵니다. 정식(stable) 버전은 직접 배포합니다. apt·dnf 저장소에는 최신 정식 버전 10개와 edge 버전 5개만 두며, 모든 버전은 Releases에 그대로 있습니다.

## 내려받기

리눅스(amd64, arm64)와 Windows(amd64)용 실행 파일은 [Releases](https://github.com/kwl3434/scve/releases)에 있습니다. `SHA256SUMS`로 파일이 맞는지 확인할 수 있습니다.

## 하는 일

- **찾기** — 설치된 패키지(dpkg, rpm, CycloneDX SBOM)를 읽어 OSV 취약점 정보와 맞춰 봅니다. `--libraries`를 붙이면 프로그램에 들어 있는 Python, Node.js, Go, Java 라이브러리도 찾습니다(찾기만 지원). `--containers`를 붙이면 서버에서 실행 중인 컨테이너(Docker, Podman, containerd, CRI-O)도 읽습니다(찾기만 지원).
- **순위 매기기** — CISA KEV(실제 공격에 쓰이는지)와 FIRST EPSS(공격될 확률)로 *긴급*, *높음*, *보통*과 조치 기한을 정합니다.
- **패치** — apt나 dnf/yum으로 고친 버전을 설치합니다. 내부 저장소를 먼저 쓰고, 외부 공식 저장소는 서버가 닿을 수 있고 허용한 경우에만 씁니다. 취약점을 고치는 가장 낮은 버전을 고릅니다. 저장소에 모든 수정 버전이 없으면 닿을 수 있는 가장 높은 수정 버전까지 설치하고, 나머지는 저장소에 들여와야 한다고 알려 줍니다.
- **되돌리기** — 패치 전후로 서비스를 검사합니다(systemd 상태, 포트, HTTP, 직접 정한 명령). 검사에 실패하면 이전 버전으로 되돌립니다. 데이터베이스처럼 데이터를 가진 서버는 자동으로 되돌리지 않고 사람이 보도록 표시합니다.
- **관리** — 보안 담당자용 웹 관리 화면(한국어, 영어, 일본어, 대만용 번체 중국어)과 서버마다 설치하는 에이전트. 관리 서버가 각 서버에 임의 명령을 실행시킬 수는 없습니다. v0.9.0부터 관리 서버는 root가 아닌 전용 계정으로 실행되고, 명령 한 줄로 [백업하고 복구](docs/manual/ko/README.md#관리-서버-백업과-복구)할 수 있으며, 사용자가 자기 비밀번호를 직접 바꾸고 인증 앱을 쓰는 [2단계 인증](docs/manual/ko/README.md#2단계-인증)을 켤 수 있습니다.
- **단계별 배포와 승인** — 우선순위와 그룹별로 패치 정책을 정하고, 계획을 승인하거나 시작 시각을 예약한 뒤 작업 허용 시간 안에서 서명된 작업을 단계별(카나리 → 10% → 50% → 전체)로 배포합니다. 한 대라도 실패하면 배포를 멈추고 자동 롤백 후 보류하며, 긴급 중지로 새 작업을 즉시 멈출 수 있습니다. 서버마다 패치 허용을 직접 켜야 동작합니다.
- **Windows Server** — Windows Server 2016~2025에서 빠진 보안 업데이트를 찾습니다. 사람이 승인하면 누적 업데이트를 설치하고 재부팅하며, 상태 검사에 실패하면 업데이트를 다시 제거합니다. Windows가 모든 업데이트를 제거할 수 있는 것은 아니므로 먼저 스냅샷이나 백업을 만들어 두세요.
- **Kubernetes** — 고친 이미지를 Deployment, StatefulSet, DaemonSet에 배포하고 지켜보다가, 정상 상태가 유지되지 않으면 이전 이미지로 되돌립니다. `scve k8s redeploy` 명령이나 웹 관리 화면(v0.8.0부터)에서 할 수 있습니다. 관리 서버는 클러스터 접속 권한을 갖지 않습니다. 등록된 리눅스 서버 한 대가 `kubectl`을 대신 실행하며, 그 서버에서 배포를 허용해야만 동작합니다. v0.9.0부터 그 서버는 컨테이너가 이미 쓰는 저장소나 직접 허용한 곳의 이미지만 받습니다.
- **폐쇄망** — 취약점 정보를 내려받는 대신 파일로 가져올 수 있습니다.

## 지원 배포판과 검증 환경

지원: Debian 12·13, Ubuntu 22.04·24.04·26.04, RHEL·AlmaLinux·Rocky Linux 8·9·10 (amd64·arm64 바이너리 제공, 시험은 amd64). Fedora, Oracle Linux 같은 다른 배포판은 `scve doctor`와 `scve scan`이 이유를 알려 주고 거부합니다.

Windows Server 2016, 2019, 2022, 23H2, 2025(amd64): 운영체제 업데이트만 지원하며 응용 프로그램, .NET, SQL Server는 제외합니다.

### 변경마다 자동으로 하는 시험

모든 풀 리퀘스트와 `main` 변경마다 다음을 실행합니다.

- **단위 테스트**(`go vet`, `go test`)와 관리 화면 테스트, 리눅스 arm64 빌드
- **패키지:** `.deb`를 만들어 GitHub Actions 실행 서버에 설치하고 제거, 실행 중인 관리 서버와 에이전트를 재시작 없이 업그레이드. 이어서 관리 서버를 백업하고 지운 뒤 복구
- **라이브러리와 컨테이너:** 오래된 Python, Node.js, Go, Java 라이브러리와 Docker, Podman에서 실행한 오래된 공개 이미지를 찾아내는지 확인
- **Windows Server 2022·2025:** GitHub Actions 실행 서버에서 빠진 업데이트를 찾고, 관리 서버와 서비스로 등록한 에이전트를 통해서도 확인(이 시험에서는 업데이트를 설치하지 않음)
- **Kubernetes:** 실제 클러스터(kind)에서 정상 이미지는 배포하고 되돌리며, 잘못된 이미지는 스스로 되돌리는지 확인. Deployment는 실제 관리 서버와 에이전트를 통해서도 시험하고, 도중에 에이전트를 강제로 꺼 봅니다.
- **컨테이너 안의 실제 배포판:** 아래 각 배포판을 새 GitHub Actions 실행 서버(Ubuntu, amd64)의 권한 있는 Docker 컨테이너에서 systemd와 함께 띄웁니다. 앱 6개를 **그 배포판 저장소에 있는 가장 옛 버전**으로 설치합니다: nginx, Apache(`apache2`/`httpd`), OpenSSL, curl, Java(Debian 12는 OpenJDK 17, 나머지는 21), Node.js(RHEL 계열 8·9는 가장 새 모듈 묶음 nodejs:26). 그다음 `scve doctor`, `scve db update`(그 배포판의 실제 OSV 자료), `scve scan`을 돌리고, 앱마다 `scve fix --plan`, 상태 검사를 건 `scve fix`(nginx·Apache는 서비스와 웹 페이지, 나머지는 명령 실행), 수동 `scve rollback --last`, 설치 뒤 일부러 실패하는 상태 검사로 일으킨 **자동 되돌리기**를 시험합니다. 두 되돌리기 모두 옛 버전과 정상 동작하는 앱을 되살려야 통과입니다.

최근 결과입니다. `main`이 바뀔 때마다, 그리고 매주 한 번(scve가 그대로여도 저장소는 바뀌므로) 자동으로 갱신됩니다. 칸에 마우스를 올리면 버전이 보이고, [버전이 적힌 표](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)와 [시험 실행 기록](https://github.com/kwl3434/scve/actions/workflows/distros.yml?query=branch%3Amain)도 볼 수 있습니다.

[![최근 배포판 시험 결과](https://raw.githubusercontent.com/kwl3434/scve/test-results/distros/results.svg)](https://github.com/kwl3434/scve/blob/test-results/distros/results.md)

✓ 계획·패치·수동 되돌리기·자동 되돌리기 통과 · – 저장소에 버전이 하나뿐이라 패치할 것 없음 · ○ 새 버전은 있지만 OSV 자료에 설치된 버전의 보안 공지가 없어서, scve가 바르게 "고칠 것 없음"으로 판단 · ✗ 실패

이 시험으로 실제 버그를 찾아 고쳤습니다: AlmaLinux 8의 모듈 묶음(nginx:1.14와 1.22), RHEL 계열 Node.js 묶음(nodejs:26), 8 버전에서 dnf 되돌리기가 새 추천 패키지(openssl-pkcs11)를 깔던 문제. 자세한 내용: [배포판 시험](test/distros/README.md)

scve를 이루는 코드와 개발 도구에 알려진 취약점이 있는지 매주 한 번, 그리고 의존성이 바뀔 때마다 검사합니다(`govulncheck`, `npm audit`).

### 실제 서버 시험

WSL 2 리눅스 서버(Windows 11)에서:

- Ubuntu 24.04·AlmaLinux 9: nginx 패치, 수동 되돌리기, 상태 검사 실패 뒤 자동 되돌리기
- 관리 서버로 3대 단계별 배포(Ubuntu 24.04 2대, AlmaLinux 9 1대): 카나리 단계 뒤 다음 단계, 여러 대 동시 진행, 상태 검사 실패 시 그 서버 되돌림·배포 멈춤·보류
- nginx 수정 버전이 대부분 빠진 저장소를 쓰는 Rocky Linux 9.8: 닿을 수 있는 가장 높은 수정 버전까지 패치하고 나머지는 저장소 반입 필요로 알림, 수동·자동 되돌리기
- 서명된 apt·dnf 저장소에서 Ubuntu·AlmaLinux에 scve 설치

가상 Windows Server 2022(Server Core, Hyper-V)에서 관리 서버를 통해:

- 누적 업데이트를 승인하고 설치한 뒤, 재부팅 후 적용된 것을 확인
- 재부팅 뒤 시험용 서비스가 실패하자 업데이트를 제거하고 다시 재부팅한 뒤 배포를 멈춤. 이전 빌드와 서비스가 정상으로 돌아옴

아직 시험하지 않은 것: 구독한 RHEL 서버, arm64 서버, 2022가 아닌 Windows Server에서 재부팅을 포함한 업데이트 설치와 제거, WSUS, 관리형 Kubernetes 클러스터(EKS, AKS, GKE 등), CRI-O. SUSE는 지원할 예정입니다.

## 빌드

Go가 필요합니다(버전은 `go.mod` 참고). 웹 관리 화면은 실행 파일 안에 이미 들어 있습니다.

```sh
go build -o scve ./cmd/scve
```

웹 관리 화면을 다시 만들려면: `cd web && npm ci && npm run build`

## 빠른 시작

```sh
# 1. 취약점 정보 받기 (인터넷이 안 되는 서버는 scve db import 파일)
scve db update

# 2. 이 서버 점검
scve doctor
scve scan

# 3. 패치하면 무엇이 바뀌는지 미리 보기 (아무것도 바꾸지 않음)
sudo scve fix --plan

# 4. 패치 (서비스 검사가 실패하면 자동으로 되돌림)
sudo scve fix

# 마지막 패치 되돌리기, 지난 패치 목록 보기
sudo scve rollback --last
scve tx list
```

관리 서버와 에이전트:

```sh
scve serve init-admin
scve serve --listen :8443
sudo scve agent enroll --server https://manager:8443 --token 토큰 --allow-patch
# 이미 등록한 서버에서 나중에 패치 허용을 켜거나 끄려면:
# sudo scve agent allow-patch on
sudo scve agent run
```

관리 서버를 켜 둔 채로 백업하기(v0.9.0부터. 작업에 서명하는 키가 들어 있으니 파일을 안전하게 보관하세요):

```sh
sudo scve serve backup /root/scve-backup.tar.gz --data /var/lib/scve-server
```

고친 이미지를 Kubernetes에 배포하기(`kubectl`이 되는 컴퓨터 어디서나):

```sh
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2 --plan
scve k8s redeploy deployment/web -n shop --container app --image registry.corp/web:1.4.2
scve k8s undo ID
```

클러스터마다 등록된 리눅스 서버 한 대를 정해 관리 화면에서 배포하려면(v0.8.0부터) 그 서버에서 실행합니다:

```sh
sudo scve agent kubernetes --kubeconfig /etc/scve/kubeconfig --context prod
sudo scve agent allow-deploy on
```

모든 옵션은 `scve`만 입력하면 나옵니다. `--lang ko`를 붙이면 한국어로 표시합니다.

### `scve fix` 종료 코드

| 코드 | 뜻 |
|---|---|
| 0 | 패치하고 모든 검사 통과 |
| 2 | 할 일 없음 |
| 3 | 아무것도 바꾸기 전에 거절 |
| 4 | 검사가 실패해서 이전 버전으로 되돌림 |
| 5 | 되돌리기 실패 또는 사람이 확인해야 함 |
| 1 | 그 밖의 오류 |

## 문서

- [사용자 설명서](docs/manual/ko/README.md): 설치, 취약점 정보, 서버 점검, 패치와 되돌리기, Kubernetes, 관리 서버와 에이전트, 비밀번호, 2단계 인증, 백업, 단계별 배포, Windows Server, 문제 해결

## 라이선스

[Apache License 2.0](LICENSE). scve는 오픈소스입니다. 라이선스 조건을 지키면 누구나 쓰고, 고치고, 배포하고, 판매할 수 있으며 다른 제품이나 서비스에 넣어도 됩니다. v0.10.0-beta.2까지는 PolyForm Internal Use License 1.0.0으로 배포했습니다.
