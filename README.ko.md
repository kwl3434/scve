<p align="center"><img src="docs/brand/logo.svg" alt="scve" width="320"></p>

[English](README.md) · **한국어** · [日本語](README.ja.md)

[![ci](https://github.com/kwl3434/scve/actions/workflows/ci.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/ci.yml) [![Linux distributions](https://github.com/kwl3434/scve/actions/workflows/distros.yml/badge.svg)](https://github.com/kwl3434/scve/actions/workflows/distros.yml)

# scve

scve는 리눅스 서버에서 취약한 패키지를 찾아 얼마나 급한지 순서를 매기고, 서버가 이미 쓰는 저장소에서 고친 버전을 설치합니다. 패치 뒤 서비스가 멈추면 스스로 이전 버전으로 되돌립니다.

> **상태: 개발 초기.** 취약점 찾기, 관리 서버, 단일 서버 패치와 되돌리기, 단계별 배포가 동작합니다. 패치와 두 가지 되돌리기(수동·자동)는 변경이 있을 때마다 아래 지원 배포판의 컨테이너에서 자동으로 시험하고, 실제 Ubuntu 24.04·AlmaLinux 9 시험용 서버에서도 확인했습니다(서버 3대 단계별 배포 포함). **운영 서버에서는 아직 써 보지 않았습니다.** 아직 운영 서버에는 쓰지 마세요.

## 데모

Ubuntu 24.04에서 실제로 돌린 화면입니다(시간은 줄였습니다). scve가 취약한 nginx를 찾아 패치하고, 패치 뒤 서비스 검사가 실패하자 스스로 이전 버전으로 되돌립니다.

![scve 데모: 패치, 검사 실패, 자동 되돌리기](docs/media/demo-rollback.svg)

보안 담당자용 웹 관리 화면입니다(시험용 서버 3대로 실제로 돌린 데이터). 밝은 테마에서는 오늘 할 일, 승인 대기, 두 단계를 거쳐 끝난 단계별 배포, 서버 한 대의 단계별 작업 기록, 롤백, 패치 정책을 차례로 봅니다.

![scve 관리 화면, 밝은 테마](docs/media/manager-light.gif)

어두운 테마에서는 긴급 중지를 켜면 모든 화면에 띠가 나타나는 모습, 상태 검사 실패로 멈추고 되돌린 배포, 롤백 목록, 서버의 패치 설정과 보류, 긴급 중지 해제를 보여 줍니다.

![scve 관리 화면, 어두운 테마](docs/media/manager-dark.gif)

## 설치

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

## 내려받기

리눅스(amd64, arm64)와 Windows(amd64)용 실행 파일은 [Releases](https://github.com/kwl3434/scve/releases)에 있습니다. `SHA256SUMS`로 파일이 맞는지 확인할 수 있습니다.

## 하는 일

- **찾기** — 설치된 패키지(dpkg, rpm, CycloneDX SBOM)를 읽어 OSV 취약점 정보와 맞춰 봅니다.
- **순위 매기기** — CISA KEV(실제 공격에 쓰이는지)와 FIRST EPSS(공격될 확률)로 *긴급*, *높음*, *보통*과 조치 기한을 정합니다.
- **패치** — apt나 dnf/yum으로 고친 버전을 설치합니다. 내부 저장소를 먼저 쓰고, 외부 공식 저장소는 서버가 닿을 수 있고 허용한 경우에만 씁니다. 취약점을 고치는 가장 낮은 버전을 고릅니다. 저장소에 모든 수정 버전이 없으면 닿을 수 있는 가장 높은 수정 버전까지 설치하고, 나머지는 저장소에 들여와야 한다고 알려 줍니다.
- **되돌리기** — 패치 전후로 서비스를 검사합니다(systemd 상태, 포트, HTTP, 직접 정한 명령). 검사에 실패하면 이전 버전으로 되돌립니다. 데이터베이스처럼 데이터를 가진 서버는 자동으로 되돌리지 않고 사람이 보도록 표시합니다.
- **관리** — 보안 담당자용 웹 관리 화면(한국어, 영어, 일본어)과 서버마다 설치하는 에이전트. 관리 서버가 각 서버에 임의 명령을 실행시킬 수는 없습니다.
- **단계별 배포와 승인** — 우선순위와 그룹별로 패치 정책을 정하고, 계획을 승인하거나 시작 시각을 예약한 뒤 작업 허용 시간 안에서 서명된 작업을 단계별(카나리 → 10% → 50% → 전체)로 배포합니다. 한 대라도 실패하면 배포를 멈추고 자동 롤백 후 보류하며, 긴급 중지로 새 작업을 즉시 멈출 수 있습니다. 서버마다 패치 허용을 직접 켜야 동작합니다.
- **폐쇄망** — 취약점 정보를 내려받는 대신 파일로 가져올 수 있습니다.

## 지원하는 리눅스 배포판

변경이 있을 때마다 systemd가 도는 컨테이너에서 아래 배포판을 시험합니다: doctor, 취약점 자료, 점검, 그리고 저장소에 nginx 버전이 둘 이상 있으면 패치·수동 되돌리기·상태 검사 실패 뒤 자동 되돌리기.

| 배포판 | 버전 | 컨테이너 시험 |
|---|---|---|
| Debian | 12, 13 | 패치와 두 가지 되돌리기 |
| Ubuntu | 22.04, 24.04, 26.04 | 패치와 두 가지 되돌리기 |
| AlmaLinux | 8, 9, 10 | 패치와 두 가지 되돌리기 |
| Rocky Linux | 8, 9, 10 | 9, 10: 패치와 두 가지 되돌리기 · 8: 점검만(nginx 버전이 하나뿐) |
| RHEL | 8, 9, 10 | UBI 9 이미지: 점검만(nginx 버전이 하나뿐), 구독한 RHEL 서버에서는 아직 시험 안 함 |

Fedora, Oracle Linux 같은 다른 배포판은 `scve doctor`와 `scve scan`이 이유를 알려 주고 거부합니다. 자세한 내용: [배포판 시험](test/distros/README.md)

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

- [사용자 설명서](docs/manual/ko/README.md): 설치, 취약점 정보, 서버 점검, 패치와 되돌리기, 관리 서버와 에이전트, 단계별 배포, 문제 해결

## 라이선스

[PolyForm Internal Use License 1.0.0](LICENSE). 회사 내부 업무에는 무료로 쓰고 고칠 수 있습니다. scve를 판매하거나, 다른 회사에 서비스로 제공하거나, 다른 제품에 넣으려면 별도 상업 라이선스가 필요합니다. GitHub로 연락해 주세요.
