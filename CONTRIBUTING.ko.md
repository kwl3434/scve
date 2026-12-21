[English](CONTRIBUTING.md) · **한국어** · [日本語](CONTRIBUTING.ja.md)

# scve에 기여하기

도와주셔서 감사합니다. scve는 실제 서버에 패키지를 설치하고 되돌리는 도구라서, 변경 사항은 먼저 "이 변경 때문에 서버가 전보다 나빠질 수 있는가?"라는 질문으로 판단합니다. 작고 테스트가 잘 갖춰진 변경일수록 받아들이기 쉽습니다.

## 시작하기 전에

- **보안 문제는 공개 이슈로 올리지 마세요.** [GitHub 비공개 취약점 신고](https://github.com/kwl3434/scve/security/advisories/new)로 알려 주세요.
- **버그:** scve 버전(`scve version`), 배포판과 릴리스, 실행한 명령, 기대한 결과와 실제 결과를 적어 이슈를 열어 주세요. 출력은 `SCVE_LANG=en`으로 받아 붙이고, 서버 이름·주소·키는 지워 주세요.
- **새 기능과 큰 변경:** 코드를 쓰기 전에 이슈를 먼저 열어 문제를 설명해 주세요. 패치, 롤백, 작업 서명, 에이전트, 서버 API는 설계에 합의한 뒤에만 바꿉니다.
- **작은 수정**(오타, 문서, 번역, 테스트가 있는 명확한 버그): 풀 리퀘스트만 보내도 됩니다.

## 기여물의 라이선스

scve는 [PolyForm Internal Use License 1.0.0](LICENSE)으로 배포되며, 저작자는 별도 상용 라이선스도 제공합니다. 이를 유지하기 위해 기여물을 제출하면 다음에 동의하는 것으로 봅니다(법적 효력은 영어 원문 [CONTRIBUTING.md](CONTRIBUTING.md#license-of-contributions)을 기준으로 합니다).

1. 기여물은 본인이 작성했거나, 이 조건으로 제출할 권리가 있습니다.
2. 저작자(kwl3434)에게 기여물을 scve의 일부로 사용·수정·재라이선스·배포할 수 있는 영구적이고 전 세계적이며 비독점적이고 무상이며 철회할 수 없는 라이선스를 줍니다. 여기에는 PolyForm Internal Use License와 상용 라이선스를 포함한 다른 모든 라이선스가 포함됩니다.
3. scve를 받는 모든 사람에게, PolyForm Internal Use License가 scve의 나머지 부분에 대해 주는 것과 같은 권리를 기여물에 대해서도 줍니다.

동의 표시로 모든 커밋에 `Signed-off-by: 이름 <이메일>` 줄을 넣어 주세요(`git commit -s`). 이 줄이 없는 풀 리퀘스트는 머지할 수 없습니다.

## 개발 환경

필요한 것: Go(버전은 [`go.mod`](go.mod)), 관리 화면 작업에는 Node.js 22.

```sh
git clone https://github.com/kwl3434/scve.git
cd scve
go build -o scve ./cmd/scve     # CLI, 에이전트, 서버가 바이너리 하나에 들어 있음
go test ./...

cd web
npm ci
npm run typecheck
npm test
npm run dev                     # http://127.0.0.1:5173 관리 화면, 실행 중인 scve 서버로 연결
```

빌드된 관리 화면은 바이너리 안에 들어갑니다. `web/`을 고친 뒤에는 `npm run build`를 실행해야 바이너리에 반영됩니다.

저장소 구성:

| 경로 | 내용 |
|---|---|
| `cmd/scve` | 명령 진입점(`scan`, `fix`, `rollback`, `doctor`, `serve`, `agent` 등) |
| `internal/inventory`, `internal/vulndb`, `internal/match`, `internal/risk` | 설치된 패키지 읽기, 취약점 자료, 대조, 우선순위 |
| `internal/patch`, `internal/repo` | apt·dnf/yum 처리, 상태 검사, 롤백 기록 |
| `internal/server`, `internal/store`, `internal/agent`, `internal/rollout`, `internal/jobsig` | 관리 서버, 저장소, 에이전트, 단계 배포, 서명된 작업 |
| `internal/i18n`, `web/src/locales` | 영어·한국어·일본어 문구 |
| `web` | 관리 화면(React, TypeScript, Vite) |
| `packaging` | `.deb`/`.rpm` 패키지와 서명된 apt/yum 저장소 |
| `test/distros` | 컨테이너 안 실제 리눅스 배포판 테스트 |

## 변경하는 방법

1. 저장소를 포크하고 `main`에서 변경 하나당 갈래 하나를 만듭니다(`my-changes`보다 `fix-rollback-exit-code`처럼).
2. 변경이 없으면 실패하는 테스트를 씁니다. 패치·롤백 변경은 실패 경로 테스트도 필요합니다: 설치가 실패할 때, 상태 검사가 실패할 때, 중간에 프로세스가 멈출 때.
3. 변경은 한 가지에 집중합니다. 관계없는 코드 서식 정리나 의존성 업데이트를 같은 풀 리퀘스트에 넣지 마세요.
4. 아래 검사를 실행합니다.
5. `main`을 대상으로 풀 리퀘스트를 엽니다. 문제, 변경 내용, 시험 방법(단위 테스트, 컨테이너, 실제 서버와 배포판)을 적어 주세요.

관리자 본인의 변경을 포함해 모든 변경은 풀 리퀘스트를 거쳐 `main`에 들어갑니다.

### 실행할 검사

```sh
gofmt -l .                      # 아무것도 출력되지 않아야 함
go vet ./...
go test -count=1 ./...
GOOS=linux GOARCH=arm64 go build ./...
cd web && npm run typecheck && npm test
```

CI는 같은 검사를 하고, 패키지를 만들고, systemd가 도는 컨테이너에서 Debian·Ubuntu·AlmaLinux·Rocky Linux·RHEL UBI [배포판 테스트](test/distros/README.md)를 돌립니다. 이 테스트는 옛 버전 패키지를 설치하고 scve로 패치한 뒤 되돌립니다. `internal/patch`, `internal/repo`, `internal/inventory`, `internal/match`를 고쳤다면 풀 리퀘스트에서 그 결과를 확인해 주세요.

### 커밋 메시지

제목은 영어로, 영역 이름으로 시작하고 무엇이 바뀌는지 쉽게 씁니다.

```
Patch: keep the held packages held after a rollback
Match: module advisories apply only to the installed module stream
Web: show why a host has no plan
```

이유가 분명하지 않으면 본문에 *왜*를 적고, 실제 서버에서 본 동작 때문에 고친 것이면 배포판과 버전을 적어 주세요.

## 서버를 지키는 규칙

다음을 어기는 풀 리퀘스트는 나머지가 아무리 유용해도 머지하지 않습니다.

- **배포판의 패키지 관리자를 씁니다.** scve는 허용된 저장소에서 apt나 dnf/yum이 설치할 것만 설치합니다. 바이너리를 따로 내려받거나 패키지 소유 파일을 고치지 않습니다.
- **모든 변경은 되돌릴 수 있거나, 거부합니다.** 무엇이든 바꾸기 전에 롤백에 필요한 것을 기록합니다. 롤백을 보장할 수 없으면 추측하지 말고 멈춰서 사용자에게 알립니다.
- **모르면 막습니다.** 안전한지 판단할 수 없으면(알 수 없는 버전, 읽을 수 없는 출력, 없는 서명) 거부하고 이유를 설명합니다.
- **서버는 호스트에서 임의 명령을 실행하지 못합니다.** 에이전트는 정해진 종류의 서명된 작업만, 그 호스트에서 패치가 켜져 있을 때만 받습니다.
- **상태를 가진 서버(데이터베이스 등)는 자동으로 되돌리지 않습니다.**
- **로그, 오류, 저장소에 비밀 값을 남기지 않습니다.**

## 번역

사용자가 보는 모든 문구는 영어·한국어·일본어로 있습니다.

- CLI와 에이전트: `internal/i18n/locales/{en,ko,ja}.json`
- 관리 화면: `web/src/locales/{en,ko,ja}.json`

문구를 추가하거나 바꾸면 세 파일 모두 같은 키와 자리표시자로 고쳐 주세요. 그렇지 않으면 테스트가 실패합니다. 쓸 수 없는 언어가 있으면 영어 문장을 넣고 풀 리퀘스트에 적어 주시면, 그 언어 사용자가 고칩니다. 기존 번역 개선도 환영합니다.

## 새 배포판이나 패키지 관리자 지원

먼저 이슈를 열어 주세요. 보통 다음이 필요합니다: 릴리스 감지, OSV 생태계 이름, 버전 비교 테스트, 처리 코드(`internal/patch`), [배포판 테스트 목록](.github/workflows/distros.yml)의 한 줄, 그리고 그 배포판의 실제 서버에서 패치·수동 롤백·자동 롤백을 직접 시험한 결과.

## 검토

관리자가 시간이 되는 대로 풀 리퀘스트를 검토합니다. 실패 경우에 대한 질문을 받게 되는데, 서버를 바꾸는 코드에서는 평범한 검토입니다. 오랫동안 진행이 없는 풀 리퀘스트는 닫힐 수 있고, 다시 이어 갈 때 언제든 다시 열 수 있습니다.

## 행동 규범

서로 존중하고 선의를 전제해 주세요. 괴롭힘이나 인신공격을 하면 프로젝트에서 제외됩니다.
