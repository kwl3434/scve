package notify_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/notify"
)

// People get sentences, never the JSON of the event.
func TestMessagesForPeople(t *testing.T) {
	plan := `"plan_id":18,"group":"web","ecosystem":"Ubuntu:22.04:LTS","package":"rsync","target_version":"3.2.8","priority":"high","state":"running","hosts":2`
	halted := `{` + plan + `,"host_id":1,"hostname":"web-1\nx","host_state":"rolled-back","causes":["Health check failed (backup-check)."]}`
	for _, tc := range []struct{ kind, lang, payload, subject, body string }{
		{"rollout-halted", "en", halted, "Rollout halted", `The rollout stopped. No further host is patched until someone reviews it.
https://m.example.test/rollouts/18

Plan: #18 · rsync → 3.2.8 · Group: web
Host: web-1 x · rolled back to the previous version
Cause: Health check failed (backup-check).`},
		{"rollout-halted", "ko", halted, "패치 배포 중단", `배포를 멈췄습니다. 사람이 확인하기 전에는 다음 서버를 패치하지 않습니다.
https://m.example.test/rollouts/18

계획: #18 · rsync → 3.2.8 · 그룹: web
서버: web-1 x · 이전 버전으로 되돌림
원인: Health check failed (backup-check).`},
		{"host-rolled-back", "en", `{` + plan + `,"host_id":1,"hostname":"web-1"}`, "Host rolled back", `The host is back on the previous version.
https://m.example.test/rollouts/18

Plan: #18 · rsync → 3.2.8 · Group: web
Host: web-1`},
		{"emergency-stop", "ko", `{"on":true,"reason":"점검\n중","by":"admin","at":"2026-12-22T01:02:03.4Z"}`, "긴급 중지", `모든 서버의 새 패치를 멈췄습니다. 이미 실행 중인 작업은 끝까지 진행합니다.
실행한 사람: admin · 2026-12-22 01:02 UTC
사유: 점검 중
https://m.example.test/today`},
		{"emergency-stop", "en", `{"on":false,"reason":"","by":"admin","at":"2026-12-22T01:02:03Z"}`, "Emergency stop released", `New patches are allowed again.
By: admin · 2026-12-22 01:02 UTC
https://m.example.test/today`},
		{"daily_summary", "en", `{"counts":{"urgent_open":2,"waiting_import":9,"past_due":1,"exceptions_expiring":0},"urgent":[{"ecosystem":"x","package":"brotli","target_version":"1.1","hosts":[1,2],"cves":["CVE-1"],"priority":"urgent"}]}`, "Daily summary", `Urgent: 2 · Past due: 1 · Waiting for import: 9 · Exceptions ending within 24 h: 0
https://m.example.test/today

Urgent upgrades
- brotli → 1.1 · Hosts (2)`},
		{"daily_summary", "ko", `{"counts":{"urgent_open":0},"urgent":[]}`, "일일 요약", `긴급 0건 · 기한 지남 0건 · 반입 대기 0건 · 24시간 안에 끝나는 예외 0건
https://m.example.test/today

오늘은 긴급한 일이 없습니다.`},
		{"new_urgent", "en", `{"rows":[{"Ecosystem":"Debian:12","Package":"glibc","Installed":"1","Fixed":"2","CVEs":["CVE-1","CVE-2"],"KEV":true,"Due":"2026-12-23T09:30:15Z","Hosts":["a","b"],"Plan":"5","State":"needs-approval"},{"Ecosystem":"Debian:12","Package":"foo","Installed":"1","CVEs":["CVE-3"],"Due":"2026-12-24T09:30:15Z","Hosts":["b"]}]}`, "New urgent finding (2)", `Upgrades: 2 · Hosts: 2
https://m.example.test/today

- glibc 1 → 2 (Debian:12)
  CVE-1, CVE-2 · exploited in attacks (KEV) · Due: 2026-12-23 09:30 UTC
  Hosts (2): a, b
  To do: approve plan #5 in Approvals

- foo 1 → — (Debian:12)
  CVE-3 · Due: 2026-12-24 09:30 UTC
  Hosts (1): b
  To do: no fix yet: consider an exception or mitigation`},
	} {
		var payload any
		if err := json.Unmarshal([]byte(tc.payload), &payload); err != nil {
			t.Fatal(err)
		}
		subject, body := notify.Compose(notify.Event{Kind: tc.kind, Lang: tc.lang, Payload: payload, Server: "https://m.example.test/"})
		if subject != tc.subject || body != tc.body {
			t.Errorf("%s/%s subject %q\ngot:\n%s\nwant:\n%s", tc.kind, tc.lang, subject, body, tc.body)
		}
	}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		for _, tc := range []struct{ kind, payload string }{{"rollout-halted", halted}, {"daily_summary", `{"counts":{},"urgent":[]}`}, {"plan-needs-approval", `{` + plan + `}`}} {
			var payload any
			json.Unmarshal([]byte(tc.payload), &payload)
			_, body := notify.Compose(notify.Event{Kind: tc.kind, Lang: lang, Payload: payload})
			if body == "" || strings.ContainsAny(body, "{}") || strings.Contains(body, "%!") || strings.Contains(body, "http") {
				t.Errorf("%s/%s without a public URL:\n%s", tc.kind, lang, body)
			}
		}
	}
}
