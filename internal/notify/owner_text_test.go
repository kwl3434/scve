package notify_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/notify"
)

func TestOwnerText(t *testing.T) {
	for _, tc := range []struct {
		lang, warning, approve, progress, importFix, noFix, manual string
	}{
		{"en", "Do not forward", "approve plan #5 in Approvals", "rollout in progress (plan #6)", "import curl 2", "no fix yet", "patch manually"},
		{"ko", "전달하지 말고", "#5 계획을 승인", "계획 #6 배포 중", "curl 2 버전을 내부 저장소로 반입", "수정 버전이 아직 없습니다", "직접 패치"},
		{"ja", "転送せず", "計画 #5 を承認", "計画 #6 を展開中", "curl 2 を内部リポジトリに", "修正版がありません", "手動でパッチ"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			p := notify.Enrollment{Server: "https://manager.example.test", Token: "example-only", Fingerprint: "abcd",
				Expires: "2026-12-23T15:00:00Z", Group: "web team's group"}
			e := notify.Event{Kind: notify.EnrollmentKind, Lang: tc.lang, Payload: p}
			subject, body := notify.Compose(e)
			b, err := json.Marshal(e)
			if err != nil || subject == "" || strings.Contains(subject, p.Token) || strings.Contains(string(b), p.Token) {
				t.Error("unexpected enrollment subject or serialized event")
			}
			for _, want := range []string{tc.warning, "--allow-patch", p.Expires, "--group 'web team'\\''s group'"} {
				if !strings.Contains(body, want) {
					t.Error("missing warning, deadline or quoted group")
				}
			}
			subject, body = notify.Compose(notify.Event{Kind: notify.UrgentKind, Lang: tc.lang,
				Payload: notify.UrgentReport{Rows: []notify.UrgentRow{
					{State: "needs-approval", Plan: "5"}, {State: "running", Plan: "6"},
					{Package: "curl", Fixed: "2", Import: true}, {Fixed: ""}, {Fixed: "3"},
				}}})
			if subject == "" || strings.Contains(body, "/#/today") {
				t.Error("missing subject or link without public URL")
			}
			for _, want := range []string{tc.approve, tc.progress, tc.importFix, tc.noFix, tc.manual} {
				if !strings.Contains(body, want) {
					t.Errorf("missing action %q", want)
				}
			}
		})
	}
}
