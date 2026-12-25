package notify_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/notify"
)

func TestOwnerText(t *testing.T) {
	for _, tc := range []struct {
		lang, warning, approve, progress, importFix, noFix, manual string
	}{
		{"en", "Do not forward", "approve plan #5 in Approvals", "rollout in progress (plan #6)", "import curl 2", "no fix yet", "patch manually"},
		{"ko", "전달하지 말고", "#5 계획을 승인", "계획 #6 배포 중", "curl 2 버전을 내부 저장소로 반입", "수정 버전이 아직 없습니다", "직접 패치"},
		{"ja", "転送せず", "計画 #5 を承認", "計画 #6 を展開中", "curl 2 を内部リポジトリに", "修正版がありません", "手動でパッチ"},
		{"zh-TW", "請勿轉寄", "核准計畫 #5", "計畫 #6 正在推出", "將 curl 2 匯入內部套件庫", "尚無修正版本", "手動修補"},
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
			for _, want := range []string{tc.warning, "--allow-patch", "2026-12-23 15:00 UTC", "--group 'web team'\\''s group'"} {
				if !strings.Contains(body, want) {
					t.Error("missing warning, deadline or quoted group")
				}
			}
			subject, body = notify.Compose(notify.Event{Kind: notify.UrgentKind, Lang: tc.lang,
				Payload: notify.UrgentReport{Rows: []notify.UrgentRow{
					{State: "needs-approval", Plan: "5"}, {State: "running", Plan: "6"},
					{Package: "curl", Fixed: "2", Import: true}, {Fixed: ""}, {Fixed: "3"},
				}}})
			if subject == "" || strings.Contains(body, "/today") {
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

// One block per host, one entry per package, readable in a plain mail client.
func TestOwnerUrgentLayout(t *testing.T) {
	due := time.Date(2026, 12, 23, 9, 30, 15, 123456789, time.UTC)
	_, body := notify.Compose(notify.Event{Kind: notify.UrgentKind, Lang: "en", Payload: notify.UrgentReport{
		Server: "https://manager.example.test/",
		Rows: []notify.UrgentRow{
			{HostID: 1, Host: "web-1\ninjected", Group: "web", Package: "brotli", Installed: "1.0", Fixed: "1.1", KEV: true, Due: due, NewCVEs: []string{"CVE-1"}, CVEs: []string{"CVE-2"}, State: "needs-approval", Plan: "5"},
			{HostID: 1, Host: "web-1\ninjected", Group: "web", Package: "kmod", Installed: "29", Due: due, CVEs: []string{"CVE-3"}},
			{HostID: 2, Host: "web-2", Package: "kmod", Installed: "29", Fixed: "30", Due: due, CVEs: []string{"CVE-3"}},
		}}})
	want := `Hosts: 2 · Urgent rows: 3 · New rows: 1
https://manager.example.test/today

[web-1 injected] Group: web
- brotli 1.0 → 1.1
  NEW CVE-1, CVE-2 · KEV: yes · Due: 2026-12-23 09:30 UTC
  To do: approve plan #5 in Approvals
- kmod 29 → —
  CVE-3 · KEV: no · Due: 2026-12-23 09:30 UTC
  To do: no fix yet: consider an exception or mitigation

[web-2] Group: —
- kmod 29 → 30
  CVE-3 · KEV: no · Due: 2026-12-23 09:30 UTC
  To do: patch manually or enable the policy`
	if body != want {
		t.Errorf("got:\n%s\nwant:\n%s", body, want)
	}
}
