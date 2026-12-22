package notify_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/notify"
)

func TestApprovalsLayout(t *testing.T) {
	e := notify.Event{Kind: notify.ApprovalsKind, Lang: "en", Payload: notify.ApprovalReport{
		Server: "https://manager.example.test/", Waiting: 26, Rows: []notify.ApprovalRow{
			{Plan: "2", Priority: "urgent", Group: "web", Package: "brotli", Target: "1.1", Hosts: []string{"web-1\ninjected", "web-2"}, KEV: true, Due: time.Date(2026, 12, 23, 9, 30, 15, 5, time.UTC)},
			{Plan: "7", Priority: "high", Package: "curl", Target: "8.1", Hosts: []string{"a", "b", "c", "d", "e", "f", "g"}},
		}}}
	subject, body := notify.Compose(e)
	want := `New: 2 · Waiting for approval: 26
https://manager.example.test/approvals

[Urgent] brotli → 1.1 (#2)
  Group: web · Hosts (2): web-1 injected, web-2
  exploited in attacks (KEV) · Due: 2026-12-23 09:30 UTC

[High] curl → 8.1 (#7)
  Group: — · Hosts (7): a, b, c, d, e and 2 more`
	if subject != "Patch plans to approve (2)" || body != want {
		t.Errorf("subject %q\ngot:\n%s\nwant:\n%s", subject, body, want)
	}
	for _, target := range []string{"webhook", "slack"} {
		if (notify.Delivery{}).Send(context.Background(), notify.Target{Kind: target, Lang: "en", URL: "https://127.0.0.1:1"}, e) == nil {
			t.Errorf("%s accepted a mail-only event", target)
		}
	}
}

func TestApprovalsLongList(t *testing.T) {
	var r notify.ApprovalReport
	for i := range 73 {
		r.Rows = append(r.Rows, notify.ApprovalRow{Plan: fmt.Sprint(i + 1), Priority: "high", Package: "p", Target: "1"})
	}
	for lang, rest := range map[string]string{"en": "and 23 more in Approvals", "ko": "외 23건은 승인 화면", "ja": "ほか23件は承認画面"} {
		_, body := notify.Compose(notify.Event{Kind: notify.ApprovalsKind, Lang: lang, Payload: r})
		if !strings.Contains(body, "(#50)") || strings.Contains(body, "(#51)") || !strings.Contains(body, rest) || strings.Contains(body, "%!") {
			t.Errorf("%s: long list not cut at 50:\n%s", lang, body[len(body)-200:])
		}
	}
}
