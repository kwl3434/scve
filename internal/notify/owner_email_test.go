package notify_test

// Owner email feature (tools/owner-email-spec.md). The new mails are checked
// end to end in internal/server/owner_email_test.go through a capturing
// Sender. These tests pin what notify must keep or provide:
//
//   - func Compose(e Event) (subject, body string)
//     renders exactly the subject and text that Delivery.Send sends for an
//     event in e.Lang. For the existing kinds it is unchanged:
//     subject = Title(lang, kind), body = Title(lang, kind) + "\n" + JSON(e).
//     The server tests use Compose to read the new mails (command, actions).
//   - Existing event kinds, their titles and their payloads do not change.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/notify"
)

var existingKinds = []string{
	"daily_summary", "new_urgent", "past_due",
	"plan-needs-approval", "rollout-halted", "host-rolled-back", "emergency-stop",
}

// The titles of the existing events stay exactly as they were.
func TestOwnerEmailExistingTitlesUnchanged(t *testing.T) {
	want := map[string]map[string]string{
		"ko": {"daily_summary": "일일 요약", "new_urgent": "새 긴급 취약점", "past_due": "조치 기한 지남",
			"plan-needs-approval": "패치 계획 승인 필요", "rollout-halted": "패치 배포 중단", "host-rolled-back": "호스트 자동 되돌림", "emergency-stop": "긴급 정지"},
		"ja": {"daily_summary": "日次概要", "new_urgent": "新しい緊急脆弱性", "past_due": "対応期限超過",
			"plan-needs-approval": "パッチ計画の承認が必要", "rollout-halted": "パッチ展開の停止", "host-rolled-back": "ホストの自動ロールバック", "emergency-stop": "緊急停止"},
		"en": {"daily_summary": "Daily summary", "new_urgent": "New urgent finding", "past_due": "Past due",
			"plan-needs-approval": "Patch plan needs approval", "rollout-halted": "Rollout halted", "host-rolled-back": "Host rolled back", "emergency-stop": "Emergency stop"},
	}
	for lang, kinds := range want {
		for kind, title := range kinds {
			if got := notify.Title(lang, kind); got != title {
				t.Errorf("Title(%s, %s) = %q, want %q (existing titles must not change)", lang, kind, got, title)
			}
		}
	}
}

// Compose keeps the existing message of every existing event kind.
func TestOwnerEmailComposeKeepsExistingEvents(t *testing.T) {
	for _, lang := range []string{"en", "ko", "ja"} {
		for _, kind := range existingKinds {
			e := notify.Event{Kind: kind, Lang: lang, Payload: map[string]any{"cve_id": "CVE-2026-90002", "host_id": 1}}
			subject, body := notify.Compose(e)
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			title := notify.Title(lang, kind)
			if subject != title {
				t.Errorf("Compose(%s/%s) subject = %q, want %q", lang, kind, subject, title)
			}
			if body != title+"\n"+string(b) {
				t.Errorf("Compose(%s/%s) body = %q, want %q", lang, kind, body, title+"\n"+string(b))
			}
		}
	}
}

// Compose is what Delivery.Send delivers: Slack gets the composed text, a
// webhook still gets the event JSON (both unchanged for existing kinds).
func TestOwnerEmailComposeIsWhatDeliverySends(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]byte{}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = b
		mu.Unlock()
	}))
	defer ts.Close()
	// Delivery uses http.DefaultTransport; trust the test server only here.
	old := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = old })
	escape := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

	for _, lang := range []string{"en", "ko", "ja"} {
		for _, kind := range existingKinds {
			e := notify.Event{Kind: kind, Lang: lang, Payload: map[string]any{"cve_id": "CVE-2026-90002", "package": "a<b&c>"}}
			_, body := notify.Compose(e)
			slack := notify.Target{Kind: "slack", Lang: lang, URL: ts.URL + "/slack"}
			if err := (notify.Delivery{}).Send(context.Background(), slack, e); err != nil {
				t.Fatalf("slack %s/%s: %v", lang, kind, err)
			}
			var msg struct {
				Text string `json:"text"`
			}
			mu.Lock()
			raw := got["/slack"]
			mu.Unlock()
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatalf("slack body %q: %v", raw, err)
			}
			if msg.Text != escape.Replace(body) {
				t.Errorf("slack %s/%s text = %q, want the composed body %q", lang, kind, msg.Text, escape.Replace(body))
			}

			hook := notify.Target{Kind: "webhook", Lang: lang, URL: ts.URL + "/hook"}
			if err := (notify.Delivery{}).Send(context.Background(), hook, e); err != nil {
				t.Fatalf("webhook %s/%s: %v", lang, kind, err)
			}
			want, _ := json.Marshal(e)
			mu.Lock()
			raw = got["/hook"]
			mu.Unlock()
			if string(raw) != string(want) {
				t.Errorf("webhook %s/%s body = %s, want %s", lang, kind, raw, want)
			}
		}
	}
}

// Why the server must trim an owner address before using it as Target.To:
// the existing email target check refuses surrounding spaces and line breaks.
func TestOwnerEmailRecipientMustBePlain(t *testing.T) {
	base := notify.Target{Kind: "email", Lang: "en", SMTP: "smtp.example.test:587", Username: "scve-mailer", Password: "x", From: "scve@example.test"}
	cases := []struct {
		to    string
		valid bool
	}{
		{"owner@example.com", true},
		{" owner@example.com ", false},
		{"owner@example.com\r\n", false},
		{"Ops <ops@example.com>", false},
		{"a@example.com\r\nBcc: e@evil.test", false},
	}
	for _, c := range cases {
		tg := base
		tg.To = c.to
		if tg.Valid() != c.valid {
			t.Errorf("Target{To: %q}.Valid() = %v, want %v", c.to, !c.valid, c.valid)
		}
	}
	// An invalid recipient fails without any network access.
	tg := base
	tg.To = " owner@example.com "
	if err := (notify.Delivery{}).Send(context.Background(), tg, notify.Event{Kind: "new_urgent", Lang: "en"}); err == nil {
		t.Error("Delivery.Send accepted an untrimmed recipient")
	}
}
