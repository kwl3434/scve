package notify_test

// The spec fixes only Event and Sender in internal/notify. These tests pin that contract;
// event delivery is tested through the server with an injected recorder
// (internal/server/notify_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/kwl3434/scve/internal/notify"
)

type recorder struct {
	targets []notify.Target
	events  []notify.Event
	fail    bool
}

func (r *recorder) Send(ctx context.Context, target notify.Target, e notify.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.targets = append(r.targets, target)
	r.events = append(r.events, e)
	if r.fail {
		return errors.New("simulated failure")
	}
	return nil
}

var _ notify.Sender = (*recorder)(nil)

func TestSenderContract(t *testing.T) {
	var s notify.Sender = &recorder{}
	e := notify.Event{Kind: "new_urgent", Lang: "ko", Payload: map[string]any{"cve_id": "CVE-2026-90002", "hosts": 2}}
	var target notify.Target
	if err := s.Send(context.Background(), target, e); err != nil {
		t.Fatal(err)
	}
	r := s.(*recorder)
	if len(r.events) != 1 || r.events[0].Kind != "new_urgent" || r.events[0].Lang != "ko" {
		t.Errorf("events = %+v", r.events)
	}
	b, err := json.Marshal(r.events[0].Payload)
	if err != nil || string(b) != `{"cve_id":"CVE-2026-90002","hosts":2}` {
		t.Errorf("payload JSON = %s (%v)", b, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Send(ctx, target, e); !errors.Is(err, context.Canceled) {
		t.Errorf("Send with a cancelled context = %v", err)
	}
}

func TestTitlesForAllEvents(t *testing.T) {
	kinds := []string{
		"daily_summary", "new_urgent", "past_due",
		"plan-needs-approval", "rollout-halted", "host-rolled-back", "emergency-stop",
	}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		for _, kind := range kinds {
			if got := notify.Title(lang, kind); got == "" {
				t.Errorf("Title(%q, %q) is empty", lang, kind)
			}
		}
	}
	if got := notify.Title("en", "unknown-event"); got != "" {
		t.Errorf("Title(en, unknown-event) = %q, want empty", got)
	}
}
