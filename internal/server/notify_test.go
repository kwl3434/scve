package server_test

// Notification events through the injected recorder (Config.Notifier). No real sending.

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func setTargets(t *testing.T, admin *apiClient, targets ...map[string]any) {
	t.Helper()
	list := make([]any, len(targets))
	for i, tg := range targets {
		list[i] = tg
	}
	admin.want("PATCH", "/settings", map[string]any{"notification_targets": list}, http.StatusOK, http.StatusNoContent)
}

func mentions(evs []sentEvent, s string) int {
	n := 0
	for _, e := range evs {
		if strings.Contains(e.Payload, s) {
			n++
		}
	}
	return n
}

func TestNotificationsUrgentAndPastDue(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	hook := "https://hooks.example.test/services/" + secret(t)
	setTargets(t, admin, map[string]any{"kind": "webhook", "url": hook, "lang": "ko", "daily_time": "09:00"})
	if body := admin.want("GET", "/settings", nil, http.StatusOK).body; strings.Contains(string(body), hook) {
		t.Error("GET /settings shows the webhook URL; secrets are write-only")
	}

	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	eventually(t, "new_urgent event", func() bool { return mentions(e.rec.ofKind("new_urgent"), "CVE-2026-90002") > 0 })
	// Deliveries are asynchronous: wait until the count stops changing before
	// taking the baseline, or a late event of the first inventory looks new.
	urgent := e.rec.ofKind("new_urgent")
	for settled := 0; settled < 3; {
		time.Sleep(100 * time.Millisecond)
		if now := e.rec.ofKind("new_urgent"); len(now) != len(urgent) {
			urgent, settled = now, 0
		} else {
			settled++
		}
	}
	for _, ev := range urgent {
		if ev.Event.Lang != "ko" {
			t.Errorf("event language = %q, want the target's ko", ev.Event.Lang)
		}
	}
	for _, cve := range []string{"CVE-2026-90001", "CVE-2026-90010", "CVE-2026-90020"} {
		if mentions(urgent, cve) > 0 {
			t.Errorf("new_urgent mentions %s, which is not urgent", cve)
		}
	}

	// The same findings again: nothing new.
	e.clock.Set(T0.Add(time.Hour))
	e.sendInventory(cfg, debian12, mH1, nH1)
	time.Sleep(300 * time.Millisecond)
	if n := len(e.rec.ofKind("new_urgent")); n != len(urgent) {
		t.Errorf("new_urgent events %d -> %d for findings already known", len(urgent), n)
	}

	// Past due after T0+24h.
	e.clock.Set(T0.Add(25 * time.Hour))
	e.sendInventory(cfg, debian12, mH1, nH1)
	rematch(t, e)
	eventually(t, "past_due event", func() bool { return mentions(e.rec.ofKind("past_due"), "CVE-2026-90002") > 0 })
	for _, ev := range e.rec.events() {
		if strings.Contains(ev.Payload, hook) {
			t.Error("event payload contains the target secret")
		}
	}
}

func TestNotificationsNeedTargets(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	time.Sleep(300 * time.Millisecond)
	if n := len(e.rec.events()); n != 0 {
		t.Errorf("%d notifications sent without targets", n)
	}
}

func TestNotificationFailureDoesNotBlockInventory(t *testing.T) {
	e := newEnv(t)
	e.rec.mu.Lock()
	e.rec.failures = 1000
	e.rec.mu.Unlock()
	admin := e.admin()
	setTargets(t, admin, map[string]any{"kind": "slack", "url": "https://hooks.slack.example.test/services/" + secret(t), "lang": "en"})
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)
	checkFindings(t, admin.findings("host="+h1+"&status=open"), debian12Want, T0)
	eventually(t, "a delivery attempt", func() bool { return len(e.rec.events()) > 0 })
}
