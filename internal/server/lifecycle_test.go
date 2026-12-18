package server_test

// Risk cases 14 and 15a/15b: finding states over time, due dates from first_seen,
// exception expiry, and re-matching after a vulnerability data change.

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func rematch(t *testing.T, e *env) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.srv.RematchAll(ctx); err != nil {
		t.Fatalf("RematchAll: %v", err)
	}
}

// Case 14: first_seen and due stay fixed across scans; past due is counted; fixed sets fixed_at.
func TestFindingLifecycle(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)

	t12 := T0.Add(12 * time.Hour)
	e.clock.Set(t12)
	e.sendInventory(cfg, debian12, mH1, nH1)
	open := admin.findings("host=" + h1 + "&status=open")
	checkFindings(t, open, debian12Want, T0) // due = first_seen + duration, not now + duration
	for _, f := range open {
		if !tm(t, f, "last_seen").Equal(t12) {
			t.Errorf("%s/%s last_seen = %s, want %v", str(f, "package"), str(f, "cve_id"), str(f, "last_seen"), t12)
		}
	}
	if got := num(t, todayCounts(t, admin), "past_due"); got != 0 {
		t.Errorf("past_due at T0+12h = %v, want 0", got)
	}

	// Urgent due is T0+24h; at T0+25h both urgent findings are past due (high is due T0+7d).
	e.clock.Set(T0.Add(25 * time.Hour))
	c := todayCounts(t, admin)
	if num(t, c, "past_due") != 2 || num(t, c, "urgent_open") != 2 {
		t.Errorf("/today at T0+25h = %v, want past_due 2, urgent_open 2", c)
	}

	t36 := T0.Add(36 * time.Hour)
	e.clock.Set(t36)
	e.sendInventory(cfg, upgradedDebian12(t), mH1, nH1)
	fixed := admin.findings("host=" + h1 + "&status=fixed")
	if len(fixed) != 4 {
		t.Fatalf("fixed = %d, want 4 (libc6, libc-bin × CVE-2026-90001/90002)", len(fixed))
	}
	for _, f := range fixed {
		if str(f, "source") != "glibc" || !tm(t, f, "fixed_at").Equal(t36) || !tm(t, f, "first_seen").Equal(T0) {
			t.Errorf("fixed finding %v: want source glibc, fixed_at %v, first_seen %v", f, t36, T0)
		}
	}
	var rest []wantFinding
	for _, w := range debian12Want {
		if w.src != "glibc" {
			rest = append(rest, w)
		}
	}
	checkFindings(t, admin.findings("host="+h1+"&status=open"), rest, T0)
	c = todayCounts(t, admin)
	if num(t, c, "past_due") != 0 || num(t, c, "urgent_open") != 0 {
		t.Errorf("/today after the fix = %v, want past_due 0, urgent_open 0", c)
	}
	if ls := tm(t, admin.getMap("/hosts/"+h1), "last_seen"); !ls.Equal(t36) {
		t.Errorf("host last_seen = %v, want %v", ls, t36)
	}
}

// Case 15a: host and all-host exceptions, "expiring" count, and expiry back to open.
func TestExceptionExpiry(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfgs := map[string]string{}
	for _, m := range []string{mH1, mH3, mH4} {
		cfg := e.enroll(admin, "")
		e.sendInventory(cfg, debian12, m, "host-"+m[:4]+".example.test")
		cfgs[m] = admin.hostIDByMachine(m)
	}
	h1, h3, h4 := cfgs[mH1], cfgs[mH3], cfgs[mH4]

	admin.want("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90002", "host_id": jsonID(h1),
		"reason": "X1", "until": T0.Add(30 * day).Format(time.RFC3339)}, http.StatusCreated)
	admin.want("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90001", "host_id": nil,
		"reason": "X2", "until": T0.Add(2 * day).Format(time.RFC3339)}, http.StatusCreated)
	e.clock.Set(T0.Add(time.Minute))
	rematch(t, e)

	count := func(host, status, cve string) int {
		return len(filterFindings(admin.findings("host="+host+"&status="+status), byCVE(cve)))
	}
	for _, c := range []struct {
		host, cve, status string
		n                 int
	}{
		{h1, "CVE-2026-90002", "exception", 2},
		{h3, "CVE-2026-90002", "open", 2},
		{h4, "CVE-2026-90002", "open", 2},
		{h1, "CVE-2026-90001", "exception", 2},
		{h3, "CVE-2026-90001", "exception", 2},
		{h4, "CVE-2026-90001", "exception", 2},
	} {
		if got := count(c.host, c.status, c.cve); got != c.n {
			t.Errorf("host %s %s %s = %d, want %d", c.host, c.cve, c.status, got, c.n)
		}
	}
	// 12 hours before X2 ends it is "expiring"; X1 (30 days) is not.
	e.clock.Set(T0.Add(36 * time.Hour))
	if got := num(t, todayCounts(t, admin), "exceptions_expiring"); got != 1 {
		t.Errorf("exceptions_expiring at T0+36h = %v, want 1 (X2)", got)
	}

	end := T0.Add(2*day + time.Second)
	e.clock.Set(end)
	rematch(t, e)
	if got := num(t, todayCounts(t, admin), "exceptions_expiring"); got != 0 {
		t.Errorf("exceptions_expiring after X2 ended = %v, want 0", got)
	}
	for _, h := range []string{h1, h3, h4} {
		fs := filterFindings(admin.findings("host="+h+"&status=open"), byCVE("CVE-2026-90001"))
		if len(fs) != 2 {
			t.Errorf("host %s CVE-2026-90001 open = %d, want 2 after expiry", h, len(fs))
		}
		for _, f := range fs {
			if !tm(t, f, "first_seen").Equal(T0) {
				t.Errorf("first_seen = %s, want %v", str(f, "first_seen"), T0)
			}
		}
	}
	if got := count(h1, "exception", "CVE-2026-90002"); got != 2 {
		t.Errorf("X1 still active: H1 CVE-2026-90002 exception = %d, want 2", got)
	}
	checkFindings(t, admin.findings("host="+h3+"&status=open"), debian12Want, T0)
}

// Case 15b: a KEV update re-prioritizes the same finding rows; due follows first_seen.
func TestRematchAfterKEVChange(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)
	if got := num(t, todayCounts(t, admin), "urgent_open"); got != 2 {
		t.Fatalf("urgent_open = %v, want 2", got)
	}

	e.clock.Set(T0.Add(time.Hour))
	importVulnDB(t, filepath.Join(e.dataDir, "vulndb"), kevWith(t, "CVE-2026-90001"))
	rematch(t, e)

	fs := filterFindings(admin.findings("host="+h1+"&status=open"), byCVE("CVE-2026-90001"))
	if len(fs) != 2 {
		t.Fatalf("CVE-2026-90001 open findings = %d, want 2", len(fs))
	}
	for _, f := range fs {
		if str(f, "priority") != "urgent" || !boolean(f, "kev") || !tm(t, f, "first_seen").Equal(T0) || !tm(t, f, "due").Equal(T0.Add(urgentDue)) {
			t.Errorf("after KEV update %v: want urgent, kev, first_seen %v, due %v", f, T0, T0.Add(urgentDue))
		}
	}
	if got := num(t, todayCounts(t, admin), "urgent_open"); got != 4 {
		t.Errorf("urgent_open = %v, want 4", got)
	}
	if n := len(admin.findings("host=" + h1 + "&status=open")); n != 10 {
		t.Errorf("open findings = %d, want 10 (same rows, none added)", n)
	}
	if n := len(admin.findings("host=" + h1 + "&status=fixed")); n != 0 {
		t.Errorf("fixed findings = %d, want 0 (re-match must not close and reopen rows)", n)
	}
}
