package risk_test

import (
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/risk"
)

var now = time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)

func TestDefaultPolicy(t *testing.T) {
	p := risk.DefaultPolicy()
	if p.HighEPSS != 0.1 {
		t.Errorf("HighEPSS = %v, want 0.1", p.HighEPSS)
	}
	if p.UrgentDue != 24*time.Hour || p.HighDue != 7*24*time.Hour || p.NormalDue != 30*24*time.Hour {
		t.Errorf("durations = %v / %v / %v", p.UrgentDue, p.HighDue, p.NormalDue)
	}
}

func TestPrioritize(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name     string
		kev      bool
		epss     float64
		cvss     float64
		priority string
		due      time.Duration
	}{
		{"kev only", true, 0, 0, "urgent", day},
		{"kev beats everything", true, 0.9, 9.8, "urgent", day},
		{"epss at threshold", false, 0.1, 0, "high", 7 * day},
		{"epss above threshold", false, 0.5, 0, "high", 7 * day},
		{"epss just below", false, 0.0999, 0, "normal", 30 * day},
		{"cvss at 9.0", false, 0, 9.0, "high", 7 * day},
		{"cvss 9.8", false, 0.001, 9.8, "high", 7 * day},
		{"cvss 8.9", false, 0, 8.9, "normal", 30 * day},
		{"nothing known", false, 0, 0, "normal", 30 * day},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := match.Finding{Package: "libc6", ID: "DSA-1-1", KEV: c.kev, EPSS: c.epss}
			risk.Prioritize(&f, c.cvss, now, risk.DefaultPolicy())
			if f.Priority != c.priority {
				t.Errorf("Priority = %q, want %q", f.Priority, c.priority)
			}
			if want := now.Add(c.due); !f.Due.Equal(want) {
				t.Errorf("Due = %v, want %v", f.Due, want)
			}
		})
	}
}

func TestPrioritizeOverwritesPreviousValue(t *testing.T) {
	f := match.Finding{Priority: "urgent", Due: now}
	risk.Prioritize(&f, 0, now, risk.DefaultPolicy())
	if f.Priority != "normal" || !f.Due.Equal(now.Add(30*24*time.Hour)) {
		t.Errorf("got %q %v", f.Priority, f.Due)
	}
}

func TestPrioritizeCustomPolicy(t *testing.T) {
	p := risk.Policy{HighEPSS: 0.5, UrgentDue: time.Hour, HighDue: 2 * time.Hour, NormalDue: 3 * time.Hour}
	cases := []struct {
		kev      bool
		epss     float64
		cvss     float64
		priority string
		due      time.Duration
	}{
		{true, 0, 0, "urgent", time.Hour},
		{false, 0.3, 0, "normal", 3 * time.Hour},
		{false, 0.5, 0, "high", 2 * time.Hour},
		{false, 0, 9.1, "high", 2 * time.Hour},
	}
	for _, c := range cases {
		f := match.Finding{KEV: c.kev, EPSS: c.epss}
		risk.Prioritize(&f, c.cvss, now, p)
		if f.Priority != c.priority || !f.Due.Equal(now.Add(c.due)) {
			t.Errorf("kev=%v epss=%v cvss=%v: got %q %v, want %q %v", c.kev, c.epss, c.cvss, f.Priority, f.Due, c.priority, now.Add(c.due))
		}
	}
}
