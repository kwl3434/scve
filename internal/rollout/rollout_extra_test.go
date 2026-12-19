package rollout_test

// Extra tests for spec points not covered by rollout_test.go
// (review-input/m3-patch.md, "M3b — Server rollouts").

import (
	"slices"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/rollout"
)

func TestPolicyModeAndInitialState(t *testing.T) {
	p := mustParsePolicy(t, specPolicyJSON)
	// Group "web" has no settings: defaults (approval, approval, off).
	// Group "pay" overrides urgent with auto only.
	cases := []struct {
		group, priority string
		needsHuman      bool
		want            string
	}{
		{"web", "urgent", false, rollout.PlanNeedsApproval},
		{"web", "high", false, rollout.PlanNeedsApproval},
		{"web", "normal", false, ""},
		{"pay", "urgent", false, rollout.PlanApproved},
		{"pay", "urgent", true, rollout.PlanNeedsApproval},
		{"pay", "high", false, rollout.PlanNeedsApproval},
		{"pay", "normal", false, ""},
	}
	for _, tc := range cases {
		if got := p.InitialState(tc.group, tc.priority, tc.needsHuman); got != tc.want {
			t.Errorf("InitialState(%s, %s, %v) = %q, want %q", tc.group, tc.priority, tc.needsHuman, got, tc.want)
		}
	}
	// A zero policy (nothing saved yet) is never automatic.
	var zero rollout.Policy
	if got := zero.InitialState("pay", "urgent", false); got != rollout.PlanNeedsApproval {
		t.Errorf("zero policy urgent = %q, want needs-approval", got)
	}
	if got := zero.InitialState("pay", "normal", false); got != "" {
		t.Errorf("zero policy normal = %q, want no plan", got)
	}
}

func TestPolicyChecksForAndSoak(t *testing.T) {
	p := mustParsePolicy(t, `{"soak":"20m","checks":[{"kind":"unit","unit":"a.service"}],
		"groups":{"pay":{"checks":[{"kind":"unit","unit":"b.service"}]}}}`)
	got := p.ChecksFor("pay")
	if len(got) != 2 || got[0].Unit != "a.service" || got[1].Unit != "b.service" {
		t.Errorf("ChecksFor(pay) = %+v", got)
	}
	if got := p.ChecksFor("web"); len(got) != 1 {
		t.Errorf("ChecksFor(web) = %+v", got)
	}
	if p.SoakDuration() != 20*time.Minute {
		t.Errorf("SoakDuration = %s", p.SoakDuration())
	}
	if (rollout.Policy{}).SoakDuration() != 0 {
		t.Error("empty soak should be 0 (engine default)")
	}
}

func TestParsePolicyRejectsMore(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"empty rings", `{"rings":[]}`},
		{"last ring not 100", `{"rings":[10,50]}`},
		{"soak beyond job lifetime", `{"soak":"23h1m"}`},
		{"local tz", `{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"05:00","tz":"Local"}}}}`},
		{"missing tz", `{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"05:00"}}}}`},
		{"start without leading zero", `{"groups":{"pay":{"window":{"days":["mon"],"start":"9:00","end":"17:00","tz":"UTC"}}}}`},
		{"upper-case day", `{"groups":{"pay":{"window":{"days":["Mon"],"start":"09:00","end":"17:00","tz":"UTC"}}}}`},
		{"empty group name", `{"groups":{"":{"max_parallel":1}}}`},
		{"empty canary host", `{"groups":{"pay":{"canary_hosts":[""]}}}`},
		{"duplicate key", `{"canary":1,"canary":5}`},
		{"case variant duplicate", `{"canary":1,"Canary":5}`},
		{"non-local port check", `{"checks":[{"kind":"port","addr":"10.0.0.5:80"}]}`},
		{"non-local group http check", `{"groups":{"pay":{"checks":[{"kind":"http","url":"http://db.example/health"}]}}}`},
		{"unknown window field", `{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"05:00","tz":"UTC","repeat":true}}}}`},
		{"repository url field", `{"groups":{"pay":{"repos":["https://evil.example/apt"]}}}`},
		{"top-level null", `null`},
		{"top-level null with whitespace", " \n null \t"},
		{"top-level array", `[]`},
		{"top-level string", `"x"`},
		{"top-level number", `1`},
		{"top-level boolean", `true`},
		{"empty input", ``},
		{"whitespace only", "  \n"},
	}
	for _, tc := range cases {
		if _, err := rollout.ParsePolicy([]byte(tc.raw)); err == nil {
			t.Errorf("ParsePolicy accepted %s", tc.name)
		}
	}
	ok := []struct{ name, raw string }{
		{"soak 23h", `{"soak":"23h"}`},
		{"soak 0", `{"soak":"0s"}`},
		{"single ring", `{"rings":[100]}`},
		{"24h window", `{"groups":{"pay":{"window":{"days":["sat"],"start":"00:00","end":"00:00","tz":"UTC"}}}}`},
	}
	for _, tc := range ok {
		if _, err := rollout.ParsePolicy([]byte(tc.raw)); err != nil {
			t.Errorf("ParsePolicy rejected %s: %v", tc.name, err)
		}
	}
	if err := (rollout.Policy{Groups: map[string]rollout.GroupPolicy{"pay": {Checks: []patch.Check{{Kind: "command", Argv: []string{"id"}}}}}}).Validate(); err == nil {
		t.Error("Validate accepted a group command check")
	}
}

func TestInWindowMoreCases(t *testing.T) {
	// start == end: the listed day, 24 h from start.
	day := &rollout.Window{Days: []string{"sat"}, Start: "00:00", End: "00:00", TZ: "UTC"}
	sat := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) // Saturday
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{sat, true},
		{sat.Add(24*time.Hour - time.Second), true},
		{sat.Add(24 * time.Hour), false},
		{sat.Add(-time.Second), false},
	} {
		if got := rollout.InWindow(day, tc.at); got != tc.want {
			t.Errorf("InWindow(sat 24h, %s) = %v, want %v", tc.at, got, tc.want)
		}
	}

	// Daylight saving time: New York is UTC-4 on Monday 2026-03-09.
	ny := &rollout.Window{Days: []string{"mon"}, Start: "09:00", End: "17:00", TZ: "America/New_York"}
	if !rollout.InWindow(ny, time.Date(2026, 3, 9, 13, 0, 0, 0, time.UTC)) {
		t.Error("Mon 09:00 EDT should be inside")
	}
	if rollout.InWindow(ny, time.Date(2026, 3, 9, 12, 59, 59, 0, time.UTC)) {
		t.Error("Mon 08:59:59 EDT should be outside")
	}

	// An invalid window never opens.
	if rollout.InWindow(&rollout.Window{Days: []string{"mon"}, Start: "xx", End: "05:00", TZ: "UTC"}, time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)) {
		t.Error("invalid start time should be closed")
	}
	if rollout.InWindow(&rollout.Window{Days: []string{"mon"}, Start: "00:00", End: "05:00", TZ: "Local"}, time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)) {
		t.Error("tz Local should be refused")
	}
}

func TestSplitDuplicatesAndBigCanary(t *testing.T) {
	rings := rollout.Split([]rollout.Host{{ID: 3}, {ID: 1}, {ID: 3}, {ID: 2}}, rollout.Policy{})
	var flat []rollout.HostID
	for _, r := range rings {
		flat = append(flat, r...)
	}
	if !slices.Equal(flat, []rollout.HostID{1, 2, 3}) {
		t.Errorf("duplicate ids: flat = %v, want [1 2 3]", flat)
	}

	rings = rollout.Split([]rollout.Host{{ID: 1}, {ID: 2}}, rollout.Policy{Canary: 5})
	if len(rings) != 1 || len(rings[0]) != 2 {
		t.Errorf("canary larger than plan: rings = %v, want one ring of 2", rings)
	}

	// Canary host names apply only to their own group.
	pol := rollout.Policy{Groups: map[string]rollout.GroupPolicy{"pay": {CanaryHosts: []string{"x"}}}}
	rings = rollout.Split([]rollout.Host{{ID: 1, Name: "a", Group: "web"}, {ID: 2, Name: "x", Group: "web"}}, pol)
	if rings[0][0] != 1 {
		t.Errorf("canary name from another group used: rings = %v", rings)
	}
}

func TestJoinRing(t *testing.T) {
	if got := rollout.JoinRing(nil); got != 0 {
		t.Errorf("JoinRing(nil) = %d, want 0", got)
	}
	notStarted := []rollout.Host{
		{ID: 1, Ring: 0, State: "done"},
		{ID: 2, Ring: 1, State: "running"},
		{ID: 3, Ring: 2, State: "pending"},
	}
	if got := rollout.JoinRing(notStarted); got != 2 {
		t.Errorf("JoinRing = %d, want 2 (last ring not started)", got)
	}
	started := []rollout.Host{
		{ID: 1, Ring: 0, State: "done"},
		{ID: 2, Ring: 1, State: "sent"},
	}
	if got := rollout.JoinRing(started); got != 2 {
		t.Errorf("JoinRing = %d, want 2 (new ring after the started last ring)", got)
	}
}

func TestNextHoldRecordedOnlyOnce(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	hosts := []rollout.Host{
		{ID: 1, Ring: 0, State: "rolled-back", HoldRecorded: true},
		{ID: 2, Ring: 1, State: "pending"},
	}
	// Already halted, hold already recorded (and maybe cleared by an officer
	// since): no new hold, nothing sent, state unchanged.
	d := rollout.Next(rollout.Plan{Group: "pay", State: "halted"}, hosts, now, false, nil)
	if len(d.Hold) != 0 || len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("halted plan: %+v, want nothing", d)
	}
	// A running plan still halts on a host whose hold was recorded.
	d = rollout.Next(rollout.Plan{Group: "pay", State: "running"}, hosts, now, false, nil)
	if d.NextState != "halted" || len(d.Hold) != 0 || len(d.Send) != 0 {
		t.Errorf("running plan: %+v, want halted without a second hold", d)
	}
	// A host failing later in an already halted plan gets its own hold.
	hosts = append(hosts, rollout.Host{ID: 3, Ring: 0, State: "failed"})
	d = rollout.Next(rollout.Plan{Group: "pay", State: "halted"}, hosts, now, false, nil)
	if !slices.Equal(d.Hold, []rollout.HostID{3}) || d.NextState != "" {
		t.Errorf("late failure: %+v, want Hold=[3]", d)
	}
}

func TestNextPausedAndStoppedCancelUnsent(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	hosts := []rollout.Host{
		{ID: 1, Ring: 0, State: "done"},
		{ID: 2, Ring: 1, State: "sent"},
		{ID: 3, Ring: 1, State: "running"},
		{ID: 4, Ring: 1, State: "pending"},
	}
	for _, st := range []string{"paused", "stopped", "halted"} {
		d := rollout.Next(rollout.Plan{Group: "pay", State: st}, hosts, now, false, nil)
		if len(d.Send) != 0 || d.NextState != "" || !slices.Equal(d.Cancel, []rollout.HostID{2}) {
			t.Errorf("%s: %+v, want Cancel=[2] only", st, d)
		}
	}
	// Resumed (running again): the pending host is sent.
	resumed := []rollout.Host{{ID: 1, Ring: 0, State: "done"}, {ID: 3, Ring: 1, State: "running"}, {ID: 2, Ring: 1, State: "pending"}, {ID: 4, Ring: 1, State: "pending"}}
	d := rollout.Next(rollout.Plan{Group: "pay", State: "running"}, resumed, now, false, nil)
	if !slices.Equal(d.Send, []rollout.HostID{2, 4}) {
		t.Errorf("resumed: Send = %v, want [2 4]", d.Send)
	}
}

func TestNextMoreCases(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)

	// An unknown host state blocks the next ring (fail safe).
	d := rollout.Next(rollout.Plan{Group: "g", State: "running"},
		[]rollout.Host{{ID: 1, Ring: 0, State: "weird"}, {ID: 2, Ring: 1, State: "pending"}}, now, false, nil)
	if len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("unknown host state: %+v, want nothing", d)
	}

	// needs-approval plan whose hosts no longer need the upgrade expires.
	d = rollout.Next(rollout.Plan{Group: "g", State: "needs-approval"},
		[]rollout.Host{{ID: 1, State: "pending", NoLongerNeeded: true}}, now, false, nil)
	if d.NextState != "expired" || !slices.Equal(d.Skip, []rollout.HostID{1}) {
		t.Errorf("needs-approval re-match: %+v, want expired with Skip=[1]", d)
	}

	// An approved plan with no hosts at all expires; a running one is done.
	if d = rollout.Next(rollout.Plan{Group: "g", State: "approved"}, nil, now, false, nil); d.NextState != "expired" {
		t.Errorf("approved without hosts: %+v", d)
	}
	if d = rollout.Next(rollout.Plan{Group: "g", State: "running"}, nil, now, false, nil); d.NextState != "done" {
		t.Errorf("running without hosts: %+v", d)
	}

	// A host that joined the last ring (re-match) is sent with that ring.
	d = rollout.Next(rollout.Plan{Group: "g", State: "running"},
		[]rollout.Host{{ID: 1, Ring: 0, State: "done"}, {ID: 2, Ring: 1, State: "running"}, {ID: 9, Ring: 1, State: "pending"}}, now, false, nil)
	if !slices.Equal(d.Send, []rollout.HostID{9}) {
		t.Errorf("joined host: Send = %v, want [9]", d.Send)
	}

	// A sent job past not_after is lost even during an emergency stop, and
	// the emergency stop still sends nothing.
	d = rollout.Next(rollout.Plan{Group: "g", State: "running"},
		[]rollout.Host{{ID: 1, Ring: 0, State: "sent", NotAfter: now}}, now, true, nil)
	if !slices.Equal(d.Lost, []rollout.HostID{1}) || d.NextState != "halted" || len(d.Cancel) != 0 || len(d.Send) != 0 {
		t.Errorf("lost during emergency: %+v", d)
	}

	// Paused unstarted plan is superseded; a halted one is not.
	if d = rollout.Next(rollout.Plan{Group: "g", State: "paused", SupersededBy: "2"}, []rollout.Host{{ID: 1, State: "pending"}}, now, false, nil); d.NextState != "superseded" {
		t.Errorf("paused unstarted supersede: %+v", d)
	}
	if d = rollout.Next(rollout.Plan{Group: "g", State: "approved", SupersededBy: "2"}, []rollout.Host{{ID: 1, State: "sent"}}, now, false, nil); d.NextState == "superseded" {
		t.Errorf("approved plan with a sent host must not be superseded: %+v", d)
	}

	// max_parallel already exceeded (e.g. lowered while jobs run): send nothing.
	pol := rollout.Policy{Groups: map[string]rollout.GroupPolicy{"g": {MaxParallel: 1}}}
	d = rollout.Next(rollout.Plan{Group: "g", State: "running", Policy: pol},
		[]rollout.Host{{ID: 1, Ring: 0, State: "running"}, {ID: 2, Ring: 0, State: "running"}, {ID: 3, Ring: 0, State: "pending"}}, now, false, nil)
	if len(d.Send) != 0 {
		t.Errorf("over max_parallel: Send = %v", d.Send)
	}
}
