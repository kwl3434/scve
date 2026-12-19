package rollout_test

// Unit tests for internal/rollout (review-input/m3-patch.md, M3b).
//
// Expected package contract (simplest signatures matching the M3b Go layout):
//
//   package rollout
//
//   // Import _ "time/tzdata" in package rollout so IANA zones (e.g. "Asia/Seoul",
//   // "America/New_York") work on Windows as well as Linux.
//
//   type HostID int64
//
//   type Window struct {
//       Days  []string `json:"days"`  // mon, tue, wed, thu, fri, sat, sun
//       Start string   `json:"start"` // "HH:MM" 24-hour, inclusive
//       End   string   `json:"end"`   // "HH:MM" 24-hour, exclusive; End < Start crosses midnight
//       TZ    string   `json:"tz"`    // IANA time zone name
//   }
//
//   type GroupPolicy struct {
//       Window      *Window           `json:"window,omitempty"`
//       MaxParallel int               `json:"max_parallel,omitempty"` // 0 = unlimited
//       CanaryHosts []string          `json:"canary_hosts,omitempty"`
//       ByPriority  map[string]string `json:"by_priority,omitempty"`
//       Checks      []patch.Check     `json:"checks,omitempty"`
//   }
//
//   type Policy struct {
//       ByPriority map[string]string      `json:"by_priority,omitempty"`
//       Canary     int                    `json:"canary,omitempty"`
//       Soak       string                 `json:"soak,omitempty"`
//       Rings      []int                  `json:"rings,omitempty"`
//       External   bool                   `json:"external,omitempty"`
//       Checks     []patch.Check          `json:"checks,omitempty"`
//       Groups     map[string]GroupPolicy `json:"groups,omitempty"`
//   }
//
//   func ParsePolicy(data []byte) (Policy, error)
//   func (p Policy) Validate() error
//
//   type Host struct {
//       ID             HostID
//       Name           string    // hostname, matched against GroupPolicy.CanaryHosts
//       Group          string    // group name (for Split canary lookup)
//       Urgent         int       // open urgent findings count (for Split ordering)
//       Ring           int       // ring index assigned by Split (for Next)
//       State          string    // pending, sent, running, done, rolled-back, failed, refused, lost, skipped
//       NotAfter       time.Time // non-zero for open sent/running jobs; now >= NotAfter -> lost
//       NoLongerNeeded bool      // set after re-match when a pending host no longer needs the upgrade
//   }
//
//   type Plan struct {
//       Group        string
//       State        string    // needs-approval, approved, running, done, rejected, paused, halted, stopped, superseded, expired
//       StartAfter   time.Time // zero = no delayed start
//       SupersededBy string    // non-empty when a newer target version is offered for the same package and group
//       Policy       Policy
//   }
//
//   type Decision struct {
//       Send      []HostID // hosts to send jobs to this tick
//       Cancel    []HostID // hosts whose unsent ("sent") jobs must be cancelled
//       Hold      []HostID // failed/rolled-back/refused/lost hosts requiring a (host, package) hold
//       Lost      []HostID // open hosts whose NotAfter <= now (timed out to "lost")
//       Skip      []HostID // pending hosts marked NoLongerNeeded -> skipped
//       NextState string   // new plan state if changed ("running", "done", "halted", "expired", "superseded"), or ""
//   }
//
//   func Split(hosts []Host, policy Policy) [][]HostID
//   func InWindow(window *Window, now time.Time) bool
//   func Next(plan Plan, hosts []Host, now time.Time, emergency bool, openJobsPerGroup map[string]int) Decision
//
// Contract notes:
// - ParsePolicy applies spec defaults: ByPriority{"urgent":"approval","high":"approval","normal":"off"},
//   Canary=1, Rings=[10, 50, 100], External=false, while preserving explicit partial overrides
//   (group ByPriority keeps only the keys overridden for that group).
// - ParsePolicy/Validate reject: malformed JSON, unknown fields, trailing data, command checks
//   (top-level or per-group), unknown check kinds, invalid by_priority keys/values, unknown tz,
//   invalid window days/times, unparseable or negative soak, negative canary/max_parallel,
//   and out-of-range ring percentages (<= 0 or > 100).
// - Split uses literal ring sizing: ring 0 = min(canary, remaining), each subsequent ring =
//   min(max(1, ceil(pct * N / 100)), remaining), last ring = all remaining; never emits empty rings.
//   Ordering: group canary_hosts first, then fewest Urgent, then ascending numeric HostID.
//   Does not mutate the input slice.
// - InWindow: nil window returns true. Window day refers to the day the window starts
//   (e.g. mon..thu 22:00-05:00 includes Fri 04:59 because the window started Thu, and excludes
//   Mon 02:00 because it would have started Sun). Start is inclusive, End is exclusive.
//   Result depends only on the instant and window.TZ, never on now.Location() or local TZ.
// - Next:
//   * openJobsPerGroup maps group name -> count of distinct hosts currently having an open
//     ("sent"/"running") job across all plans (including this plan). Next computes
//     used = max(openJobsPerGroup[plan.Group], planOpenHosts) so a host open in two plans
//     is never double-counted, and single-plan calls with nil openJobsPerGroup still respect max_parallel.
//   * Supersede applies only to unstarted plans ("needs-approval" or "approved" with no started host);
//     a "running" plan is never superseded.
//   * Pending hosts with NoLongerNeeded are placed in Decision.Skip and treated as "skipped" for
//     ring advancement and completion (running -> "done", approved -> "expired").
//   * Any host in "rolled-back", "failed", "refused", "lost", or open ("sent"/"running") with
//     !NotAfter.IsZero() && !now.Before(NotAfter) halts the plan: NextState="halted", Send=nil,
//     Hold contains the failed/lost host(s), Lost contains newly expired host(s), and Cancel
//     contains remaining non-expired "sent" hosts (never "running" hosts).
//   * When emergency is true: Send is nil, and open "sent" hosts are listed in Cancel
//     ("running" hosts are untouched). NextState remains "" (unless a host failure halted the plan).

import (
	"slices"
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/rollout"
)

const specPolicyJSON = `{
  "by_priority": {"urgent": "approval", "high": "approval", "normal": "off"},
  "canary": 1,
  "soak": "15m",
  "rings": [10, 50, 100],
  "external": false,
  "groups": {
    "pay": {
      "window": {"days": ["mon","tue","wed","thu"], "start": "22:00", "end": "05:00", "tz": "Asia/Seoul"},
      "max_parallel": 5,
      "canary_hosts": ["pay-web-02"],
      "by_priority": {"urgent": "auto"}
    }
  }
}`

func mustParsePolicy(t *testing.T, raw string) rollout.Policy {
	t.Helper()
	p, err := rollout.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy failed unexpectedly: %v\ninput: %s", err, raw)
	}
	return p
}

// ---------- Policy parse & validation ----------

func TestParsePolicySpecAndDefaults(t *testing.T) {
	p := mustParsePolicy(t, specPolicyJSON)
	if p.Canary != 1 {
		t.Errorf("Canary = %d, want 1", p.Canary)
	}
	if p.Soak != "15m" {
		t.Errorf("Soak = %q, want %q", p.Soak, "15m")
	}
	if !slices.Equal(p.Rings, []int{10, 50, 100}) {
		t.Errorf("Rings = %v, want [10 50 100]", p.Rings)
	}
	if p.External {
		t.Error("External = true, want false")
	}
	if p.ByPriority["urgent"] != "approval" || p.ByPriority["high"] != "approval" || p.ByPriority["normal"] != "off" {
		t.Errorf("ByPriority = %v, want urgent:approval high:approval normal:off", p.ByPriority)
	}
	pay, ok := p.Groups["pay"]
	if !ok {
		t.Fatal("missing group pay")
	}
	if pay.MaxParallel != 5 {
		t.Errorf("pay.MaxParallel = %d, want 5", pay.MaxParallel)
	}
	if !slices.Equal(pay.CanaryHosts, []string{"pay-web-02"}) {
		t.Errorf("pay.CanaryHosts = %v, want [pay-web-02]", pay.CanaryHosts)
	}
	if pay.ByPriority["urgent"] != "auto" {
		t.Errorf("pay.ByPriority[urgent] = %q, want auto", pay.ByPriority["urgent"])
	}
	if _, overridden := pay.ByPriority["high"]; overridden {
		t.Errorf("pay.ByPriority should not overwrite unmentioned priority high: %v", pay.ByPriority)
	}
	if pay.Window == nil || pay.Window.TZ != "Asia/Seoul" || pay.Window.Start != "22:00" || pay.Window.End != "05:00" {
		t.Errorf("pay.Window = %+v", pay.Window)
	}

	// Empty policy object receives safe defaults (nothing automatic).
	def := mustParsePolicy(t, `{}`)
	if def.Canary != 1 {
		t.Errorf("default Canary = %d, want 1", def.Canary)
	}
	if !slices.Equal(def.Rings, []int{10, 50, 100}) {
		t.Errorf("default Rings = %v, want [10 50 100]", def.Rings)
	}
	if def.External {
		t.Error("default External = true, want false")
	}
	if def.ByPriority["urgent"] != "approval" || def.ByPriority["high"] != "approval" || def.ByPriority["normal"] != "off" {
		t.Errorf("default ByPriority = %v, want urgent:approval high:approval normal:off", def.ByPriority)
	}

	// Partial group override keeps global high=approval and normal=off intact.
	partial := mustParsePolicy(t, `{"groups":{"pay":{"by_priority":{"urgent":"auto"}}}}`)
	if partial.ByPriority["high"] != "approval" || partial.ByPriority["normal"] != "off" {
		t.Errorf("global defaults lost after partial group override: %v", partial.ByPriority)
	}
	if partial.Groups["pay"].ByPriority["urgent"] != "auto" {
		t.Errorf("group pay urgent = %q, want auto", partial.Groups["pay"].ByPriority["urgent"])
	}

	// Valid server checks at policy and group level are accepted.
	withChecks := `{
		"checks": [
			{"kind": "unit", "unit": "nginx.service"},
			{"kind": "port", "addr": "127.0.0.1:8080"},
			{"kind": "http", "url": "http://127.0.0.1/health"},
			{"kind": "error_rate", "url": "http://127.0.0.1/health", "max_pct": 5}
		],
		"groups": {
			"pay": {
				"checks": [{"kind": "http", "url": "http://127.0.0.1:8081/ready"}]
			}
		}
	}`
	if _, err := rollout.ParsePolicy([]byte(withChecks)); err != nil {
		t.Fatalf("ParsePolicy rejected valid server checks: %v", err)
	}
}

func TestParsePolicyRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "malformed json",
			raw:  `{"canary":`,
		},
		{
			name: "empty input",
			raw:  ``,
		},
		{
			name: "trailing data",
			raw:  `{} {}`,
		},
		{
			name: "unknown field",
			raw:  `{"unknown_key": 1}`,
		},
		{
			name: "top-level command check",
			raw:  `{"checks":[{"kind":"command","argv":["sh","-c","id"]}]}`,
		},
		{
			name: "group-level command check",
			raw:  `{"groups":{"pay":{"checks":[{"kind":"command","argv":["sh"]}]}}}`,
		},
		{
			name: "unknown check kind",
			raw:  `{"checks":[{"kind":"exec"}]}`,
		},
		{
			name: "invalid by_priority value yes",
			raw:  `{"by_priority":{"urgent":"yes"}}`,
		},
		{
			name: "invalid group by_priority value yes",
			raw:  `{"groups":{"pay":{"by_priority":{"urgent":"yes"}}}}`,
		},
		{
			name: "unknown by_priority key",
			raw:  `{"by_priority":{"critical":"auto"}}`,
		},
		{
			name: "unknown timezone",
			raw:  `{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"05:00","tz":"Mars/Olympus"}}}}`,
		},
		{
			name: "invalid weekday in window",
			raw:  `{"groups":{"pay":{"window":{"days":["funday"],"start":"22:00","end":"05:00","tz":"UTC"}}}}`,
		},
		{
			name: "empty days in window",
			raw:  `{"groups":{"pay":{"window":{"days":[],"start":"22:00","end":"05:00","tz":"UTC"}}}}`,
		},
		{
			name: "invalid start time in window",
			raw:  `{"groups":{"pay":{"window":{"days":["mon"],"start":"25:00","end":"05:00","tz":"UTC"}}}}`,
		},
		{
			name: "invalid end time in window",
			raw:  `{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"bad","tz":"UTC"}}}}`,
		},
		{
			name: "unparseable soak",
			raw:  `{"soak":"forever"}`,
		},
		{
			name: "negative soak",
			raw:  `{"soak":"-5m"}`,
		},
		{
			name: "negative canary",
			raw:  `{"canary":-1}`,
		},
		{
			name: "negative max_parallel",
			raw:  `{"groups":{"pay":{"max_parallel":-2}}}`,
		},
		{
			name: "ring percentage zero",
			raw:  `{"rings":[0,50,100]}`,
		},
		{
			name: "ring percentage above 100",
			raw:  `{"rings":[10,150]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rollout.ParsePolicy([]byte(tc.raw)); err == nil {
				t.Fatalf("ParsePolicy accepted %s", tc.name)
			}
		})
	}

	// Direct Validate() call must also reject command checks and bad tz.
	badStruct := rollout.Policy{
		Checks: []patch.Check{{Kind: "command", Argv: []string{"/bin/true"}}},
	}
	if err := badStruct.Validate(); err == nil {
		t.Fatal("Policy.Validate accepted command check")
	}
}

// ---------- Split (ring sizes and canary ordering) ----------

func TestSplitRingSizes(t *testing.T) {
	pol := rollout.Policy{Canary: 1, Rings: []int{10, 50, 100}}

	cases := []struct {
		n         int
		wantSizes []int
	}{
		{0, nil},
		{1, []int{1}},
		{2, []int{1, 1}},
		{3, []int{1, 1, 1}},
		{10, []int{1, 1, 5, 3}},
		{101, []int{1, 11, 51, 38}},
	}

	for _, tc := range cases {
		hosts := make([]rollout.Host, tc.n)
		for i := range hosts {
			hosts[i] = rollout.Host{ID: rollout.HostID(i + 1)}
		}

		rings := rollout.Split(hosts, pol)

		var gotSizes []int
		seen := make(map[rollout.HostID]bool, tc.n)
		for idx, r := range rings {
			if len(r) == 0 {
				t.Fatalf("N=%d: ring %d is empty (rings=%v)", tc.n, idx, rings)
			}
			gotSizes = append(gotSizes, len(r))
			for _, id := range r {
				if seen[id] {
					t.Fatalf("N=%d: duplicate host id %d across rings", tc.n, id)
				}
				seen[id] = true
			}
		}

		if !slices.Equal(gotSizes, tc.wantSizes) {
			t.Errorf("N=%d: ring sizes = %v, want %v", tc.n, gotSizes, tc.wantSizes)
		}
		if len(seen) != tc.n {
			t.Errorf("N=%d: covered %d distinct hosts, want %d", tc.n, len(seen), tc.n)
		}
	}
}

func TestSplitCanaryOrdering(t *testing.T) {
	pol := mustParsePolicy(t, specPolicyJSON)

	// Exact case from risks #2: pay-web-02 (id 7, urgent 5) must beat
	// id 9 (urgent 0), id 10 (urgent 0), id 3 (urgent 2); numeric tie-break puts 9 before 10.
	input := []rollout.Host{
		{ID: 10, Name: "pay-web-10", Group: "pay", Urgent: 0},
		{ID: 3, Name: "pay-web-03", Group: "pay", Urgent: 2},
		{ID: 9, Name: "pay-web-09", Group: "pay", Urgent: 0},
		{ID: 7, Name: "pay-web-02", Group: "pay", Urgent: 5},
	}
	inputCopy := slices.Clone(input)

	rings := rollout.Split(input, pol)

	// Input slice must not be mutated.
	if !slices.Equal(input, inputCopy) {
		t.Errorf("Split mutated input slice: got %+v, want %+v", input, inputCopy)
	}

	if len(rings) == 0 || !slices.Equal(rings[0], []rollout.HostID{7}) {
		t.Fatalf("ring 0 = %v, want [7]", rings)
	}
	var flat []rollout.HostID
	for _, r := range rings {
		flat = append(flat, r...)
	}
	wantOrder := []rollout.HostID{7, 9, 10, 3}
	if !slices.Equal(flat, wantOrder) {
		t.Errorf("flattened host order = %v, want %v", flat, wantOrder)
	}
}

func TestSplitTwoMarkedCanariesWithCanaryOne(t *testing.T) {
	pol := rollout.Policy{
		Canary: 1,
		Rings:  []int{10, 50, 100},
		Groups: map[string]rollout.GroupPolicy{
			"pay": {CanaryHosts: []string{"pay-web-02", "pay-web-05"}},
		},
	}
	hosts := []rollout.Host{
		{ID: 7, Name: "pay-web-02", Group: "pay", Urgent: 5},
		{ID: 12, Name: "pay-web-05", Group: "pay", Urgent: 1},
		{ID: 2, Name: "pay-web-01", Group: "pay", Urgent: 0},
	}

	rings := rollout.Split(hosts, pol)
	// Both 12 and 7 are marked canary; 12 has fewer urgent findings so it goes first.
	// With canary=1, only 12 goes into ring 0; 7 goes into ring 1; 2 goes into ring 2.
	if len(rings) != 3 {
		t.Fatalf("len(rings) = %d (%v), want 3", len(rings), rings)
	}
	if !slices.Equal(rings[0], []rollout.HostID{12}) {
		t.Errorf("ring 0 = %v, want [12]", rings[0])
	}
	if !slices.Equal(rings[1], []rollout.HostID{7}) {
		t.Errorf("ring 1 = %v, want [7]", rings[1])
	}
	if !slices.Equal(rings[2], []rollout.HostID{2}) {
		t.Errorf("ring 2 = %v, want [2]", rings[2])
	}
}

func TestSplitNumericIDOrder(t *testing.T) {
	pol := rollout.Policy{Canary: 1, Rings: []int{10, 50, 100}}
	hosts := []rollout.Host{
		{ID: 100}, {ID: 20}, {ID: 9}, {ID: 10}, {ID: 2}, {ID: 1},
	}
	rings := rollout.Split(hosts, pol)
	var flat []rollout.HostID
	for _, r := range rings {
		flat = append(flat, r...)
	}
	want := []rollout.HostID{1, 2, 9, 10, 20, 100}
	if !slices.Equal(flat, want) {
		t.Errorf("numeric tie-break order = %v, want %v", flat, want)
	}
}

// ---------- InWindow (midnight crossing and time zones) ----------

func TestInWindow(t *testing.T) {
	if !rollout.InWindow(nil, time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)) {
		t.Error("InWindow(nil, now) = false, want true")
	}

	// Cross-midnight window in Asia/Seoul (UTC+9).
	// Calendar check: 2026-12-13=Sun, 14=Mon, 15=Tue, 16=Wed, 17=Thu, 18=Fri.
	seoulWin := &rollout.Window{
		Days:  []string{"mon", "tue", "wed", "thu"},
		Start: "22:00",
		End:   "05:00",
		TZ:    "Asia/Seoul",
	}

	seoulCases := []struct {
		name string
		now  string
		want bool
	}{
		{"Thu 22:00 KST (exact start, inclusive)", "2026-12-17T13:00:00Z", true},
		{"Thu 22:30 KST", "2026-12-17T13:30:00Z", true},
		{"Fri 04:59 KST (window started Thu)", "2026-12-17T19:59:00Z", true},
		{"Fri 05:00 KST (exact end, exclusive)", "2026-12-17T20:00:00Z", false},
		{"Fri 23:00 KST (Fri not listed)", "2026-12-18T14:00:00Z", false},
		{"Mon 02:00 KST (would have started Sun)", "2026-12-13T17:00:00Z", false},
		{"Tue 02:00 KST (window started Mon)", "2026-12-14T17:00:00Z", true},
		{"Mon 21:59:59 KST (1s before start)", "2026-12-14T12:59:59Z", false},
	}

	for _, tc := range seoulCases {
		t.Run(tc.name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatalf("bad test time %q: %v", tc.now, err)
			}
			if got := rollout.InWindow(seoulWin, now); got != tc.want {
				t.Errorf("InWindow(seoul, %s) = %v, want %v", tc.now, got, tc.want)
			}
			// Must not depend on now.Location() (simulating different server TZ).
			otherLoc := time.FixedZone("OTHER", -7*3600)
			if got := rollout.InWindow(seoulWin, now.In(otherLoc)); got != tc.want {
				t.Errorf("InWindow(seoul, %s in -0700) = %v, want %v", tc.now, got, tc.want)
			}
		})
	}

	// Same-day window in America/New_York (EST = UTC-5 in December).
	nyWin := &rollout.Window{
		Days:  []string{"mon", "wed"},
		Start: "09:00",
		End:   "17:00",
		TZ:    "America/New_York",
	}
	nyCases := []struct {
		name string
		now  string
		want bool
	}{
		{"Mon 08:59:59 EST", "2026-12-14T13:59:59Z", false},
		{"Mon 09:00:00 EST", "2026-12-14T14:00:00Z", true},
		{"Mon 16:59:59 EST", "2026-12-14T21:59:59Z", true},
		{"Mon 17:00:00 EST", "2026-12-14T22:00:00Z", false},
		{"Tue 10:00:00 EST", "2026-12-15T15:00:00Z", false},
		{"Wed 10:00:00 EST", "2026-12-16T15:00:00Z", true},
	}
	for _, tc := range nyCases {
		t.Run("NY "+tc.name, func(t *testing.T) {
			now, _ := time.Parse(time.RFC3339, tc.now)
			if got := rollout.InWindow(nyWin, now); got != tc.want {
				t.Errorf("InWindow(ny, %s) = %v, want %v", tc.now, got, tc.want)
			}
		})
	}

	// Sunday -> Monday wrap-around across midnight.
	sunWin := &rollout.Window{
		Days:  []string{"sun"},
		Start: "23:00",
		End:   "02:00",
		TZ:    "UTC",
	}
	if !rollout.InWindow(sunWin, time.Date(2026, 12, 14, 1, 30, 0, 0, time.UTC)) {
		t.Error("Mon 01:30 UTC should be in Sunday 23:00-02:00 window")
	}
	if rollout.InWindow(sunWin, time.Date(2026, 12, 13, 1, 30, 0, 0, time.UTC)) {
		t.Error("Sun 01:30 UTC should NOT be in Sunday 23:00-02:00 window (would have started Sat)")
	}

	// Unknown TZ must return false without panicking.
	badTZ := &rollout.Window{Days: []string{"mon"}, Start: "00:00", End: "23:59", TZ: "Mars/Olympus"}
	if rollout.InWindow(badTZ, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)) {
		t.Error("InWindow with unknown TZ returned true, want false")
	}
}

// ---------- Next (rings, max_parallel, halt, emergency, supersede, skip) ----------

func TestNextRingProgressionAndCompletion(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC) // Thu 22:30 KST (in window)
	pol := mustParsePolicy(t, specPolicyJSON)

	// Step 1: approved plan starts ring 0 (canary) and transitions to running.
	d := rollout.Next(
		rollout.Plan{Group: "pay", State: "approved", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "pending"},
			{ID: 2, Ring: 1, State: "pending"},
			{ID: 3, Ring: 1, State: "pending"},
			{ID: 4, Ring: 2, State: "pending"},
		},
		now, false, nil,
	)
	if !slices.Equal(d.Send, []rollout.HostID{1}) {
		t.Errorf("step 1 Send = %v, want [1]", d.Send)
	}
	if d.NextState != "running" {
		t.Errorf("step 1 NextState = %q, want running", d.NextState)
	}

	// Step 2: while ring 0 is running, ring 1 must not start.
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "running", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "running"},
			{ID: 2, Ring: 1, State: "pending"},
			{ID: 3, Ring: 1, State: "pending"},
			{ID: 4, Ring: 2, State: "pending"},
		},
		now, false, map[string]int{"pay": 1},
	)
	if len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("step 2 = %+v, want no send and unchanged state", d)
	}

	// Step 3: ring 0 done -> ring 1 starts.
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "running", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "pending"},
			{ID: 3, Ring: 1, State: "pending"},
			{ID: 4, Ring: 2, State: "pending"},
		},
		now, false, nil,
	)
	if !slices.Equal(d.Send, []rollout.HostID{2, 3}) {
		t.Errorf("step 3 Send = %v, want [2 3]", d.Send)
	}
	if d.NextState != "" {
		t.Errorf("step 3 NextState = %q, want empty", d.NextState)
	}

	// Step 4: ring 1 partially done -> ring 2 waits.
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "running", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "done"},
			{ID: 3, Ring: 1, State: "running"},
			{ID: 4, Ring: 2, State: "pending"},
		},
		now, false, map[string]int{"pay": 1},
	)
	if len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("step 4 = %+v, want no send while ring 1 has running host", d)
	}

	// Step 5: all hosts done -> plan finishes.
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "running", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "done"},
			{ID: 3, Ring: 1, State: "done"},
			{ID: 4, Ring: 2, State: "done"},
		},
		now, false, nil,
	)
	if len(d.Send) != 0 || d.NextState != "done" {
		t.Errorf("step 5 = %+v, want Send=[] NextState=done", d)
	}
}

func TestNextMaxParallelAcrossPlans(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	pol := rollout.Policy{
		Groups: map[string]rollout.GroupPolicy{
			"pay": {MaxParallel: 5},
		},
	}

	// Risks #4: group pay has max_parallel=5; Plan A has h1,h2,h3 open (3);
	// Plan B's next ring has 4 pending hosts -> exactly 2 sent.
	t.Run("caps by open hosts across plans", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 10, Ring: 0, State: "done"},
				{ID: 11, Ring: 1, State: "pending"},
				{ID: 12, Ring: 1, State: "pending"},
				{ID: 13, Ring: 1, State: "pending"},
				{ID: 14, Ring: 1, State: "pending"},
			},
			now, false, map[string]int{"pay": 3},
		)
		if !slices.Equal(d.Send, []rollout.HostID{11, 12}) {
			t.Errorf("Send = %v, want [11 12] (2 slots left)", d.Send)
		}
	})

	// Risks #4: host h1 open in both Plan A and Plan B counts once (total distinct open = 3),
	// leaving 5 - 3 = 2 slots, not 1.
	t.Run("does not double-count host open in both plans", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 10, Ring: 0, State: "done"},
				{ID: 1, Ring: 1, State: "running"},
				{ID: 11, Ring: 1, State: "pending"},
				{ID: 12, Ring: 1, State: "pending"},
				{ID: 13, Ring: 1, State: "pending"},
				{ID: 14, Ring: 1, State: "pending"},
			},
			now, false, map[string]int{"pay": 3},
		)
		if !slices.Equal(d.Send, []rollout.HostID{11, 12}) {
			t.Errorf("Send = %v, want [11 12] (5 - 3 = 2 slots, not 1)", d.Send)
		}
	})

	// Hosts in other groups do not consume slots in group pay.
	t.Run("other group open hosts ignored", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 10, Ring: 0, State: "done"},
				{ID: 11, Ring: 1, State: "pending"},
				{ID: 12, Ring: 1, State: "pending"},
				{ID: 13, Ring: 1, State: "pending"},
				{ID: 14, Ring: 1, State: "pending"},
			},
			now, false, map[string]int{"search": 10},
		)
		if !slices.Equal(d.Send, []rollout.HostID{11, 12, 13, 14}) {
			t.Errorf("Send = %v, want all 4 hosts in group pay", d.Send)
		}
	})

	// At capacity -> sends nothing.
	t.Run("at capacity sends nothing", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 10, Ring: 0, State: "done"},
				{ID: 11, Ring: 1, State: "pending"},
			},
			now, false, map[string]int{"pay": 5},
		)
		if len(d.Send) != 0 {
			t.Errorf("Send = %v, want empty at max_parallel", d.Send)
		}
	})

	// With nil openJobsPerGroup, plan's own open hosts still count against max_parallel.
	t.Run("counts own open hosts when map is nil", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 1, State: "sent"},
				{ID: 2, Ring: 1, State: "running"},
				{ID: 3, Ring: 1, State: "running"},
				{ID: 4, Ring: 1, State: "pending"},
				{ID: 5, Ring: 1, State: "pending"},
				{ID: 6, Ring: 1, State: "pending"},
			},
			now, false, nil,
		)
		if !slices.Equal(d.Send, []rollout.HostID{4, 5}) {
			t.Errorf("Send = %v, want [4 5]", d.Send)
		}
	})
}

func TestNextHaltOnEveryFailureState(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	pol := mustParsePolicy(t, specPolicyJSON)

	// Risks #5: Ring 1 = [h2, h3, h4]; h2 ends in failure state, h3 is sent, h4 is running,
	// ring 2 has h5 pending. Must halt, cancel h3 only, hold h2 only, send nothing.
	failureStates := []string{"rolled-back", "failed", "refused", "lost"}
	for _, st := range failureStates {
		t.Run(st, func(t *testing.T) {
			d := rollout.Next(
				rollout.Plan{Group: "pay", State: "running", Policy: pol},
				[]rollout.Host{
					{ID: 1, Ring: 0, State: "done"},
					{ID: 2, Ring: 1, State: st},
					{ID: 3, Ring: 1, State: "sent"},
					{ID: 4, Ring: 1, State: "running"},
					{ID: 5, Ring: 2, State: "pending"},
				},
				now, false, map[string]int{"pay": 2},
			)
			if d.NextState != "halted" {
				t.Errorf("NextState = %q, want halted", d.NextState)
			}
			if len(d.Send) != 0 {
				t.Errorf("Send = %v, want empty on halt", d.Send)
			}
			if !slices.Equal(d.Cancel, []rollout.HostID{3}) {
				t.Errorf("Cancel = %v, want [3] (only sent, not running 4)", d.Cancel)
			}
			if !slices.Equal(d.Hold, []rollout.HostID{2}) {
				t.Errorf("Hold = %v, want [2] (only failed host)", d.Hold)
			}
		})
	}

	// Timeout-triggered lost: open host with now >= NotAfter becomes lost and halts.
	t.Run("expired open job becomes lost and halts", func(t *testing.T) {
		notAfter := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
		later := notAfter.Add(time.Hour)
		hosts := []rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "running", NotAfter: notAfter},
			{ID: 3, Ring: 1, State: "sent", NotAfter: later},
			{ID: 4, Ring: 1, State: "running", NotAfter: later},
			{ID: 5, Ring: 2, State: "pending"},
		}

		// 1s before NotAfter: still alive, no halt.
		before := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			hosts, notAfter.Add(-time.Second), false, map[string]int{"pay": 3},
		)
		if before.NextState != "" || len(before.Lost) != 0 || len(before.Hold) != 0 {
			t.Errorf("1s before NotAfter: got %+v, want no halt/lost", before)
		}

		// Exactly at NotAfter: h2 is lost, held; h3 cancelled; h4 untouched; plan halted.
		at := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			hosts, notAfter, false, map[string]int{"pay": 3},
		)
		if at.NextState != "halted" {
			t.Errorf("at NotAfter: NextState = %q, want halted", at.NextState)
		}
		if !slices.Equal(at.Lost, []rollout.HostID{2}) {
			t.Errorf("at NotAfter: Lost = %v, want [2]", at.Lost)
		}
		if !slices.Equal(at.Hold, []rollout.HostID{2}) {
			t.Errorf("at NotAfter: Hold = %v, want [2]", at.Hold)
		}
		if !slices.Equal(at.Cancel, []rollout.HostID{3}) {
			t.Errorf("at NotAfter: Cancel = %v, want [3]", at.Cancel)
		}
		if len(at.Send) != 0 {
			t.Errorf("at NotAfter: Send = %v, want empty", at.Send)
		}
	})
}

func TestNextEmergencyStopAndWindowAndStartAfter(t *testing.T) {
	inWin := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC) // Thu 22:30 KST
	outWin := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC) // Fri 23:00 KST
	pol := mustParsePolicy(t, specPolicyJSON)

	// Emergency stop on: sends nothing, cancels sent jobs, leaves running untouched.
	d := rollout.Next(
		rollout.Plan{Group: "pay", State: "running", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "sent"},
			{ID: 3, Ring: 1, State: "running"},
			{ID: 4, Ring: 1, State: "pending"},
		},
		inWin, true, map[string]int{"pay": 2},
	)
	if len(d.Send) != 0 {
		t.Errorf("emergency Send = %v, want empty", d.Send)
	}
	if !slices.Equal(d.Cancel, []rollout.HostID{2}) {
		t.Errorf("emergency Cancel = %v, want [2] (only sent, not running 3)", d.Cancel)
	}
	if d.NextState != "" {
		t.Errorf("emergency NextState = %q, want empty (plan resumes after stop cleared)", d.NextState)
	}

	// Emergency stop off, but outside window -> sends nothing.
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "approved", Policy: pol},
		[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
		outWin, false, nil,
	)
	if len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("outside window = %+v, want no send and unchanged state", d)
	}

	// Emergency stop off, inside window, but before StartAfter -> sends nothing.
	future := inWin.Add(time.Hour)
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "approved", StartAfter: future, Policy: pol},
		[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
		inWin, false, nil,
	)
	if len(d.Send) != 0 || d.NextState != "" {
		t.Errorf("before StartAfter = %+v, want no send", d)
	}

	// Exactly at StartAfter, inside window -> sends!
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "approved", StartAfter: inWin, Policy: pol},
		[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
		inWin, false, nil,
	)
	if !slices.Equal(d.Send, []rollout.HostID{1}) || d.NextState != "running" {
		t.Errorf("at StartAfter = %+v, want Send=[1] NextState=running", d)
	}

	// Non-runnable plan states never send anything.
	for _, st := range []string{"needs-approval", "paused", "halted", "stopped", "rejected", "done", "superseded", "expired"} {
		d = rollout.Next(
			rollout.Plan{Group: "pay", State: st, Policy: pol},
			[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
			inWin, false, nil,
		)
		if len(d.Send) != 0 || d.NextState != "" {
			t.Errorf("state %q: got %+v, want no send and unchanged state", st, d)
		}
	}
}

func TestNextSupersede(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	pol := mustParsePolicy(t, specPolicyJSON)

	// Unstarted needs-approval plan -> superseded.
	d := rollout.Next(
		rollout.Plan{Group: "pay", State: "needs-approval", SupersededBy: "3.0.2-0ubuntu1.17", Policy: pol},
		[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
		now, false, nil,
	)
	if d.NextState != "superseded" || len(d.Send) != 0 {
		t.Errorf("needs-approval supersede = %+v, want NextState=superseded Send=[]", d)
	}

	// Unstarted approved plan with future start_after -> superseded.
	d = rollout.Next(
		rollout.Plan{
			Group:        "pay",
			State:        "approved",
			StartAfter:   now.Add(time.Hour),
			SupersededBy: "3.0.2-0ubuntu1.17",
			Policy:       pol,
		},
		[]rollout.Host{{ID: 1, Ring: 0, State: "pending"}},
		now, false, nil,
	)
	if d.NextState != "superseded" || len(d.Send) != 0 {
		t.Errorf("approved (future start_after) supersede = %+v, want NextState=superseded Send=[]", d)
	}

	// Running plan is NOT superseded ("supersedes an unstarted plan").
	d = rollout.Next(
		rollout.Plan{Group: "pay", State: "running", SupersededBy: "3.0.2-0ubuntu1.17", Policy: pol},
		[]rollout.Host{
			{ID: 1, Ring: 0, State: "done"},
			{ID: 2, Ring: 1, State: "pending"},
		},
		now, false, nil,
	)
	if d.NextState == "superseded" {
		t.Fatalf("running plan must not be superseded: %+v", d)
	}
	if !slices.Equal(d.Send, []rollout.HostID{2}) {
		t.Errorf("running plan Send = %v, want [2]", d.Send)
	}
}

func TestNextSkipOnRematch(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC)
	pol := mustParsePolicy(t, specPolicyJSON)

	// Already skipped host in ring 0 counts as finished -> ring 1 starts.
	t.Run("skipped ring 0 advances to ring 1", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 0, State: "skipped"},
				{ID: 2, Ring: 1, State: "pending"},
			},
			now, false, nil,
		)
		if !slices.Equal(d.Send, []rollout.HostID{2}) {
			t.Errorf("Send = %v, want [2]", d.Send)
		}
	})

	// Pending host marked NoLongerNeeded on re-match becomes skipped and unlocks next ring.
	t.Run("pending NoLongerNeeded skipped and advances ring", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 0, State: "pending", NoLongerNeeded: true},
				{ID: 2, Ring: 1, State: "pending"},
			},
			now, false, nil,
		)
		if !slices.Equal(d.Skip, []rollout.HostID{1}) {
			t.Errorf("Skip = %v, want [1]", d.Skip)
		}
		if !slices.Equal(d.Send, []rollout.HostID{2}) {
			t.Errorf("Send = %v, want [2]", d.Send)
		}
	})

	// Running plan where remaining hosts no longer need upgrade -> done.
	t.Run("running plan with all done or skipped becomes done", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 0, State: "done"},
				{ID: 2, Ring: 1, State: "pending", NoLongerNeeded: true},
			},
			now, false, nil,
		)
		if !slices.Equal(d.Skip, []rollout.HostID{2}) {
			t.Errorf("Skip = %v, want [2]", d.Skip)
		}
		if len(d.Send) != 0 || d.NextState != "done" {
			t.Errorf("got %+v, want Send=[] NextState=done", d)
		}
	})

	// Approved plan that never started where all hosts no longer need upgrade -> expired.
	t.Run("unstarted approved plan with all skipped becomes expired", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "approved", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 0, State: "pending", NoLongerNeeded: true},
				{ID: 2, Ring: 1, State: "skipped"},
			},
			now, false, nil,
		)
		if !slices.Equal(d.Skip, []rollout.HostID{1}) {
			t.Errorf("Skip = %v, want [1]", d.Skip)
		}
		if len(d.Send) != 0 || d.NextState != "expired" {
			t.Errorf("got %+v, want Send=[] NextState=expired", d)
		}
	})

	// A host that is already running is never skipped on re-match.
	t.Run("running host is not skipped", func(t *testing.T) {
		d := rollout.Next(
			rollout.Plan{Group: "pay", State: "running", Policy: pol},
			[]rollout.Host{
				{ID: 1, Ring: 0, State: "running", NoLongerNeeded: true},
				{ID: 2, Ring: 1, State: "pending"},
			},
			now, false, map[string]int{"pay": 1},
		)
		if len(d.Skip) != 0 || len(d.Send) != 0 || d.NextState != "" {
			t.Errorf("got %+v, want running host untouched", d)
		}
	})
}
