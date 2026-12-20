// Package rollout is the pure decision logic of scve M3b server rollouts
// (review-input/m3-patch.md, "M3b — Server rollouts"): the patch policy,
// splitting a plan's hosts into rings, maintenance windows and the decision
// of one rollout tick. It does no I/O; the server stores the results.
package rollout

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // IANA zones also on hosts without a zoneinfo database (Windows)

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

// Priorities and policy modes.
const (
	ModeAuto     = "auto"
	ModeApproval = "approval"
	ModeOff      = "off"
)

// Plan states.
const (
	PlanNeedsApproval = "needs-approval"
	PlanApproved      = "approved"
	PlanRunning       = "running"
	PlanDone          = "done"
	PlanRejected      = "rejected"
	PlanPaused        = "paused"
	PlanHalted        = "halted"
	PlanStopped       = "stopped"
	PlanSuperseded    = "superseded"
	PlanExpired       = "expired"
)

// Host states inside a plan.
const (
	HostPending    = "pending"
	HostSent       = "sent"
	HostRunning    = "running"
	HostDone       = "done"
	HostRolledBack = "rolled-back"
	HostFailed     = "failed"
	HostRefused    = "refused"
	HostLost       = "lost"
	HostSkipped    = "skipped"
)

// MaxSoak keeps soak + 1 h within the 24 h job lifetime; a longer soak would
// make every job end "lost".
const MaxSoak = jobsig.MaxLifetime - jobsig.Grace

var (
	defaultByPriority = map[string]string{"urgent": ModeApproval, "high": ModeApproval, "normal": ModeOff}
	defaultRings      = []int{10, 50, 100}
)

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// HostID is the server's numeric host id.
type HostID int64

// Window is a weekly maintenance window. Days name the day the window
// starts; Start is inclusive, End exclusive; End <= Start crosses midnight
// (End == Start is a 24 h window).
type Window struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
	TZ    string   `json:"tz"`
}

// GroupPolicy holds the settings of one host group.
type GroupPolicy struct {
	Window      *Window           `json:"window,omitempty"`
	MaxParallel int               `json:"max_parallel,omitempty"` // 0 = unlimited
	CanaryHosts []string          `json:"canary_hosts,omitempty"`
	ByPriority  map[string]string `json:"by_priority,omitempty"` // overrides only
	Checks      []patch.Check     `json:"checks,omitempty"`
}

// Policy is the settings key patch_policy.
type Policy struct {
	ByPriority map[string]string      `json:"by_priority,omitempty"`
	Canary     int                    `json:"canary,omitempty"` // 0 = default 1
	Soak       string                 `json:"soak,omitempty"`   // "" = engine default
	Rings      []int                  `json:"rings,omitempty"`  // nil = [10, 50, 100]
	External   bool                   `json:"external,omitempty"`
	Checks     []patch.Check          `json:"checks,omitempty"`
	Groups     map[string]GroupPolicy `json:"groups,omitempty"`
}

// ParsePolicy decodes a policy strictly, fills the defaults and validates
// it. On error nothing should change (the server answers 400).
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := jobsig.DecodeStrict(data, &p, nil); err != nil {
		return Policy{}, fmt.Errorf("patch_policy: %w", err)
	}
	p = p.WithDefaults()
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// WithDefaults returns a copy with the spec defaults filled in: missing
// priorities (urgent/high = approval, normal = off), canary 1 and rings
// [10, 50, 100]. Group priority overrides are kept as they are.
func (p Policy) WithDefaults() Policy {
	bp := make(map[string]string, len(defaultByPriority))
	for k, v := range defaultByPriority {
		bp[k] = v
	}
	for k, v := range p.ByPriority {
		bp[k] = v
	}
	p.ByPriority = bp
	if p.Canary == 0 {
		p.Canary = 1
	}
	if p.Rings == nil {
		p.Rings = slices.Clone(defaultRings)
	}
	return p
}

// Validate reports the first problem of the policy. A nil Rings or zero
// Canary means the default.
func (p Policy) Validate() error {
	if err := validPriorities("by_priority", p.ByPriority); err != nil {
		return err
	}
	if p.Canary < 0 {
		return fmt.Errorf("patch_policy: canary %d is negative", p.Canary)
	}
	if p.Soak != "" {
		d, err := jobsig.SoakDuration(p.Soak)
		if err != nil {
			return fmt.Errorf("patch_policy: soak %q is not a non-negative duration", p.Soak)
		}
		if d > MaxSoak {
			return fmt.Errorf("patch_policy: soak %s is longer than %s", d, MaxSoak)
		}
	}
	if p.Rings != nil {
		if len(p.Rings) == 0 || len(p.Rings) > 10 {
			return errors.New("patch_policy: rings must list 1 to 10 percentages")
		}
		for i, pct := range p.Rings {
			if pct < 1 || pct > 100 {
				return fmt.Errorf("patch_policy: rings[%d] = %d is outside 1-100", i, pct)
			}
		}
		if p.Rings[len(p.Rings)-1] != 100 {
			return errors.New("patch_policy: the last ring must be 100 (all remaining hosts)")
		}
	}
	if err := validChecks("checks", p.Checks); err != nil {
		return err
	}
	for name, g := range p.Groups {
		at := "groups." + strconv.Quote(name)
		if strings.TrimSpace(name) == "" || strings.ContainsFunc(name, isControl) {
			return fmt.Errorf("patch_policy: invalid group name %q", name)
		}
		if g.MaxParallel < 0 {
			return fmt.Errorf("patch_policy: %s.max_parallel %d is negative", at, g.MaxParallel)
		}
		for _, h := range g.CanaryHosts {
			if strings.TrimSpace(h) == "" || strings.ContainsFunc(h, isControl) {
				return fmt.Errorf("patch_policy: %s.canary_hosts has an invalid name %q", at, h)
			}
		}
		if err := validPriorities(at+".by_priority", g.ByPriority); err != nil {
			return err
		}
		if err := validChecks(at+".checks", g.Checks); err != nil {
			return err
		}
		if g.Window != nil {
			if err := g.Window.Validate(); err != nil {
				return fmt.Errorf("patch_policy: %s.window: %w", at, err)
			}
		}
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func validPriorities(at string, m map[string]string) error {
	for k, v := range m {
		if _, ok := defaultByPriority[k]; !ok {
			return fmt.Errorf("patch_policy: %s: unknown priority %q", at, k)
		}
		if v != ModeAuto && v != ModeApproval && v != ModeOff {
			return fmt.Errorf("patch_policy: %s.%s: %q is not auto, approval or off", at, k, v)
		}
	}
	return nil
}

func validChecks(at string, checks []patch.Check) error {
	for i, c := range checks {
		if err := jobsig.ValidateCheck(c); err != nil {
			return fmt.Errorf("patch_policy: %s[%d]: %w", at, i, err)
		}
	}
	return nil
}

// Validate checks the days, times and time zone of a window.
func (w Window) Validate() error {
	if len(w.Days) == 0 {
		return errors.New("days must not be empty")
	}
	for _, d := range w.Days {
		if _, ok := weekdays[d]; !ok {
			return fmt.Errorf("unknown day %q (use mon, tue, wed, thu, fri, sat, sun)", d)
		}
	}
	if _, ok := clock(w.Start); !ok {
		return fmt.Errorf("start %q is not HH:MM", w.Start)
	}
	if _, ok := clock(w.End); !ok {
		return fmt.Errorf("end %q is not HH:MM", w.End)
	}
	if _, err := zone(w.TZ); err != nil {
		return err
	}
	return nil
}

// zone loads an IANA time zone. "" and "Local" are refused: the result must
// never depend on the server's own zone.
func zone(name string) (*time.Location, error) {
	if name == "" || name == "Local" {
		return nil, fmt.Errorf("tz %q: an IANA time zone name is required", name)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", name)
	}
	return loc, nil
}

// clock parses "HH:MM" (00:00-23:59) to seconds after midnight.
func clock(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	for _, i := range []int{0, 1, 3, 4} {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	h := int(s[0]-'0')*10 + int(s[1]-'0')
	m := int(s[3]-'0')*10 + int(s[4]-'0')
	if h > 23 || m > 59 {
		return 0, false
	}
	return h*3600 + m*60, true
}

// InWindow reports whether now is inside the window. A nil window is always
// open; an invalid window is always closed. Only the instant and window.TZ
// matter, never now.Location().
func InWindow(window *Window, now time.Time) bool {
	if window == nil {
		return true
	}
	loc, err := zone(window.TZ)
	if err != nil {
		return false
	}
	start, ok1 := clock(window.Start)
	end, ok2 := clock(window.End)
	if !ok1 || !ok2 {
		return false
	}
	days := map[time.Weekday]bool{}
	for _, d := range window.Days {
		if wd, ok := weekdays[d]; ok {
			days[wd] = true
		}
	}
	t := now.In(loc)
	sec := t.Hour()*3600 + t.Minute()*60 + t.Second()
	today := t.Weekday()
	if start < end {
		return days[today] && sec >= start && sec < end
	}
	// Crosses midnight (or 24 h when start == end): either the window started
	// today, or it started yesterday and has not ended yet.
	yesterday := (today + 6) % 7
	return (days[today] && sec >= start) || (days[yesterday] && sec < end)
}

// Mode returns auto, approval or off for a priority in a group: the group
// override, else the policy, else the spec default.
func (p Policy) Mode(group, priority string) string {
	if m, ok := p.Groups[group].ByPriority[priority]; ok {
		return m
	}
	if m, ok := p.ByPriority[priority]; ok {
		return m
	}
	if m, ok := defaultByPriority[priority]; ok {
		return m
	}
	return ModeOff
}

// InitialState returns the state of a new plan: "" when the policy is off
// for the priority (no plan), else approved under auto and needs-approval
// otherwise. needsHuman forces needs-approval: a host reports stateful or
// allow_patch false, or a hold exists for a host and the package.
func (p Policy) InitialState(group, priority string, needsHuman bool) string {
	switch p.Mode(group, priority) {
	case ModeAuto:
		if needsHuman {
			return PlanNeedsApproval
		}
		return PlanApproved
	case ModeApproval:
		return PlanNeedsApproval
	}
	return ""
}

// SoakDuration returns the policy soak; 0 (also for "" or an invalid value)
// lets the host engine use its default.
func (p Policy) SoakDuration() time.Duration {
	if p.Soak == "" {
		return 0
	}
	d, err := jobsig.SoakDuration(p.Soak)
	if err != nil {
		return 0
	}
	return d
}

// ChecksFor returns the server checks for a group: policy checks, then the
// group's own.
func (p Policy) ChecksFor(group string) []patch.Check {
	out := slices.Clone(p.Checks)
	return append(out, p.Groups[group].Checks...)
}

// Host is one host of a plan as the rollout logic sees it.
type Host struct {
	ID             HostID
	Name           string    // hostname, matched against GroupPolicy.CanaryHosts
	Group          string    // group name (canary lookup in Split)
	Urgent         int       // open urgent findings (Split order)
	Ring           int       // ring index from Split
	State          string    // host state inside the plan
	NotAfter       time.Time // not_after of the open job; zero = none
	NoLongerNeeded bool      // re-match: the host no longer needs the upgrade
	HoldRecorded   bool      // a hold was already recorded for this failure
	NotEnabled     bool      // skipped because the host cannot take jobs (patch.reason.notEnabled)
	Busy           bool      // another plan has a job on this host
}

// Plan is the part of a plan Next needs.
type Plan struct {
	Group        string
	State        string
	StartAfter   time.Time // zero = no delayed start
	SupersededBy string    // newer target version for the same group and package
	Policy       Policy
}

// Decision is the outcome of one rollout tick for one plan.
type Decision struct {
	Send      []HostID // send a job to these pending hosts now
	Cancel    []HostID // cancel these jobs that are still "sent" (not started)
	Hold      []HostID // record a (host, package) hold and notify rollout-halted
	Lost      []HostID // open jobs past not_after: host state becomes "lost"
	Skip      []HostID // pending hosts that no longer need the upgrade: "skipped"
	NextState string   // new plan state, or "" for unchanged
}

// Split orders the hosts (group canary hosts first, then fewest open urgent
// findings, then host id) and cuts them into rings: ring 0 holds `canary`
// hosts, each next ring ceil(pct × N / 100) hosts (at least 1), the last
// ring all remaining hosts. Empty rings are never returned. A host id that
// appears twice is used once. The input is not changed.
func Split(hosts []Host, policy Policy) [][]HostID {
	seen := map[HostID]bool{}
	var list []Host
	for _, h := range hosts {
		if !seen[h.ID] {
			seen[h.ID] = true
			list = append(list, h)
		}
	}
	isCanary := func(h Host) bool {
		return slices.Contains(policy.Groups[h.Group].CanaryHosts, h.Name)
	}
	slices.SortStableFunc(list, func(a, b Host) int {
		ca, cb := isCanary(a), isCanary(b)
		if ca != cb {
			if ca {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Urgent, b.Urgent), cmp.Compare(a.ID, b.ID))
	})

	n := len(list)
	if n == 0 {
		return nil
	}
	canary := policy.Canary
	if canary <= 0 {
		canary = 1
	}
	pcts := policy.Rings
	if len(pcts) == 0 {
		pcts = defaultRings
	}
	var rings [][]HostID
	next := 0
	take := func(k int) {
		ring := make([]HostID, 0, k)
		for _, h := range list[next : next+k] {
			ring = append(ring, h.ID)
		}
		rings = append(rings, ring)
		next += k
	}
	take(min(canary, n))
	for i, pct := range pcts {
		rest := n - next
		if rest == 0 {
			break
		}
		size := rest
		if i < len(pcts)-1 {
			size = min(max(1, (pct*n+99)/100), rest)
		}
		take(size)
	}
	return rings
}

// JoinRing returns the ring for a host that joins a plan on re-match: the
// last ring when it has not started, else a new ring after it.
func JoinRing(hosts []Host) int {
	if len(hosts) == 0 {
		return 0
	}
	last := hosts[0].Ring
	for _, h := range hosts {
		last = max(last, h.Ring)
	}
	for _, h := range hosts {
		if h.Ring == last && h.State != HostPending && h.State != HostSkipped {
			return last + 1
		}
	}
	return last
}

func failedState(s string) bool {
	return s == HostRolledBack || s == HostFailed || s == HostRefused || s == HostLost
}

func openState(s string) bool { return s == HostSent || s == HostRunning }

// Next decides one rollout tick for a plan (rollout rules 1-6 of M3b).
//
// openJobsPerGroup maps a group to the number of distinct hosts with a
// "sent" or "running" job across all plans; nil counts only this plan.
// The server applies the decision: Lost hosts become "lost", Skip hosts
// "skipped", Cancel jobs are cancelled (their hosts go back to "pending"),
// Hold hosts get a hold, Send hosts get a signed job and become "sent".
// After recording a hold the server sets Host.HoldRecorded for that host so
// that a cleared hold is not recorded again.
func Next(plan Plan, hosts []Host, now time.Time, emergency bool, openJobsPerGroup map[string]int) Decision {
	var d Decision
	switch plan.State {
	case PlanNeedsApproval, PlanApproved, PlanRunning, PlanPaused, PlanHalted, PlanStopped, PlanRejected, PlanSuperseded:
	default:
		return d // finished plans never change
	}

	started := slices.ContainsFunc(hosts, func(h Host) bool {
		return h.State != HostPending && h.State != HostSkipped
	})
	if plan.SupersededBy != "" && !started &&
		(plan.State == PlanNeedsApproval || plan.State == PlanApproved || plan.State == PlanPaused) {
		d.NextState = PlanSuperseded
		return d
	}

	// Rule 4: a failed, rolled-back, refused or lost host halts the plan.
	halt := false
	lost := map[HostID]bool{}
	for _, h := range hosts {
		switch {
		case failedState(h.State):
			halt = true
			if !h.HoldRecorded {
				d.Hold = append(d.Hold, h.ID)
			}
		case openState(h.State) && !h.NotAfter.IsZero() && !now.Before(h.NotAfter):
			halt = true
			lost[h.ID] = true
			d.Lost = append(d.Lost, h.ID)
			d.Hold = append(d.Hold, h.ID)
		}
	}
	cancelSent := func() {
		for _, h := range hosts {
			if h.State == HostSent && !lost[h.ID] {
				d.Cancel = append(d.Cancel, h.ID)
			}
		}
	}
	if halt {
		cancelSent()
		if plan.State == PlanApproved || plan.State == PlanRunning || plan.State == PlanPaused || plan.State == PlanNeedsApproval {
			d.NextState = PlanHalted
		}
		return d
	}

	// Rule 6: hosts that no longer need the upgrade are skipped.
	finished := func(h Host) bool {
		return h.State == HostDone || h.State == HostSkipped || (h.State == HostPending && h.NoLongerNeeded)
	}
	for _, h := range hosts {
		if h.State == HostPending && h.NoLongerNeeded {
			d.Skip = append(d.Skip, h.ID)
		}
	}
	if plan.State == PlanHalted || plan.State == PlanStopped || plan.State == PlanRejected || plan.State == PlanSuperseded {
		cancelSent()
		return d
	}
	if !slices.ContainsFunc(hosts, func(h Host) bool { return !finished(h) }) {
		if plan.State == PlanRunning || slices.ContainsFunc(hosts, func(h Host) bool { return h.State == HostDone }) {
			d.NextState = PlanDone
		} else if plan.State == PlanNeedsApproval && slices.ContainsFunc(hosts, func(h Host) bool { return h.NotEnabled && !h.NoLongerNeeded }) {
			// Unpatchable hosts still need the upgrade; keep the plan waiting for approval.
		} else {
			d.NextState = PlanExpired
		}
		return d
	}
	if plan.State == PlanPaused {
		cancelSent()
		return d
	}
	if plan.State == PlanNeedsApproval {
		cancelSent()
		return d
	}

	// Rule 1: emergency stop, window and start_after.
	if emergency {
		cancelSent()
		return d
	}
	group := plan.Policy.Groups[plan.Group]
	if !InWindow(group.Window, now) {
		return d
	}
	if !plan.StartAfter.IsZero() && now.Before(plan.StartAfter) {
		return d
	}

	// Rule 2: the current ring is the lowest one with an unfinished host.
	ring, found := 0, false
	for _, h := range hosts {
		if !finished(h) && (!found || h.Ring < ring) {
			ring, found = h.Ring, true
		}
	}
	var candidates []HostID
	planOpen := map[HostID]bool{}
	for _, h := range hosts {
		if openState(h.State) {
			planOpen[h.ID] = true
		}
		if h.Ring == ring && h.State == HostPending && !h.NoLongerNeeded && !h.Busy && !slices.Contains(candidates, h.ID) {
			candidates = append(candidates, h.ID)
		}
	}

	// Rule 3: max_parallel hosts with open jobs per group, across plans.
	if group.MaxParallel > 0 {
		used := max(openJobsPerGroup[plan.Group], len(planOpen))
		slots := max(group.MaxParallel-used, 0)
		if len(candidates) > slots {
			candidates = candidates[:slots]
		}
	}
	if len(candidates) > 0 {
		d.Send = candidates
		if plan.State == PlanApproved {
			d.NextState = PlanRunning
		}
	}
	return d
}
