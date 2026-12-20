package server_test

// M3b server rollouts with in-process fake agents: the real agent job loop
// (agent.Jobs) against the test server, with a stub engine instead of
// patch.Engine. Nothing here runs a package manager.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/server"
)

// stubEngine stands in for patch.Engine: every Apply ends in state.
type stubEngine struct {
	clock  *fakeClock
	mu     sync.Mutex
	state  string
	calls  []patch.Request
	during func()
}

func (s *stubEngine) Apply(ctx context.Context, r patch.Request) (patch.Tx, error) {
	s.mu.Lock()
	s.calls = append(s.calls, r)
	n, state, during := len(s.calls), s.state, s.during
	s.mu.Unlock()
	if during != nil {
		during()
	}
	now := s.clock.Now()
	return patch.Tx{ID: fmt.Sprintf("20261218T000000Z-%08x", n), State: state, Request: r, Events: []patch.Event{
		{Time: now, Step: patch.StateCheckingBefore, Status: "started"},
		{Time: now.Add(time.Second), Step: state, Status: "passed"},
	}}, nil
}

func (s *stubEngine) List() ([]patch.Tx, error) { return nil, nil }

func (s *stubEngine) requests() []patch.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]patch.Request(nil), s.calls...)
}

type fakeHost struct {
	id, machine, name string
	cfg               agent.Config
	eng               *stubEngine
	jobs              *agent.Jobs
}

func (h *fakeHost) poll(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := h.jobs.Poll(ctx); err != nil {
		t.Fatalf("agent %s: Poll: %v", h.name, err)
	}
}

// patchInventory sends a fixture inventory with the M3b patch fields.
func (e *env) patchInventory(cfg agent.Config, h hostFixture, machineID, hostname string, allow, stateful bool) {
	e.t.Helper()
	m := payloadMap(e.t, h, machineID, hostname)
	m["patch"] = map[string]any{"allow_patch": allow, "stateful": stateful, "engine": "apt"}
	if err := e.trySend(cfg, toPayload(e.t, m)); err != nil {
		e.t.Fatalf("agent.Send %s: %v", hostname, err)
	}
}

type rolloutEnv struct {
	e     *env
	admin *apiClient
	hosts []*fakeHost
}

func (e *env) fakeHost(t *testing.T, cfg agent.Config, machine, name string) *fakeHost {
	cfg.AllowPatch = true
	h := &fakeHost{machine: machine, name: name, cfg: cfg, eng: &stubEngine{clock: e.clock, state: patch.StateDone}}
	h.jobs = &agent.Jobs{
		Client: e.agentClient(), Config: cfg, MachineID: machine, Engine: h.eng, EngineName: "apt",
		SeenFile: filepath.Join(t.TempDir(), "jobs-seen.json"), Now: e.clock.Now,
		Sleep: func(context.Context, time.Duration) error { return nil }, Logf: t.Logf,
	}
	return h
}

// Rollout scenarios need a common fixing version for all glibc binaries.
// The stock M1 fixture deliberately has incompatible offers.
func newRolloutEnv(t *testing.T, n int, group string) *rolloutEnv {
	t.Helper()
	return newRolloutEnvWithFixture(t, n, group, cleanDebian12(t))
}

func newRolloutEnvWithFixture(t *testing.T, n int, group string, fix hostFixture) *rolloutEnv {
	t.Helper()
	e := newEnv(t)
	r := &rolloutEnv{e: e, admin: e.admin()}
	r.admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "off", "high": "off"}}, http.StatusOK)
	for i := 1; i <= n; i++ {
		machine, name := fmt.Sprintf("%032x", 0xa000+i), fmt.Sprintf("%s-%02d.example.test", group, i)
		cfg := e.enroll(r.admin, group)
		if cfg.ServerKey != e.srv.PublicKey() {
			t.Fatalf("enrollment returned server key %q, want the server's %q", cfg.ServerKey, e.srv.PublicKey())
		}
		e.patchInventory(cfg, fix, machine, name, true, false)
		h := e.fakeHost(t, cfg, machine, name)
		h.id = r.admin.hostIDByMachine(machine)
		r.hosts = append(r.hosts, h)
	}
	if n := len(r.admin.getItems("/plans")); n != 0 {
		t.Fatalf("%d plans while the policy is off", n)
	}
	return r
}

// start turns on approval for urgent findings, one host per ring for four
// hosts, and returns the glibc plan.
func (r *rolloutEnv) start(t *testing.T) map[string]any {
	t.Helper()
	r.admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "approval", "high": "off"}, "rings": []int{25, 25, 100}, "soak": "1m"}, http.StatusOK)
	ps := r.admin.getItems("/plans")
	if len(ps) != 1 || str(ps[0], "package") != "glibc" || str(ps[0], "target_version") != "2.36-9+deb12u8" || str(ps[0], "ecosystem") != "Debian:12" {
		t.Fatalf("plans = %v, want one glibc plan", ps)
	}
	return ps[0]
}

func (r *rolloutEnv) plan(t *testing.T, id string) map[string]any {
	t.Helper()
	return r.admin.getMap("/plans/" + id)
}

func hostStates(t *testing.T, p map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, h := range toItems(t, p["hosts"]) {
		out[str(h, "host_id")] = str(h, "state")
	}
	return out
}

func (r *rolloutEnv) states(t *testing.T, id string) map[string]string {
	t.Helper()
	return hostStates(t, r.plan(t, id))
}

func (r *rolloutEnv) jobOf(t *testing.T, planID, hostID string) string {
	t.Helper()
	for _, h := range toItems(t, r.plan(t, planID)["hosts"]) {
		if str(h, "host_id") == hostID {
			return str(h, "job_id")
		}
	}
	t.Fatalf("host %s is not in plan %s", hostID, planID)
	return ""
}

func ringsOf(p map[string]any) string {
	var parts []string
	rings, _ := p["rings"].([]any)
	for _, ring := range rings {
		parts = append(parts, strings.Join(idList(ring), ","))
	}
	return strings.Join(parts, "|")
}

func TestFullRolloutThroughAllRings(t *testing.T) {
	r := newRolloutEnv(t, 4, "web")
	p := r.start(t)
	id := str(p, "id")
	if str(p, "state") != "needs-approval" {
		t.Fatalf("plan state = %s, want needs-approval", str(p, "state"))
	}
	want := strings.Join([]string{r.hosts[0].id, r.hosts[1].id, r.hosts[2].id, r.hosts[3].id}, "|")
	if got := ringsOf(p); got != want {
		t.Fatalf("rings = %s, want %s (canary, 25%%, 25%%, rest)", got, want)
	}
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	if st := str(r.plan(t, id), "state"); st != "running" {
		t.Fatalf("plan state after approval = %s, want running", st)
	}
	for i, h := range r.hosts {
		// Later rings get nothing while this ring is not done.
		for _, later := range r.hosts[i+1:] {
			later.poll(t)
			if n := len(later.eng.requests()); n != 0 {
				t.Fatalf("ring %d: host %s ran a job before its ring", i, later.name)
			}
		}
		if st := r.states(t, id)[h.id]; st != "sent" {
			t.Fatalf("ring %d: host %s state = %s, want sent", i, h.name, st)
		}
		h.poll(t)
		if st := r.states(t, id)[h.id]; st != "done" {
			t.Fatalf("ring %d: host %s state = %s, want done", i, h.name, st)
		}
	}
	p = r.plan(t, id)
	if str(p, "state") != "done" {
		t.Fatalf("plan state = %s, want done", str(p, "state"))
	}
	for _, h := range r.hosts {
		reqs := h.eng.requests()
		if len(reqs) != 1 || !strings.HasPrefix(reqs[0].Origin, "job:") {
			t.Fatalf("%s: requests = %+v", h.name, reqs)
		}
		var names []string
		for _, tg := range reqs[0].Targets {
			names = append(names, tg.Name)
			if tg.Version != "2.36-9+deb12u8" || tg.Arch == "" {
				t.Errorf("%s: target %+v", h.name, tg)
			}
		}
		sort.Strings(names)
		if strings.Join(names, ",") != "libc-bin,libc6" {
			t.Errorf("%s: targets %v, want every glibc binary with the finding", h.name, names)
		}
		if reqs[0].Soak != time.Minute {
			t.Errorf("%s: soak %v, want the policy's 1m", h.name, reqs[0].Soak)
		}
	}
	if n := len(toItems(t, p["events"])); n != 8 {
		t.Errorf("plan events = %d, want 2 per host", n)
	}
	audit := fmt.Sprint(p["audit"])
	for _, action := range []string{"plan-created", "plan-running", "job-sent", "plan-done"} {
		if !strings.Contains(audit, action) {
			t.Errorf("plan audit trail misses %s", action)
		}
	}
	// Findings are stale until the next inventory: no new plan for hosts that just finished.
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(r.admin.getItems("/plans")); n != 1 {
		t.Errorf("%d plans after the rollout finished, want 1", n)
	}
}

func TestFailureInRingOneHaltsAndHolds(t *testing.T) {
	r := newRolloutEnv(t, 4, "web")
	setTargets(t, r.admin, map[string]any{"kind": "webhook", "url": "https://hooks.example.test/services/" + secret(t), "lang": "en"})
	r.hosts[1].eng.state = patch.StateRolledBack
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", map[string]any{}, http.StatusOK)
	r.hosts[0].poll(t)
	r.hosts[1].poll(t)
	p := r.plan(t, id)
	if str(p, "state") != "halted" {
		t.Fatalf("plan state = %s, want halted", str(p, "state"))
	}
	st := hostStates(t, p)
	if st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "rolled-back" || st[r.hosts[2].id] != "pending" || st[r.hosts[3].id] != "pending" {
		t.Fatalf("host states = %v", st)
	}
	for _, h := range r.hosts[2:] {
		h.poll(t)
		if len(h.eng.requests()) != 0 {
			t.Fatalf("%s ran a job of a halted plan", h.name)
		}
	}
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.states(t, id); st[r.hosts[2].id] != "pending" {
		t.Fatalf("the tick sent a job of a halted plan: %v", st)
	}
	holds := r.admin.getItems("/holds")
	if len(holds) != 1 || str(holds[0], "host_id") != r.hosts[1].id || str(holds[0], "package") != "glibc" || str(holds[0], "reason") != "rolled-back" {
		t.Fatalf("holds = %v", holds)
	}
	if hs := toItems(t, r.admin.getMap("/hosts/" + r.hosts[1].id)["holds"]); len(hs) != 1 {
		t.Errorf("host shows %d holds, want 1", len(hs))
	}
	eventually(t, "rollout-halted and host-rolled-back", func() bool {
		return len(r.e.rec.ofKind("rollout-halted")) == 1 && len(r.e.rec.ofKind("host-rolled-back")) == 1
	})
	if n := len(r.e.rec.ofKind("plan-needs-approval")); n != 1 {
		t.Errorf("plan-needs-approval notifications = %d, want 1", n)
	}

	// The hold makes a later plan with that host and package need approval,
	// even under auto with allow_patch on; a host without a hold goes ahead.
	r.admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "auto", "high": "off"}}, http.StatusOK)
	r.admin.want("PATCH", "/hosts/"+r.hosts[1].id, map[string]any{"group": "db"}, http.StatusOK)
	r.admin.want("PATCH", "/hosts/"+r.hosts[2].id, map[string]any{"group": "db2"}, http.StatusOK)
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ps := r.admin.getItems("/plans?group=db"); len(ps) != 1 || str(ps[0], "state") != "needs-approval" {
		t.Fatalf("plan of the held host = %v, want needs-approval", ps)
	}
	if ps := r.admin.getItems("/plans?group=db2"); len(ps) != 1 || (str(ps[0], "state") != "approved" && str(ps[0], "state") != "running") {
		t.Fatalf("plan without a hold = %v, want approved by policy", ps)
	}

	// Only an administrator clears a hold, and it is audited.
	bobPW := r.admin.createUser("bob", "remediator")
	bob := r.e.login("bob", bobPW)
	holdID := str(holds[0], "id")
	bob.want("DELETE", "/holds/"+holdID, nil, http.StatusForbidden)
	r.e.withToken(r.admin.apiToken("read")).want("DELETE", "/holds/"+holdID, nil, http.StatusForbidden)
	r.admin.want("DELETE", "/holds/"+holdID, nil, http.StatusNoContent)
	if n := len(r.admin.getItems("/holds")); n != 0 {
		t.Errorf("%d holds after clearing", n)
	}
	if !strings.Contains(string(r.admin.want("GET", "/audit", nil, http.StatusOK).body), "holds/"+holdID) {
		t.Error("clearing a hold is not audited")
	}
}

func TestEmergencyStop(t *testing.T) {
	r := newRolloutEnv(t, 4, "web")
	setTargets(t, r.admin, map[string]any{"kind": "webhook", "url": "https://hooks.example.test/services/" + secret(t), "lang": "ko"})
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	first := r.jobOf(t, id, r.hosts[0].id)
	if first == "" {
		t.Fatal("no job sent to the canary")
	}

	// Only an administrator switches it.
	pw := r.admin.createUser("rita", "remediator")
	r.e.login("rita", pw).want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "no"}, http.StatusForbidden)
	r.admin.want("POST", "/emergency-stop", map[string]any{"reason": "missing on"}, http.StatusBadRequest)

	st := asMap(t, r.admin.want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "incident 42"}, http.StatusOK).body)
	if !boolean(st, "on") || str(st, "reason") != "incident 42" {
		t.Fatalf("emergency stop = %v", st)
	}
	if !boolean(r.e.login("rita", pw).getMap("/emergency-stop"), "on") {
		t.Error("GET /emergency-stop does not show the stop")
	}
	// The unsent canary job is cancelled; nothing new is sent.
	if s := r.states(t, id)[r.hosts[0].id]; s != "pending" {
		t.Fatalf("canary state = %s, want pending (job cancelled)", s)
	}
	agentA := r.e.withToken(r.hosts[0].cfg.Token)
	if got := asMap(t, agentA.want("GET", "/agent/jobs/"+first, nil, http.StatusOK).body); str(got, "state") != "cancelled" {
		t.Errorf("cancelled job answers %v", got)
	}
	for _, h := range r.hosts {
		h.poll(t)
	}
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, h := range r.hosts {
		if len(h.eng.requests()) != 0 {
			t.Fatalf("%s ran a job during the emergency stop", h.name)
		}
	}
	if s := r.states(t, id)[r.hosts[0].id]; s != "pending" {
		t.Fatalf("a job was sent during the emergency stop: %s", s)
	}
	eventually(t, "emergency-stop notification", func() bool { return len(r.e.rec.ofKind("emergency-stop")) == 1 })

	// Off again: the canary gets a new job and finishes.
	r.admin.want("POST", "/emergency-stop", map[string]any{"on": false}, http.StatusOK)
	second := r.jobOf(t, id, r.hosts[0].id)
	if second == "" || second == first {
		t.Fatalf("job after the stop = %q (first %q)", second, first)
	}
	// A job that already runs is not interrupted by a new stop.
	r.hosts[0].eng.during = func() {
		r.admin.want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "again"}, http.StatusOK)
	}
	r.hosts[0].poll(t)
	if n := len(r.hosts[0].eng.requests()); n != 1 {
		t.Fatalf("canary ran %d jobs, want 1", n)
	}
	st2 := r.states(t, id)
	if st2[r.hosts[0].id] != "done" || st2[r.hosts[1].id] != "pending" {
		t.Fatalf("host states = %v, want the running job done and nothing new sent", st2)
	}
}

func TestJobEventsAreIdempotent(t *testing.T) {
	r := newRolloutEnv(t, 2, "web")
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	h := r.hosts[0]
	job := r.jobOf(t, id, h.id)
	ag := r.e.withToken(h.cfg.Token)
	if got := asMap(t, ag.want("GET", "/agent/jobs/"+job, nil, http.StatusOK).body); str(got, "state") != "running" {
		t.Fatalf("claim = %v", got)
	}
	ev := func(step, status string, sec int) map[string]any {
		return map[string]any{"time": T0.Add(time.Duration(sec) * time.Second).Format(time.RFC3339Nano), "step": step, "status": status}
	}
	running := map[string]any{"events": []any{ev("checking-before", "started", 1), ev("installing", "started", 2)}}
	for i := 0; i < 3; i++ {
		ag.want("POST", "/agent/jobs/"+job+"/events", running, http.StatusOK)
	}
	final := map[string]any{"events": []any{ev("checking-before", "started", 1), ev("installing", "started", 2), ev("done", "passed", 3)},
		"state": "done", "tx": "20261218T000000Z-0000abcd"}
	ag.want("POST", "/agent/jobs/"+job+"/events", final, http.StatusOK)
	ag.want("POST", "/agent/jobs/"+job+"/events", final, http.StatusOK)
	p := r.plan(t, id)
	if n := len(toItems(t, p["events"])); n != 3 {
		t.Errorf("stored events = %d, want 3 (repeats ignored)", n)
	}
	for _, x := range toItems(t, p["hosts"]) {
		if str(x, "host_id") == h.id && (str(x, "state") != "done" || str(x, "tx_id") != "20261218T000000Z-0000abcd") {
			t.Errorf("host after the final report = %v", x)
		}
	}
	// A repeated final report does not change the outcome.
	ag.want("POST", "/agent/jobs/"+job+"/events", map[string]any{"events": []any{}, "state": "rolled-back"}, http.StatusOK)
	if st := r.states(t, id)[h.id]; st != "done" {
		t.Errorf("state after a repeated final report = %s, want done", st)
	}
	if n := len(r.admin.getItems("/holds")); n != 0 {
		t.Errorf("a repeated report recorded %d holds", n)
	}
	// Malformed reports are rejected.
	ag.want("POST", "/agent/jobs/"+job+"/events", map[string]any{"events": []any{}, "state": "installing"}, http.StatusBadRequest)
	ag.want("POST", "/agent/jobs/"+job+"/events", map[string]any{"events": []any{}, "extra": 1}, http.StatusBadRequest)
}

func TestAgentTokenSeesOnlyItsOwnJobs(t *testing.T) {
	r := newRolloutEnv(t, 2, "web")
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	b, a := r.hosts[0], r.hosts[1] // b is the canary and has a job
	job := r.jobOf(t, id, b.id)
	agentA, agentB := r.e.withToken(a.cfg.Token), r.e.withToken(b.cfg.Token)
	if got := agentA.getItems("/agent/jobs"); len(got) != 0 {
		t.Fatalf("host A lists %v", got)
	}
	agentA.want("GET", "/agent/jobs/"+job, nil, http.StatusNotFound)
	agentA.want("POST", "/agent/jobs/"+job+"/events", map[string]any{"events": []any{}, "state": "rolled-back"}, http.StatusNotFound)
	if st := r.states(t, id)[b.id]; st != "sent" {
		t.Fatalf("host B state = %s after host A's attempts, want sent", st)
	}
	list := agentB.getItems("/agent/jobs")
	if len(list) != 1 || str(list[0], "id") != job {
		t.Fatalf("host B lists %v", list)
	}
	if doc, err := base64.StdEncoding.DecodeString(str(list[0], "job")); err != nil || !strings.Contains(string(doc), `"machine_id":"`+b.machine+`"`) {
		t.Errorf("job document %q, %v", doc, err)
	}
	// People and API tokens cannot use the agent endpoints.
	r.admin.want("GET", "/agent/jobs", nil, http.StatusForbidden)
	r.e.withToken(r.admin.apiToken("act")).want("GET", "/agent/jobs/"+job, nil, http.StatusForbidden)
	// Agent tokens cannot use the people endpoints.
	agentB.want("GET", "/plans", nil, http.StatusForbidden)
	agentB.want("POST", "/plans/"+id+"/approve", nil, http.StatusForbidden)
}

func TestPlanApprovalPermissions(t *testing.T) {
	f := newFleet(t)
	// newFleet sends pre-M3b inventories (no patch object), which are skipped
	// under the M3b review rule; enable patching on the Debian hosts so the
	// plans contain patchable hosts and start_after holds H3 in pending.
	for _, m := range []string{mH1, mH3, mH4} {
		f.e.patchInventory(f.cfg[m], f.fix[m], m, f.name[m], true, false)
	}
	// H3 (team B) alone in its own group gets its own plan; it leaves the
	// shared plan with H1 (team A) and H4 (no team).
	f.admin.want("PATCH", "/hosts/"+f.h3, map[string]any{"group": "b-only"}, http.StatusOK)
	if err := f.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	var shared, bOnly string
	for _, p := range f.admin.getItems("/plans?state=needs-approval") {
		if str(p, "package") != "glibc" {
			continue
		}
		switch str(p, "group") {
		case "":
			shared = str(p, "id")
		case "b-only":
			bOnly = str(p, "id")
		}
	}
	if shared == "" || bOnly == "" {
		t.Fatalf("plans = %v", f.admin.getItems("/plans"))
	}
	// alice (team A) guesses the id of team B's plan: every action looks like a missing id.
	sameAsMissing(t, f.alice, "GET", "/plans/"+bOnly, "/plans/"+missingID, nil, nH3, mH3)
	sameAsMissing(t, f.alice, "POST", "/plans/"+bOnly+"/approve", "/plans/"+missingID+"/approve", nil, nH3, mH3)
	sameAsMissing(t, f.alice, "POST", "/plans/"+bOnly+"/reject", "/plans/"+missingID+"/reject", map[string]any{"reason": "mine now"}, nH3, mH3)
	sameAsMissing(t, f.alice, "POST", "/plans/"+bOnly+"/pause", "/plans/"+missingID+"/pause", nil, nH3, mH3)
	sameAsMissing(t, f.alice, "POST", "/plans/"+bOnly+"/resume", "/plans/"+missingID+"/resume", nil, nH3, mH3)
	sameAsMissing(t, f.alice, "POST", "/plans/"+bOnly+"/stop", "/plans/"+missingID+"/stop", nil, nH3, mH3)
	for _, p := range f.alice.getItems("/plans") {
		if str(p, "id") == bOnly {
			t.Error("alice lists team B's plan")
		}
	}
	// The shared plan has hosts of other teams: alice sees only hers, with no other-team leaks, and cannot approve.
	spResp := f.alice.want("GET", "/plans/"+shared, nil, http.StatusOK)
	noLeak(t, "alice GET /plans/"+shared, spResp.body, []string{nH3, nH4, mH3, mH4})
	sp := asMap(t, spResp.body)
	if got := strings.Join(idList(sp["hosts"]), ","); got != f.h1 {
		t.Errorf("alice sees hosts %s of the shared plan, want only %s", got, f.h1)
	}
	f.alice.want("POST", "/plans/"+shared+"/approve", nil, http.StatusForbidden)
	f.bob.want("POST", "/plans/"+shared+"/approve", nil, http.StatusForbidden)
	f.audrey.want("POST", "/plans/"+shared+"/approve", nil, http.StatusForbidden)
	f.e.withToken(f.admin.apiToken("read")).want("POST", "/plans/"+shared+"/approve", nil, http.StatusForbidden)
	for _, id := range []string{shared, bOnly} {
		if st := str(f.admin.getMap("/plans/"+id), "state"); st != "needs-approval" {
			t.Fatalf("plan %s state = %s after refused approvals", id, st)
		}
	}
	// Reject needs a reason.
	f.bob.want("POST", "/plans/"+bOnly+"/reject", map[string]any{"reason": " "}, http.StatusBadRequest)
	// bob's team owns every host of the b-only plan.
	p := asMap(t, f.bob.want("POST", "/plans/"+bOnly+"/approve", map[string]any{"start_after": T0.Add(time.Hour).Format(time.RFC3339)}, http.StatusOK).body)
	if str(p, "state") != "approved" || str(p, "approved_by") != "bob" || str(p, "start_after") == "" {
		t.Errorf("approved plan = %v", p)
	}
	f.bob.want("POST", "/plans/"+bOnly+"/approve", nil, http.StatusConflict)
	// start_after holds the first ring back.
	if st := hostStates(t, f.admin.getMap("/plans/"+bOnly))[f.h3]; st != "pending" {
		t.Errorf("host state before start_after = %s, want pending", st)
	}
	if !strings.Contains(fmt.Sprint(f.bob.getMap("/plans/" + bOnly)["audit"]), "plans/"+bOnly+"/approve") {
		t.Error("approval is not in the plan's audit trail")
	}
	f.admin.want("POST", "/plans/"+shared+"/reject", map[string]any{"reason": "maintenance freeze"}, http.StatusOK)
	if p := f.admin.getMap("/plans/" + shared); str(p, "state") != "rejected" || str(p, "reason") != "maintenance freeze" {
		t.Errorf("rejected plan = %v", p)
	}
	// A rejected upgrade is not planned again.
	f.resend(mH1)
	for _, p := range f.admin.getItems("/plans?state=needs-approval") {
		if str(p, "group") == "" && str(p, "package") == "glibc" {
			t.Errorf("the rejected glibc plan came back: %v", p)
		}
	}
}

func TestPolicyValidation(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	def := admin.getMap("/policy")
	bp, _ := def["by_priority"].(map[string]any)
	if str(bp, "urgent") != "approval" || str(bp, "high") != "approval" || str(bp, "normal") != "off" || num(t, def, "canary") != 1 {
		t.Fatalf("default policy = %v", def)
	}
	bad := []string{
		`null`, `[]`, `{`, `{"bogus":1}`, `{"canary":-1}`, `{"rings":[10,50]}`, `{"soak":"forever"}`,
		`{"by_priority":{"urgent":"yes"}}`, `{"by_priority":{"critical":"auto"}}`,
		`{"checks":[{"kind":"command","argv":["/bin/true"]}]}`,
		`{"checks":[{"kind":"http","url":"http://10.0.0.5/health"}]}`,
		`{"groups":{"pay":{"checks":[{"kind":"command","argv":["/bin/sh","-c","id"]}]}}}`,
		`{"groups":{"pay":{"window":{"days":["mon"],"start":"22:00","end":"05:00","tz":"Mars/Base"}}}}`,
		`{"canary":1,"canary":2}`,
	}
	for _, b := range bad {
		if r := admin.do("PUT", "/policy", []byte(b)); r.status != http.StatusBadRequest {
			t.Errorf("PUT /policy %s = %s, want 400", b, r)
		}
	}
	if got := admin.getMap("/policy"); fmt.Sprint(got) != fmt.Sprint(def) {
		t.Fatalf("a rejected policy changed the policy: %v", got)
	}
	f := newFleetOn(t, e, admin)
	good := map[string]any{"by_priority": map[string]any{"urgent": "auto"}, "soak": "15m", "canary": 2,
		"checks": []any{map[string]any{"kind": "http", "url": "http://127.0.0.1/health"}},
		"groups": map[string]any{"pay": map[string]any{"window": map[string]any{"days": []any{"mon", "tue"}, "start": "22:00", "end": "05:00", "tz": "Asia/Seoul"},
			"max_parallel": 5, "canary_hosts": []any{"pay-web-02"}}}}
	for _, c := range []*apiClient{f.alice, f.audrey, e.withToken(admin.apiToken("act")), e.withToken(admin.apiToken("read"))} {
		c.want("PUT", "/policy", good, http.StatusForbidden)
	}
	f.audrey.want("GET", "/policy", nil, http.StatusOK)
	f.alice.want("GET", "/policy", nil, http.StatusOK)
	saved := asMap(t, admin.want("PUT", "/policy", good, http.StatusOK).body)
	bp, _ = saved["by_priority"].(map[string]any)
	if str(saved, "soak") != "15m" || str(bp, "urgent") != "auto" || str(bp, "high") != "approval" {
		t.Errorf("saved policy = %v", saved)
	}
	if !strings.Contains(string(admin.want("GET", "/audit", nil, http.StatusOK).body), `"policy"`) {
		t.Error("policy change is not audited")
	}
}

// newFleetOn adds a remediator and an auditor to an existing environment.
func newFleetOn(t *testing.T, e *env, admin *apiClient) *fleet {
	t.Helper()
	f := &fleet{e: e, admin: admin, pw: map[string]string{}}
	f.teamA = admin.createTeam("team-a")
	f.pw["alice"] = admin.createUser("alice", "remediator", f.teamA)
	f.pw["audrey"] = admin.createUser("audrey", "auditor")
	f.alice = e.login("alice", f.pw["alice"])
	f.audrey = e.login("audrey", f.pw["audrey"])
	return f
}

func TestAutoPlansNeedApprovalForStatefulOrDisallowedHosts(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	fix := cleanDebian12(t)
	admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "auto", "high": "off"}}, http.StatusOK)
	for i, c := range []struct {
		group           string
		allow, stateful bool
	}{{"a", true, false}, {"b", false, false}, {"c", true, true}} {
		cfg := e.enroll(admin, c.group)
		e.patchInventory(cfg, fix, fmt.Sprintf("%032x", 0xb000+i), c.group+".example.test", c.allow, c.stateful)
	}
	want := map[string][]string{"a": {"approved", "running"}, "b": {"needs-approval"}, "c": {"needs-approval"}}
	for group, states := range want {
		ps := admin.getItems("/plans?group=" + group)
		if len(ps) != 1 || !contains(states, str(ps[0], "state")) {
			t.Errorf("group %s plans = %v, want state %v", group, ps, states)
		}
	}
	hosts := admin.hosts()
	for _, h := range hosts {
		p, _ := h["patch"].(map[string]any)
		if str(p, "engine") != "apt" {
			t.Errorf("host %s patch = %v", str(h, "hostname"), p)
		}
	}
}

func TestSigningKeyPersists(t *testing.T) {
	dir := t.TempDir()
	open := func() string {
		s, err := server.New(server.Config{DataDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return s.PublicKey()
	}
	first := open()
	if b, err := base64.StdEncoding.DecodeString(first); err != nil || len(b) != 32 {
		t.Fatalf("public key %q", first)
	}
	if second := open(); second != first {
		t.Fatal("the signing key changed on restart")
	}
	info, err := os.Stat(filepath.Join(dir, server.SigningKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("signing.key mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestOpenAPIDocumentsRolloutEndpoints(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/policy", "/plans", "/plans/{id}", "/plans/{id}/approve", "/plans/{id}/reject", "/plans/{id}/pause",
		"/plans/{id}/resume", "/plans/{id}/stop", "/emergency-stop", "/holds", "/holds/{id}", "/agent/jobs", "/agent/jobs/{id}", "/agent/jobs/{id}/events"} {
		if !strings.Contains(string(b), "\n  "+p+":") {
			t.Errorf("api/openapi.yaml does not document %s", p)
		}
	}
}

func TestPlanPauseResumeStop(t *testing.T) {
	r := newRolloutEnv(t, 2, "web")
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	first := r.jobOf(t, id, r.hosts[0].id)
	if first == "" {
		t.Fatal("no job sent to canary")
	}

	// Pause cancels unsent jobs and prevents polling agents from running them.
	if st := str(asMap(t, r.admin.want("POST", "/plans/"+id+"/pause", nil, http.StatusOK).body), "state"); st != "paused" {
		t.Fatalf("state after pause = %s, want paused", st)
	}
	if s := r.states(t, id)[r.hosts[0].id]; s != "pending" {
		t.Fatalf("canary state after pause = %s, want pending", s)
	}
	agent0 := r.e.withToken(r.hosts[0].cfg.Token)
	if st := str(asMap(t, agent0.want("GET", "/agent/jobs/"+first, nil, http.StatusOK).body), "state"); st != "cancelled" {
		t.Errorf("paused job claim = %s, want cancelled", st)
	}
	r.hosts[0].poll(t)
	if len(r.hosts[0].eng.requests()) != 0 {
		t.Fatal("canary ran a paused job")
	}

	// Resume sends a new job.
	r.admin.want("POST", "/plans/"+id+"/resume", nil, http.StatusOK)
	second := r.jobOf(t, id, r.hosts[0].id)
	if second == "" || second == first {
		t.Fatalf("job after resume = %q (first %q)", second, first)
	}

	// Stopping while the canary is running lets it finish but sends nothing to ring 1.
	r.hosts[0].eng.during = func() {
		r.admin.want("POST", "/plans/"+id+"/stop", map[string]any{"reason": "operator stop"}, http.StatusOK)
	}
	r.hosts[0].poll(t)
	p := r.plan(t, id)
	if str(p, "state") != "stopped" || str(p, "reason") != "operator stop" {
		t.Fatalf("stopped plan = %v", p)
	}
	st := hostStates(t, p)
	if st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "pending" {
		t.Fatalf("states after stop = %v, want host0 done and host1 pending", st)
	}
	r.admin.want("POST", "/plans/"+id+"/resume", nil, http.StatusConflict)
}

func TestExpiredJobMarksLostHaltsAndHolds(t *testing.T) {
	r := newRolloutEnv(t, 2, "web")
	id := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+id+"/approve", nil, http.StatusOK)
	h0 := r.hosts[0]
	job := r.jobOf(t, id, h0.id)

	// Past not_after (soak 1m + 1h grace): tick marks the host lost, halts and holds.
	r.e.clock.Set(T0.Add(2 * time.Hour))
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := str(r.plan(t, id), "state"); st != "halted" {
		t.Fatalf("plan state after expiry = %s, want halted", st)
	}
	if st := r.states(t, id)[h0.id]; st != "lost" {
		t.Fatalf("host0 state after expiry = %s, want lost", st)
	}
	holds := r.admin.getItems("/holds")
	if len(holds) != 1 || str(holds[0], "reason") != "lost" {
		t.Fatalf("holds after expiry = %v, want one lost hold", holds)
	}

	// A late report stores events without overwriting the host's lost state.
	ag := r.e.withToken(h0.cfg.Token)
	ag.want("POST", "/agent/jobs/"+job+"/events", map[string]any{
		"events": []any{map[string]any{"time": T0.Add(2 * time.Hour).Format(time.RFC3339), "step": "done", "status": "passed"}},
		"state":  "done",
	}, http.StatusOK)
	if st := r.states(t, id)[h0.id]; st != "lost" {
		t.Errorf("host0 state after late report = %s, want lost", st)
	}
}

func TestPolicyApprovedPlanDemotesOnHostChange(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	// T0 is Friday; a Monday-only window keeps the auto-approved plan waiting.
	admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "auto", "high": "off"},
		"groups": map[string]any{
			"pay": map[string]any{
				"window": map[string]any{"days": []any{"mon"}, "start": "22:00", "end": "23:00", "tz": "UTC"},
			},
		},
	}, http.StatusOK)
	cfg := e.enroll(admin, "pay")
	e.patchInventory(cfg, debian12, fmt.Sprintf("%032x", 0xc001), "pay-01.example.test", true, false)
	ps := admin.getItems("/plans?group=pay")
	if len(ps) != 1 || str(ps[0], "state") != "approved" {
		t.Fatalf("initial pay plan = %v, want approved", ps)
	}
	// Before the window opens, the host reports stateful: true; the policy-approved plan must require approval.
	e.clock.Set(T0.Add(5 * time.Minute))
	e.patchInventory(cfg, debian12, fmt.Sprintf("%032x", 0xc001), "pay-01.example.test", true, true)
	ps = admin.getItems("/plans?group=pay")
	if len(ps) != 1 || str(ps[0], "state") != "needs-approval" {
		t.Fatalf("pay plan after stateful=true = %v, want needs-approval", ps)
	}
}

func TestUnpatchableOnlyPlansDoNotRepeat(t *testing.T) {
	countAudit := func(admin *apiClient, action string) int {
		n := 0
		for _, ev := range admin.getItems("/audit") {
			if str(ev, "action") == action {
				n++
			}
		}
		return n
	}

	t.Run("auto policy with allow_patch true and engine none does not loop", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xe101)
		cfg1 := e.enroll(admin, "web")
		fix := cleanDebian12(t)
		e.patchInventoryWithEngine(cfg1, fix, m1, "web-noengine.example.test", true, false, "none")

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 || str(plans[0], "state") != "expired" {
			t.Fatalf("initial plans = %v, want 1 expired plan", plans)
		}
		if created, expired := countAudit(admin, "plan-created"), countAudit(admin, "plan-expired"); created != 1 || expired != 1 {
			t.Fatalf("initial audit counts plan-created=%d plan-expired=%d, want 1, 1", created, expired)
		}

		// Repeated ticks and inventories must not create new plans or audit rows.
		for i := 1; i <= 3; i++ {
			e.clock.Set(T0.Add(time.Duration(i) * 30 * time.Second))
			if err := e.srv.RolloutTick(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		e.clock.Set(T0.Add(5 * time.Minute))
		e.patchInventoryWithEngine(cfg1, fix, m1, "web-noengine.example.test", true, false, "none")

		if got := admin.getItems("/plans?group=web"); len(got) != 1 {
			t.Fatalf("plans after ticks and inventory = %d, want still 1 (%v)", len(got), got)
		}
		if created, expired := countAudit(admin, "plan-created"), countAudit(admin, "plan-expired"); created != 1 || expired != 1 {
			t.Fatalf("audit counts grew: plan-created=%d plan-expired=%d, want 1, 1", created, expired)
		}

		// Once the host becomes patchable, a new plan is created and runs cleanly.
		e.clock.Set(T0.Add(10 * time.Minute))
		e.patchInventoryWithEngine(cfg1, fix, m1, "web-noengine.example.test", true, false, "apt")
		plans = admin.getItems("/plans?group=web")
		if len(plans) != 2 || str(plans[0], "state") != "running" {
			t.Fatalf("plans after engine enabled = %v, want 2 with newest running", plans)
		}
		fh1 := e.fakeHost(t, cfg1, m1, "web-noengine.example.test")
		fh1.id = admin.hostIDByMachine(m1)
		fh1.poll(t)
		if st := str(admin.getMap("/plans/"+str(plans[0], "id")), "state"); st != "done" {
			t.Fatalf("new plan state = %s, want done", st)
		}
	})

	t.Run("approval policy with only unpatchable host does not repeat after approve", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		setTargets(t, admin, map[string]any{"kind": "webhook", "url": "https://hooks.example.test/services/" + secret(t), "lang": "en"})
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xe102)
		cfg1 := e.enroll(admin, "web")
		e.patchInventoryWithEngine(cfg1, debian12, m1, "web-noallow.example.test", false, false, "apt")

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 || str(plans[0], "state") != "needs-approval" {
			t.Fatalf("initial plans = %v, want 1 needs-approval plan", plans)
		}
		pid := str(plans[0], "id")
		eventually(t, "initial plan-needs-approval", func() bool {
			return len(e.rec.ofKind("plan-needs-approval")) == 1
		})

		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "expired" {
			t.Fatalf("state after approving unpatchable-only plan = %s, want expired", st)
		}

		for i := 1; i <= 3; i++ {
			e.clock.Set(T0.Add(time.Duration(i) * 30 * time.Second))
			if err := e.srv.RolloutTick(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		e.clock.Set(T0.Add(5 * time.Minute))
		e.patchInventoryWithEngine(cfg1, debian12, m1, "web-noallow.example.test", false, false, "apt")

		if got := admin.getItems("/plans?group=web"); len(got) != 1 {
			t.Fatalf("plans after approve + ticks = %d, want still 1 (%v)", len(got), got)
		}
		if n := len(e.rec.ofKind("plan-needs-approval")); n != 1 {
			t.Fatalf("plan-needs-approval notifications = %d, want 1", n)
		}
	})

	t.Run("mixed group finished done does not recreate plan for remaining unpatchable host", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		mOK, mOff := fmt.Sprintf("%032x", 0xe103), fmt.Sprintf("%032x", 0xe104)
		cfgOK := e.enroll(admin, "web")
		cfgOff := e.enroll(admin, "web")
		e.patchInventoryWithEngine(cfgOK, cleanDebian12(t), mOK, "web-ok.example.test", true, false, "apt")
		e.patchInventoryWithEngine(cfgOff, debian12, mOff, "web-off.example.test", false, false, "apt")

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fhOK := e.fakeHost(t, cfgOK, mOK, "web-ok.example.test")
		fhOK.id = admin.hostIDByMachine(mOK)
		fhOK.poll(t)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}

		e.clock.Set(T0.Add(30 * time.Second))
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.clock.Set(T0.Add(5 * time.Minute))
		e.patchInventoryWithEngine(cfgOK, upgradedDebian12(t), mOK, "web-ok.example.test", true, false, "apt")
		e.patchInventoryWithEngine(cfgOff, debian12, mOff, "web-off.example.test", false, false, "apt")
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}

		if got := admin.getItems("/plans?group=web"); len(got) != 1 {
			t.Fatalf("plans after done + ticks/inventories = %d, want still 1 (%v)", len(got), got)
		}
	})
}

func TestDeletedRemediatorApprovedPlanDemotesWhenHostJoins(t *testing.T) {
	t.Run("deleted remediator approval demotes when other team host joins", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		alicePW := secret(t)
		res := admin.want("POST", "/users", map[string]any{
			"name": "alice", "password": alicePW, "role": "remediator", "team_ids": []any{jsonID(teamA)},
		}, http.StatusCreated)
		aliceID := str(asMap(t, res.body), "id")
		alice := e.login("alice", alicePW)

		m1, m2 := fmt.Sprintf("%032x", 0xe201), fmt.Sprintf("%032x", 0xe202)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventory(cfg1, debian12, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		alice.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": T0.Add(time.Hour).Format(time.RFC3339),
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after alice approve = %s, want approved", st)
		}

		// Delete alice (approved_by_uid becomes NULL), then recreate a different admin with the same name.
		admin.want("DELETE", "/users/"+aliceID, nil, http.StatusNoContent)
		admin.want("POST", "/users", map[string]any{
			"name": "alice", "password": secret(t), "role": "admin", "team_ids": []any{},
		}, http.StatusCreated)

		// H2 (team B) joins: plan must still demote to needs-approval.
		e.clock.Set(T0.Add(10 * time.Minute))
		e.patchInventory(cfg2, debian12, m2, "web-b1.example.test", true, false)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "needs-approval" {
			t.Fatalf("state after other-team host joined deleted remediator's plan = %s, want needs-approval", st)
		}

		e.clock.Set(T0.Add(2 * time.Hour))
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(got) != 0 {
			t.Fatalf("H2 received jobs without re-approval: %v", got)
		}
	})

	t.Run("deleted admin approval stays approved when other team host joins", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		admin2PW := secret(t)
		res := admin.want("POST", "/users", map[string]any{
			"name": "admin2", "password": admin2PW, "role": "admin", "team_ids": []any{},
		}, http.StatusCreated)
		admin2ID := str(asMap(t, res.body), "id")
		admin2 := e.login("admin2", admin2PW)

		m1, m2 := fmt.Sprintf("%032x", 0xe211), fmt.Sprintf("%032x", 0xe212)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventory(cfg1, debian12, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		admin2.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": T0.Add(time.Hour).Format(time.RFC3339),
		}, http.StatusOK)
		admin.want("DELETE", "/users/"+admin2ID, nil, http.StatusNoContent)

		e.clock.Set(T0.Add(10 * time.Minute))
		e.patchInventory(cfg2, debian12, m2, "web-b1.example.test", true, false)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after other-team host joined deleted admin's plan = %s, want approved", st)
		}
	})
}
