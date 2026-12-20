package server_test

// Regression tests for the first M3b review findings
// (review-input/m3b-review1-findings.md) and the rules added after it
// (review-input/m3-patch.md, "Rules added after the first M3b review").

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/patch"
)

// patchInventoryWithEngine sends a fixture inventory with explicit M3b patch
// fields, including engine ("apt", "dnf", "yum" or "none").
func (e *env) patchInventoryWithEngine(cfg agent.Config, h hostFixture, machineID, hostname string, allow, stateful bool, engine string) {
	e.t.Helper()
	m := payloadMap(e.t, h, machineID, hostname)
	m["patch"] = map[string]any{"allow_patch": allow, "stateful": stateful, "engine": engine}
	if err := e.trySend(cfg, toPayload(e.t, m)); err != nil {
		e.t.Fatalf("agent.Send %s: %v", hostname, err)
	}
}

func findPlanByPackage(t *testing.T, plans []map[string]any, group, pkg string) map[string]any {
	t.Helper()
	for _, p := range plans {
		if str(p, "group") == group && str(p, "package") == pkg {
			return p
		}
	}
	t.Fatalf("no plan for group %q package %q in %v", group, pkg, plans)
	return nil
}

func hostEntry(t *testing.T, p map[string]any, hostID string) map[string]any {
	t.Helper()
	for _, h := range toItems(t, p["hosts"]) {
		if str(h, "host_id") == hostID {
			return h
		}
	}
	t.Fatalf("host %s not found in plan %v", hostID, p["id"])
	return nil
}

// Defect 1 & rule "Joining an approved plan":
// A host that joins a plan after it was approved by a remediator and does not
// belong to that remediator's teams sets the plan back to needs-approval
// (already running jobs continue; nothing new is sent until approved again).
// Approvals by an admin, by policy, or when a same-team host joins are not
// affected.
func TestRemediatorApprovedPlanDemotesWhenOtherTeamHostJoins(t *testing.T) {
	t.Run("approved plan demotes when other team host joins", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		alicePW := admin.createUser("alice", "remediator", teamA)
		alice := e.login("alice", alicePW)

		// H1 (team A) has glibc finding; H2 (team B) starts already patched.
		m1, m2 := fmt.Sprintf("%032x", 0xd101), fmt.Sprintf("%032x", 0xd102)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventory(cfg1, debian12, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		p := findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc")
		pid := str(p, "id")
		if str(p, "state") != "needs-approval" {
			t.Fatalf("initial plan state = %s, want needs-approval", str(p, "state"))
		}

		// alice owns every host in P={H1}, so approval with start_after succeeds.
		alice.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": T0.Add(time.Hour).Format(time.RFC3339),
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after alice approve = %s, want approved", st)
		}

		// H2 (team B, allow_patch=true, stateful=false) now reports the glibc finding.
		e.clock.Set(T0.Add(10 * time.Minute))
		e.patchInventory(cfg2, debian12, m2, "web-b1.example.test", true, false)

		p = admin.getMap("/plans/" + pid)
		if str(p, "state") != "needs-approval" {
			t.Fatalf("plan state after other-team host joined = %s, want needs-approval", str(p, "state"))
		}
		st := hostStates(t, p)
		if st[h1] != "pending" || st[h2] != "pending" {
			t.Fatalf("host states = %v, want both pending", st)
		}

		// Even past start_after, nothing is sent while the plan needs approval.
		e.clock.Set(T0.Add(2 * time.Hour))
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(got) != 0 {
			t.Fatalf("H2 received jobs without approval: %v", got)
		}
		if st := hostStates(t, admin.getMap("/plans/"+pid)); st[h1] != "pending" || st[h2] != "pending" {
			t.Fatalf("host states after tick = %v, want both pending", st)
		}

		// alice can no longer approve because H2 belongs to team B.
		alice.want("POST", "/plans/"+pid+"/approve", nil, http.StatusForbidden)
	})

	t.Run("running plan demotes while running job continues and nothing new is sent", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		alicePW := admin.createUser("alice", "remediator", teamA)
		alice := e.login("alice", alicePW)

		m1, m2 := fmt.Sprintf("%032x", 0xd111), fmt.Sprintf("%032x", 0xd112)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		fix := cleanDebian12(t)
		e.patchInventory(cfg1, fix, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		alice.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		p := admin.getMap("/plans/" + pid)
		if str(p, "state") != "running" {
			t.Fatalf("state after approve = %s, want running", str(p, "state"))
		}
		job1 := str(hostEntry(t, p, h1), "job_id")
		if job1 == "" {
			t.Fatal("H1 did not receive a job after approval")
		}

		// H1 claims job1 so it is already running.
		ag1 := e.withToken(cfg1.Token)
		if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("H1 claim = %s, want running", st)
		}

		// H2 (team B) joins the running plan -> plan goes back to needs-approval.
		e.clock.Set(T0.Add(2 * time.Minute))
		e.patchInventory(cfg2, fix, m2, "web-b1.example.test", true, false)

		p = admin.getMap("/plans/" + pid)
		if str(p, "state") != "needs-approval" {
			t.Fatalf("plan state after H2 joined = %s, want needs-approval", str(p, "state"))
		}
		st := hostStates(t, p)
		if st[h1] != "running" || st[h2] != "pending" {
			t.Fatalf("host states after join = %v, want H1 running and H2 pending", st)
		}

		// Already-running job1 finishes normally and is accepted.
		ag1.want("POST", "/agent/jobs/"+job1+"/events", map[string]any{
			"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000200Z-00000001",
		}, http.StatusOK)

		// Nothing new is sent to H2 until approved again.
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		p = admin.getMap("/plans/" + pid)
		if str(p, "state") != "needs-approval" {
			t.Fatalf("plan state after H1 done = %s, want needs-approval", str(p, "state"))
		}
		if st := hostStates(t, p); st[h1] != "done" || st[h2] != "pending" {
			t.Fatalf("host states after H1 done = %v, want H1 done and H2 pending", st)
		}
		fh2 := e.fakeHost(t, cfg2, m2, "web-b1.example.test")
		fh2.id = h2
		fh2.poll(t)
		if len(fh2.eng.requests()) != 0 {
			t.Fatalf("H2 ran %d jobs before re-approval", len(fh2.eng.requests()))
		}

		// Admin approves again -> H2 receives its job and the plan finishes.
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh2.poll(t)
		if len(fh2.eng.requests()) != 1 {
			t.Fatalf("H2 ran %d jobs after admin re-approval, want 1", len(fh2.eng.requests()))
		}
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("final plan state = %s, want done", st)
		}
	})

	t.Run("same team host joining remediator-approved plan stays approved", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		alicePW := admin.createUser("alice", "remediator", teamA)
		alice := e.login("alice", alicePW)

		m1, m2 := fmt.Sprintf("%032x", 0xd121), fmt.Sprintf("%032x", 0xd122)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventory(cfg1, debian12, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-a2.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		alice.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": T0.Add(time.Hour).Format(time.RFC3339),
		}, http.StatusOK)

		e.clock.Set(T0.Add(5 * time.Minute))
		e.patchInventory(cfg2, debian12, m2, "web-a2.example.test", true, false)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after same-team host joined = %s, want approved", st)
		}
	})

	t.Run("admin-approved and policy-approved plans are unaffected", func(t *testing.T) {
		for _, mode := range []string{"admin", "policy"} {
			t.Run(mode, func(t *testing.T) {
				e := newEnv(t)
				admin := e.admin()
				prioMode := "approval"
				if mode == "policy" {
					prioMode = "auto"
				}
				// T0 is Friday; Monday window keeps auto-approved plan in "approved" state.
				admin.want("PUT", "/policy", map[string]any{
					"by_priority": map[string]any{"urgent": prioMode, "high": "off"},
					"groups": map[string]any{
						"web": map[string]any{
							"window": map[string]any{"days": []any{"mon"}, "start": "22:00", "end": "23:00", "tz": "UTC"},
						},
					},
				}, http.StatusOK)

				teamA := admin.createTeam("team-a")
				teamB := admin.createTeam("team-b")
				m1, m2 := fmt.Sprintf("%032x", 0xd131), fmt.Sprintf("%032x", 0xd132)
				cfg1 := e.enroll(admin, "web")
				cfg2 := e.enroll(admin, "web")
				e.patchInventory(cfg1, debian12, m1, "web-a1.example.test", true, false)
				e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
				h1 := admin.hostIDByMachine(m1)
				h2 := admin.hostIDByMachine(m2)
				admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
				admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

				pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
				if mode == "admin" {
					admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
				}
				if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
					t.Fatalf("plan state before join = %s, want approved", st)
				}

				e.clock.Set(T0.Add(5 * time.Minute))
				e.patchInventory(cfg2, debian12, m2, "web-b1.example.test", true, false)
				if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
					t.Fatalf("%s-approved plan state after other-team host joined = %s, want approved", mode, st)
				}
			})
		}
	})
}

// Defect 2 & rule "Long event fields":
// Long event fields are truncated by the server (detail 4096 bytes, each param
// 512 bytes, at most 16 params, marker "…" at the cut) and the report is
// accepted; a final state is never rejected because of event size.
func TestLongEventFieldsTruncatedAndAccepted(t *testing.T) {
	t.Run("done report with 10 KB detail, 20 x 2 KB params and UTF-8 detail", func(t *testing.T) {
		r := newRolloutEnv(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h := r.hosts[0]
		jobID := r.jobOf(t, pid, h.id)
		ag := r.e.withToken(h.cfg.Token)
		if st := str(asMap(t, ag.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("claim = %s, want running", st)
		}

		longDetail := strings.Repeat("d", 10*1024)
		longParams := make([]string, 20)
		for i := range longParams {
			longParams[i] = fmt.Sprintf("p%02d-%s", i, strings.Repeat("x", 2*1024))
		}
		utf8Detail := strings.Repeat("가", 2000) // 6000 bytes (3 bytes per rune)
		utf8Param := strings.Repeat("한", 300)   // 900 bytes

		ag.want("POST", "/agent/jobs/"+jobID+"/events", map[string]any{
			"events": []any{
				map[string]any{
					"time":       T0.Add(time.Second).Format(time.RFC3339Nano),
					"step":       "installing",
					"status":     "passed",
					"detail_key": "patch.commandExit",
					"params":     longParams,
					"detail":     longDetail,
				},
				map[string]any{
					"time":       T0.Add(2 * time.Second).Format(time.RFC3339Nano),
					"step":       "checking",
					"status":     "passed",
					"detail_key": "patch.commandExit",
					"params":     []string{utf8Param},
					"detail":     utf8Detail,
				},
			},
			"state": "done",
			"tx":    "20261218T000002Z-00000001",
		}, http.StatusOK)

		p := r.plan(t, pid)
		if str(p, "state") != "done" {
			t.Fatalf("plan state = %s, want done", str(p, "state"))
		}
		he := hostEntry(t, p, h.id)
		if str(he, "state") != "done" || str(he, "tx_id") != "20261218T000002Z-00000001" {
			t.Fatalf("host after report = %v", he)
		}
		if holds := r.admin.getItems("/holds"); len(holds) != 0 {
			t.Fatalf("unexpected holds = %v", holds)
		}

		events := toItems(t, p["events"])
		if len(events) != 2 {
			t.Fatalf("stored events = %d, want 2", len(events))
		}

		// Event 0: 10 KB ASCII detail and 20 x 2 KB params.
		d0 := str(events[0], "detail")
		if len(d0) == 0 || len(d0) > 4096 || !utf8.ValidString(d0) || !strings.HasSuffix(d0, "…") || !strings.HasPrefix(d0, "dddd") {
			t.Errorf("event 0 detail len=%d valid=%v suffix=%q", len(d0), utf8.ValidString(d0), d0[max(0, len(d0)-6):])
		}
		p0, _ := events[0]["params"].([]any)
		if len(p0) != 16 {
			t.Fatalf("event 0 params count = %d, want 16", len(p0))
		}
		for i, raw := range p0 {
			ps, _ := raw.(string)
			if len(ps) == 0 || len(ps) > 512 || !utf8.ValidString(ps) || !strings.HasSuffix(ps, "…") {
				t.Errorf("event 0 param[%d] len=%d valid=%v", i, len(ps), utf8.ValidString(ps))
			}
		}

		// Event 1: multi-byte UTF-8 detail and param truncated on rune boundaries.
		d1 := str(events[1], "detail")
		if len(d1) == 0 || len(d1) > 4096 || !utf8.ValidString(d1) || !strings.HasSuffix(d1, "…") || !strings.HasPrefix(d1, "가") {
			t.Errorf("event 1 utf8 detail len=%d valid=%v", len(d1), utf8.ValidString(d1))
		}
		p1, _ := events[1]["params"].([]any)
		if len(p1) != 1 {
			t.Fatalf("event 1 params count = %d, want 1", len(p1))
		}
		ps1, _ := p1[0].(string)
		if len(ps1) == 0 || len(ps1) > 512 || !utf8.ValidString(ps1) || !strings.HasSuffix(ps1, "…") || !strings.HasPrefix(ps1, "한") {
			t.Errorf("event 1 utf8 param len=%d valid=%v", len(ps1), utf8.ValidString(ps1))
		}
	})

	t.Run("rolled-back report with oversized fields preserves rolled-back state", func(t *testing.T) {
		r := newRolloutEnv(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h := r.hosts[0]
		jobID := r.jobOf(t, pid, h.id)
		ag := r.e.withToken(h.cfg.Token)
		ag.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK)

		ag.want("POST", "/agent/jobs/"+jobID+"/events", map[string]any{
			"events": []any{map[string]any{
				"time":   T0.Add(time.Second).Format(time.RFC3339Nano),
				"step":   "rolled-back",
				"status": "failed",
				"params": []string{strings.Repeat("e", 2*1024)},
				"detail": strings.Repeat("r", 10*1024),
			}},
			"state": "rolled-back",
			"tx":    "20261218T000003Z-00000002",
		}, http.StatusOK)

		p := r.plan(t, pid)
		if str(p, "state") != "halted" {
			t.Fatalf("plan state = %s, want halted", str(p, "state"))
		}
		if st := hostStates(t, p)[h.id]; st != "rolled-back" {
			t.Fatalf("host state = %s, want rolled-back (not lost)", st)
		}
		holds := r.admin.getItems("/holds")
		if len(holds) != 1 || str(holds[0], "reason") != "rolled-back" {
			t.Fatalf("holds = %v, want one hold with reason rolled-back", holds)
		}
	})
}

// Defect 3 & rule "Claim re-checks":
// GET /agent/jobs/{id} answers cancelled (and the job becomes cancelled, host
// pending again) when the emergency stop is on, the plan is not running, the
// group window is closed, or start_after is in the future.
func TestClaimRechecksAnswerCancelled(t *testing.T) {
	t.Run("outside maintenance window", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "pay")
		// Thu 22:00 - Fri 05:00 Asia/Seoul. 2026-12-17T19:59:00Z = Fri 04:59 KST (inside).
		r.e.clock.Set(time.Date(2026, 12, 17, 19, 59, 0, 0, time.UTC))
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "15m",
			"groups": map[string]any{
				"pay": map[string]any{
					"window": map[string]any{
						"days":  []any{"mon", "tue", "wed", "thu"},
						"start": "22:00",
						"end":   "05:00",
						"tz":    "Asia/Seoul",
					},
				},
			},
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "pay", "glibc"), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		jobID := r.jobOf(t, pid, h0.id)
		if jobID == "" {
			t.Fatal("canary did not get a job inside the window")
		}

		// Advance past 05:00 KST (Fri 05:10 KST = 2026-12-17T20:10:00Z), still before not_after (06:14 KST).
		r.e.clock.Set(time.Date(2026, 12, 17, 20, 10, 0, 0, time.UTC))
		ag0 := r.e.withToken(h0.cfg.Token)
		claim := asMap(t, ag0.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim outside window = %v, want cancelled", claim)
		}
		he := hostEntry(t, r.plan(t, pid), h0.id)
		if str(he, "state") != "pending" || str(he, "job_id") != "" {
			t.Fatalf("host after cancelled claim = %v, want pending with no job_id", he)
		}
		if list := ag0.getItems("/agent/jobs"); len(list) != 0 {
			t.Fatalf("cancelled job still listed: %v", list)
		}
	})

	t.Run("emergency stop on", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		jobID := r.jobOf(t, pid, h0.id)

		r.admin.want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "incident"}, http.StatusOK)
		ag0 := r.e.withToken(h0.cfg.Token)
		claim := asMap(t, ag0.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim with emergency stop = %v, want cancelled", claim)
		}
		if st := r.states(t, pid)[h0.id]; st != "pending" {
			t.Fatalf("host state = %s, want pending", st)
		}
	})

	t.Run("plan paused", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		jobID := r.jobOf(t, pid, h0.id)

		r.admin.want("POST", "/plans/"+pid+"/pause", nil, http.StatusOK)
		ag0 := r.e.withToken(h0.cfg.Token)
		claim := asMap(t, ag0.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim when plan paused = %v, want cancelled", claim)
		}
		if st := r.states(t, pid)[h0.id]; st != "pending" {
			t.Fatalf("host state = %s, want pending", st)
		}
	})

	t.Run("plan back to needs-approval", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)
		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		alice := e.login("alice", admin.createUser("alice", "remediator", teamA))

		m1, m2 := fmt.Sprintf("%032x", 0xd201), fmt.Sprintf("%032x", 0xd202)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		fix := cleanDebian12(t)
		e.patchInventory(cfg1, fix, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		alice.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		job1 := str(hostEntry(t, admin.getMap("/plans/"+pid), h1), "job_id")
		if job1 == "" {
			t.Fatal("H1 did not get a job")
		}

		// H2 joins before H1 claims job1 -> plan goes back to needs-approval.
		e.clock.Set(T0.Add(time.Minute))
		e.patchInventory(cfg2, fix, m2, "web-b1.example.test", true, false)

		ag1 := e.withToken(cfg1.Token)
		claim := asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim when plan is needs-approval = %v, want cancelled", claim)
		}
		if st := hostStates(t, admin.getMap("/plans/"+pid))[h1]; st != "pending" {
			t.Fatalf("H1 state = %s, want pending", st)
		}
	})

	t.Run("start_after in future", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "web")
		pid := str(r.start(t), "id")
		startAt := T0.Add(2 * time.Hour)
		r.admin.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": startAt.Format(time.RFC3339),
		}, http.StatusOK)

		// Reach start_after so the canary job is sent.
		r.e.clock.Set(startAt)
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		h0 := r.hosts[0]
		jobID := r.jobOf(t, pid, h0.id)
		if jobID == "" {
			t.Fatal("canary did not get a job at start_after")
		}

		// Simulate clock before start_after while job is still sent and before not_after.
		r.e.clock.Set(startAt.Add(-2 * time.Minute))
		ag0 := r.e.withToken(h0.cfg.Token)
		claim := asMap(t, ag0.want("GET", "/agent/jobs/"+jobID, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim with start_after in future = %v, want cancelled", claim)
		}
		he := hostEntry(t, r.plan(t, pid), h0.id)
		if str(he, "state") != "pending" || str(he, "job_id") != "" {
			t.Fatalf("host after cancelled claim = %v, want pending with no job_id", he)
		}
	})
}

// Defect 5 & rule "Audit detail":
// Audit detail records on/off and reason for emergency stop, host_id/package/
// plan_id for hold release, the new policy for policy change, and plan id/new
// state/reason for every plan action.
func TestAuditDetailsForRolloutWrites(t *testing.T) {
	r := newRolloutEnv(t, 2, "web")

	// Also enroll one host in group "other" so we have a second plan to reject.
	mOther := fmt.Sprintf("%032x", 0xd501)
	cfgOther := r.e.enroll(r.admin, "other")
	r.e.patchInventory(cfgOther, debian12, mOther, "other-01.example.test", true, false)

	// 1. Policy change: audit detail must contain the new policy.
	r.admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "approval", "high": "off"},
		"canary":      1,
		"rings":       []int{50, 100},
		"soak":        "15m",
	}, http.StatusOK)

	webPlan := findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc")
	webID := str(webPlan, "id")
	otherPlan := findPlanByPackage(t, r.admin.getItems("/plans"), "other", "glibc")
	otherID := str(otherPlan, "id")

	// 2. Plan actions: approve, pause, resume, stop (with reason), reject (with reason).
	r.admin.want("POST", "/plans/"+webID+"/approve", nil, http.StatusOK)
	r.admin.want("POST", "/plans/"+webID+"/pause", nil, http.StatusOK)
	r.admin.want("POST", "/plans/"+webID+"/resume", nil, http.StatusOK)

	// Cause a rollback on canary to produce a hold, then stop the halted plan.
	r.hosts[0].eng.state = patch.StateRolledBack
	r.hosts[0].poll(t)
	holds := r.admin.getItems("/holds")
	if len(holds) != 1 {
		t.Fatalf("holds = %v, want 1", holds)
	}
	holdID := str(holds[0], "id")

	r.admin.want("POST", "/plans/"+webID+"/stop", map[string]any{"reason": "operator stop 99"}, http.StatusOK)
	r.admin.want("POST", "/plans/"+otherID+"/reject", map[string]any{"reason": "change freeze"}, http.StatusOK)

	// 3. Hold release: DELETE /holds/{id}.
	r.admin.want("DELETE", "/holds/"+holdID, nil, http.StatusNoContent)

	// 4. Emergency stop on and off.
	r.admin.want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "incident 42"}, http.StatusOK)
	r.admin.want("POST", "/emergency-stop", map[string]any{"on": false, "reason": "resolved 42"}, http.StatusOK)

	audit := r.admin.getItems("/audit")
	findAudit := func(action, target string) []map[string]any {
		var out []map[string]any
		for _, ev := range audit {
			if str(ev, "action") == action && str(ev, "target") == target {
				out = append(out, ev)
			}
		}
		return out
	}
	parseDetail := func(ev map[string]any) map[string]any {
		t.Helper()
		raw := str(ev, "detail")
		if raw == "" || raw == "{}" {
			t.Fatalf("audit %s %s has empty detail %q", str(ev, "action"), str(ev, "target"), raw)
		}
		return asMap(t, []byte(raw))
	}
	planIDOf := func(d map[string]any) string {
		if s := str(d, "plan_id"); s != "" {
			return s
		}
		return str(d, "id")
	}

	// Verify PUT /policy audit detail has the new policy.
	polAudits := findAudit("PUT", "policy")
	if len(polAudits) == 0 {
		t.Fatal("missing PUT policy audit entry")
	}
	if str(polAudits[0], "actor") != "admin" {
		t.Errorf("PUT policy actor = %q, want admin", str(polAudits[0], "actor"))
	}
	polDetail := parseDetail(polAudits[0])
	polObj := polDetail
	if nested, ok := polDetail["policy"].(map[string]any); ok {
		polObj = nested
	}
	bp, _ := polObj["by_priority"].(map[string]any)
	if str(polObj, "soak") != "15m" || str(bp, "urgent") != "approval" || str(bp, "high") != "off" {
		t.Errorf("PUT policy audit detail = %v, want new policy fields (soak=15m, by_priority)", polDetail)
	}

	// Verify plan action audit details (plan id, new state, reason).
	planChecks := []struct {
		target string
		planID string
		states []string
		reason string
	}{
		{"plans/" + webID + "/approve", webID, []string{"approved", "running"}, ""},
		{"plans/" + webID + "/pause", webID, []string{"paused"}, ""},
		{"plans/" + webID + "/resume", webID, []string{"approved", "running"}, ""},
		{"plans/" + webID + "/stop", webID, []string{"stopped"}, "operator stop 99"},
		{"plans/" + otherID + "/reject", otherID, []string{"rejected"}, "change freeze"},
	}
	for _, tc := range planChecks {
		evs := findAudit("POST", tc.target)
		if len(evs) == 0 {
			t.Errorf("missing audit entry for POST %s", tc.target)
			continue
		}
		d := parseDetail(evs[0])
		if got := planIDOf(d); got != tc.planID {
			t.Errorf("POST %s audit detail plan id = %q, want %q (detail=%v)", tc.target, got, tc.planID, d)
		}
		if got := str(d, "state"); !contains(tc.states, got) {
			t.Errorf("POST %s audit detail state = %q, want one of %v (detail=%v)", tc.target, got, tc.states, d)
		}
		if tc.reason != "" && str(d, "reason") != tc.reason {
			t.Errorf("POST %s audit detail reason = %q, want %q (detail=%v)", tc.target, str(d, "reason"), tc.reason, d)
		}
	}

	// Verify DELETE /holds/{id} audit detail has host_id, package, plan_id.
	holdAudits := findAudit("DELETE", "holds/"+holdID)
	if len(holdAudits) != 1 {
		t.Fatalf("DELETE holds/%s audit entries = %d, want 1", holdID, len(holdAudits))
	}
	hd := parseDetail(holdAudits[0])
	if str(hd, "host_id") != r.hosts[0].id || str(hd, "package") != "glibc" || str(hd, "plan_id") != webID {
		t.Errorf("DELETE hold audit detail = %v, want host_id=%s package=glibc plan_id=%s", hd, r.hosts[0].id, webID)
	}

	// Verify POST /emergency-stop audit details for both on=true and on=false.
	emAudits := findAudit("POST", "emergency-stop")
	if len(emAudits) < 2 {
		t.Fatalf("POST emergency-stop audit entries = %d, want >= 2", len(emAudits))
	}
	// GET /audit is ordered newest first (id DESC).
	offDetail := parseDetail(emAudits[0])
	onDetail := parseDetail(emAudits[1])
	if onVal, ok := onDetail["on"].(bool); !ok || !onVal || str(onDetail, "reason") != "incident 42" {
		t.Errorf("emergency-stop on audit detail = %v, want on=true reason='incident 42'", onDetail)
	}
	if offVal, ok := offDetail["on"].(bool); !ok || offVal || str(offDetail, "reason") != "resolved 42" {
		t.Errorf("emergency-stop off audit detail = %v, want on=false reason='resolved 42'", offDetail)
	}
}

// Defect 7 & rule "Hosts that cannot take jobs":
// Hosts with allow_patch=false, engine="none", or pre-M3b agents (no patch
// info) are put in the plan as skipped with reason patch.reason.notEnabled;
// they get no job and do not halt the plan.
func TestHostsThatCannotTakeJobsAreSkipped(t *testing.T) {
	t.Run("mixed group skips unpatchable hosts and finishes cleanly", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		setTargets(t, admin, map[string]any{"kind": "webhook", "url": "https://hooks.example.test/services/" + secret(t), "lang": "en"})
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "off"},
		}, http.StatusOK)

		mOK := fmt.Sprintf("%032x", 0xd701)
		mNoAllow := fmt.Sprintf("%032x", 0xd702)
		mNoEngine := fmt.Sprintf("%032x", 0xd703)
		mPreM3b := fmt.Sprintf("%032x", 0xd704)

		cfgOK := e.enroll(admin, "web")
		cfgNoAllow := e.enroll(admin, "web")
		cfgNoEngine := e.enroll(admin, "web")
		cfgPreM3b := e.enroll(admin, "web")

		e.patchInventoryWithEngine(cfgOK, cleanDebian12(t), mOK, "web-ok.example.test", true, false, "apt")
		e.patchInventoryWithEngine(cfgNoAllow, debian12, mNoAllow, "web-noallow.example.test", false, false, "apt")
		e.patchInventoryWithEngine(cfgNoEngine, debian12, mNoEngine, "web-noengine.example.test", true, false, "none")
		e.sendInventory(cfgPreM3b, debian12, mPreM3b, "web-old.example.test") // pre-M3b: no patch object

		hOK := admin.hostIDByMachine(mOK)
		hNoAllow := admin.hostIDByMachine(mNoAllow)
		hNoEngine := admin.hostIDByMachine(mNoEngine)
		hPreM3b := admin.hostIDByMachine(mPreM3b)

		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		p := admin.getMap("/plans/" + pid)
		if str(hostEntry(t, p, hOK), "state") != "pending" {
			t.Fatalf("patchable host = %v, want pending", hostEntry(t, p, hOK))
		}
		for _, hid := range []string{hNoAllow, hNoEngine, hPreM3b} {
			he := hostEntry(t, p, hid)
			if str(he, "state") != "skipped" {
				t.Errorf("unpatchable host %s state = %q, want skipped", hid, str(he, "state"))
			}
			if str(he, "reason") != "patch.reason.notEnabled" {
				t.Errorf("unpatchable host %s reason = %q, want patch.reason.notEnabled", hid, str(he, "reason"))
			}
		}

		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		// Unpatchable hosts must never receive jobs.
		for name, tok := range map[string]string{
			"noAllow":  cfgNoAllow.Token,
			"noEngine": cfgNoEngine.Token,
			"preM3b":   cfgPreM3b.Token,
		} {
			if jobs := e.withToken(tok).getItems("/agent/jobs"); len(jobs) != 0 {
				t.Fatalf("%s received jobs %v, want none", name, jobs)
			}
		}

		// Patchable host runs and finishes the plan.
		fhOK := e.fakeHost(t, cfgOK, mOK, "web-ok.example.test")
		fhOK.id = hOK
		fhOK.poll(t)

		// Advancing past not_after must not mark skipped hosts as lost or halt.
		e.clock.Set(T0.Add(2 * time.Hour))
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		p = admin.getMap("/plans/" + pid)
		if str(p, "state") != "done" {
			t.Fatalf("plan state = %s, want done", str(p, "state"))
		}
		if st := hostStates(t, p); st[hOK] != "done" || st[hNoAllow] != "skipped" || st[hNoEngine] != "skipped" || st[hPreM3b] != "skipped" {
			t.Fatalf("final host states = %v", st)
		}
		if holds := admin.getItems("/holds"); len(holds) != 0 {
			t.Fatalf("holds = %v, want none", holds)
		}
		if halts := e.rec.ofKind("rollout-halted"); len(halts) != 0 {
			t.Fatalf("rollout-halted notifications = %d, want 0", len(halts))
		}
	})

	t.Run("unpatchable host joining active plan is skipped and does not halt", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1, m2 := fmt.Sprintf("%032x", 0xd711), fmt.Sprintf("%032x", 0xd712)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventoryWithEngine(cfg1, cleanDebian12(t), m1, "web-1.example.test", true, false, "apt")
		e.patchInventoryWithEngine(cfg2, upgradedDebian12(t), m2, "web-2.example.test", true, false, "none")
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		// H2 (engine=none) now develops the finding and joins the running plan.
		e.clock.Set(T0.Add(2 * time.Minute))
		e.patchInventoryWithEngine(cfg2, debian12, m2, "web-2.example.test", true, false, "none")

		he2 := hostEntry(t, admin.getMap("/plans/"+pid), h2)
		if str(he2, "state") != "skipped" || str(he2, "reason") != "patch.reason.notEnabled" {
			t.Fatalf("joined unpatchable host = %v, want skipped with patch.reason.notEnabled", he2)
		}
		if jobs := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("joined engine=none host received jobs %v", jobs)
		}

		fh1 := e.fakeHost(t, cfg1, m1, "web-1.example.test")
		fh1.id = h1
		fh1.poll(t)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}
	})
}

// Weak test strengthening:
// Halt cancels still-sent jobs in the same ring of the same plan while
// leaving already-running jobs in that ring untouched.
func TestHaltCancelsStillSentJobInSameRing(t *testing.T) {
	r := newRolloutEnv(t, 5, "web")
	// 5 hosts with canary=1 and rings=[60, 100]: ring 0=[h0], ring 1=[h1, h2, h3], ring 2=[h4].
	r.admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "approval", "high": "off"},
		"canary":      1,
		"rings":       []int{60, 100},
		"soak":        "1m",
	}, http.StatusOK)
	p := findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc")
	pid := str(p, "id")
	wantRings := fmt.Sprintf("%s|%s,%s,%s|%s", r.hosts[0].id, r.hosts[1].id, r.hosts[2].id, r.hosts[3].id, r.hosts[4].id)
	if got := ringsOf(p); got != wantRings {
		t.Fatalf("rings = %s, want %s", got, wantRings)
	}

	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	r.hosts[0].poll(t) // ring 0 done -> ring 1 (h1, h2, h3) all get sent jobs

	st := r.states(t, pid)
	for _, i := range []int{1, 2, 3} {
		if st[r.hosts[i].id] != "sent" {
			t.Fatalf("ring 1 host %d state = %s, want sent", i, st[r.hosts[i].id])
		}
	}
	job2 := r.jobOf(t, pid, r.hosts[2].id)
	job3 := r.jobOf(t, pid, r.hosts[3].id)

	// h2 claims job2 so h2 is running, while h3 stays sent.
	ag2 := r.e.withToken(r.hosts[2].cfg.Token)
	if s := str(asMap(t, ag2.want("GET", "/agent/jobs/"+job2, nil, http.StatusOK).body), "state"); s != "running" {
		t.Fatalf("h2 claim = %s, want running", s)
	}

	// h1 fails with rolled-back -> plan halts, h3's still-sent job is cancelled, h2 stays running.
	r.hosts[1].eng.state = patch.StateRolledBack
	r.hosts[1].poll(t)

	p = r.plan(t, pid)
	if str(p, "state") != "halted" {
		t.Fatalf("plan state = %s, want halted", str(p, "state"))
	}
	st = hostStates(t, p)
	if st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "rolled-back" || st[r.hosts[2].id] != "running" ||
		st[r.hosts[3].id] != "pending" || st[r.hosts[4].id] != "pending" {
		t.Fatalf("host states after halt = %v, want h0=done h1=rolled-back h2=running h3=pending h4=pending", st)
	}

	ag3 := r.e.withToken(r.hosts[3].cfg.Token)
	if s := str(asMap(t, ag3.want("GET", "/agent/jobs/"+job3, nil, http.StatusOK).body), "state"); s != "cancelled" {
		t.Fatalf("h3 cancelled job claim = %s, want cancelled", s)
	}
	r.hosts[3].poll(t)
	if len(r.hosts[3].eng.requests()) != 0 {
		t.Fatal("h3 ran a job that was cancelled by halt")
	}

	// h2 (already running) finishes normally without un-halting the plan.
	ag2.want("POST", "/agent/jobs/"+job2+"/events", map[string]any{
		"events": []any{map[string]any{"time": T0.Add(time.Minute).Format(time.RFC3339), "step": "done", "status": "passed"}},
		"state":  "done",
		"tx":     "20261218T000100Z-00000002",
	}, http.StatusOK)
	if st := str(r.plan(t, pid), "state"); st != "halted" {
		t.Fatalf("plan state after h2 finished = %s, want halted", st)
	}
	if st := r.states(t, pid); st[r.hosts[2].id] != "done" || st[r.hosts[3].id] != "pending" {
		t.Fatalf("host states after h2 finished = %v", st)
	}
}

// Weak test strengthening:
// max_parallel enforced across plans through the server (openPerGroup SQL).
func TestServerMaxParallelAcrossPlans(t *testing.T) {
	r := newRolloutEnv(t, 4, "pay")
	r.admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "approval", "high": "approval", "normal": "off"},
		"canary":      1,
		"rings":       []int{100},
		"soak":        "1m",
		"groups": map[string]any{
			"pay": map[string]any{"max_parallel": 2},
		},
	}, http.StatusOK)

	plans := r.admin.getItems("/plans")
	glibcID := str(findPlanByPackage(t, plans, "pay", "glibc"), "id")
	opensslID := str(findPlanByPackage(t, plans, "pay", "openssl"), "id")

	openHosts := func() map[string]bool {
		open := map[string]bool{}
		for _, pid := range []string{glibcID, opensslID} {
			for hid, s := range r.states(t, pid) {
				if s == "sent" || s == "running" {
					open[hid] = true
				}
			}
		}
		return open
	}

	// Approve glibc plan: canary h0 runs and finishes -> ring 1 has 3 pending hosts [h1, h2, h3].
	// With max_parallel=2, only 2 hosts get sent jobs and 1 stays pending.
	r.admin.want("POST", "/plans/"+glibcID+"/approve", nil, http.StatusOK)
	r.hosts[0].poll(t)

	if n := len(openHosts()); n != 2 {
		t.Fatalf("open hosts after glibc ring 1 started = %d, want 2 (max_parallel)", n)
	}
	stG := r.states(t, glibcID)
	if stG[r.hosts[1].id] != "sent" || stG[r.hosts[2].id] != "sent" || stG[r.hosts[3].id] != "pending" {
		t.Fatalf("glibc ring 1 states = %v, want h1/h2 sent and h3 pending", stG)
	}

	// Approving the second plan (openssl) in the same group while 2 hosts are
	// already open must send 0 jobs because max_parallel applies across plans.
	r.admin.want("POST", "/plans/"+opensslID+"/approve", nil, http.StatusOK)
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(openHosts()); n != 2 {
		t.Fatalf("open hosts across both plans = %d, want 2", n)
	}
	for _, h := range r.hosts {
		if st := r.states(t, opensslID)[h.id]; st != "pending" {
			t.Fatalf("openssl host %s state = %s while group is at max_parallel, want pending", h.id, st)
		}
	}

	// Drive both plans to completion one host poll at a time, checking that
	// distinct open hosts across both plans never exceed max_parallel=2.
	for step := 0; step < 20; step++ {
		if n := len(openHosts()); n > 2 {
			t.Fatalf("step %d: %d open hosts across plans exceeds max_parallel=2", step, n)
		}
		if str(r.plan(t, glibcID), "state") == "done" && str(r.plan(t, opensslID), "state") == "done" {
			return
		}
		polled := false
		for _, h := range r.hosts {
			if openHosts()[h.id] {
				h.poll(t)
				polled = true
				break
			}
		}
		if !polled {
			t.Fatalf("step %d: neither plan done (glibc=%s, openssl=%s) but no open jobs",
				step, str(r.plan(t, glibcID), "state"), str(r.plan(t, opensslID), "state"))
		}
	}
	t.Fatalf("plans did not finish: glibc=%s openssl=%s", str(r.plan(t, glibcID), "state"), str(r.plan(t, opensslID), "state"))
}

// Weak test strengthening:
// Maintenance window enforced through the server across ring boundaries.
func TestServerMaintenanceWindow(t *testing.T) {
	r := newRolloutEnv(t, 2, "pay")
	// Window: Mon-Thu 22:00-05:00 Asia/Seoul.
	// T0 is Friday 2026-12-18 00:00 UTC (Fri 09:00 KST) -> outside window.
	r.admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "approval", "high": "off"},
		"canary":      1,
		"rings":       []int{100},
		"soak":        "1m",
		"groups": map[string]any{
			"pay": map[string]any{
				"window": map[string]any{
					"days":  []any{"mon", "tue", "wed", "thu"},
					"start": "22:00",
					"end":   "05:00",
					"tz":    "Asia/Seoul",
				},
			},
		},
	}, http.StatusOK)

	pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "pay", "glibc"), "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

	// Outside window: stays approved, nothing sent.
	if st := str(r.plan(t, pid), "state"); st != "approved" {
		t.Fatalf("plan state outside window = %s, want approved", st)
	}
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, h := range r.hosts {
		if st := r.states(t, pid)[h.id]; st != "pending" {
			t.Fatalf("host %s state outside window = %s, want pending", h.id, st)
		}
	}

	// Inside Monday's window (Tue 04:50 KST = 2026-12-21T19:50:00Z): canary starts.
	r.e.clock.Set(time.Date(2026, 12, 21, 19, 50, 0, 0, time.UTC))
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := str(r.plan(t, pid), "state"); st != "running" {
		t.Fatalf("plan state inside window = %s, want running", st)
	}
	job0 := r.jobOf(t, pid, r.hosts[0].id)
	if job0 == "" {
		t.Fatal("canary got no job inside window")
	}

	// Canary claims job inside window (04:55 KST), then finishes after window closes (05:05 KST).
	r.e.clock.Set(time.Date(2026, 12, 21, 19, 55, 0, 0, time.UTC))
	ag0 := r.e.withToken(r.hosts[0].cfg.Token)
	if s := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); s != "running" {
		t.Fatalf("canary claim inside window = %s, want running", s)
	}

	r.e.clock.Set(time.Date(2026, 12, 21, 20, 5, 0, 0, time.UTC)) // Tue 05:05 KST (window closed)
	ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
		"events": []any{map[string]any{"time": r.e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
		"state":  "done",
		"tx":     "20261221T200500Z-00000001",
	}, http.StatusOK)

	// Window is closed: ring 1 (h1) must wait as pending.
	if st := r.states(t, pid); st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "pending" {
		t.Fatalf("states after window closed = %v, want h0=done h1=pending", st)
	}

	// Next window opens (Tue 22:05 KST = 2026-12-22T13:05:00Z): ring 1 starts and finishes.
	r.e.clock.Set(time.Date(2026, 12, 22, 13, 5, 0, 0, time.UTC))
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.states(t, pid)[r.hosts[1].id]; st != "sent" {
		t.Fatalf("h1 state in next window = %s, want sent", st)
	}
	r.hosts[1].poll(t)
	if st := str(r.plan(t, pid), "state"); st != "done" {
		t.Fatalf("plan state after ring 1 done = %s, want done", st)
	}
}
