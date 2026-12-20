package server_test

// Regression tests for the second M3b review findings
// (review-input/m3b-review2-findings.md) and the rules added after it
// (review-input/m3-patch.md, "Rules added after the second M3b review").

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/server"
	"github.com/kwl3434/scve/internal/vulndb"
)

// cleanDebian12 returns a copy of the debian12 fixture where the internal
// repository offers both libc6 and libc-bin at the fixing version
// 2.36-9+deb12u8 so M3a-style offer selection always produces valid targets.
func cleanDebian12(t *testing.T) hostFixture {
	t.Helper()
	h := copyFixture(t, debian12)
	p := filepath.Join(h.root, "var", "lib", "apt", "lists", "apt.example.internal_debian_dists_bookworm_main_binary-amd64_Packages")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "Version: 2.36-9+deb12u10", "Version: 2.36-9+deb12u8", 1)
	s = strings.Replace(s, "Version: 2.36-9+deb12u7", "Version: 2.36-9+deb12u8", 1)
	if strings.Count(s, "Version: 2.36-9+deb12u8") != 2 {
		t.Fatalf("failed to normalize debian12 internal glibc offers")
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

// newReview2Env enrolls n cleanDebian12 hosts in one group while plans are off.
func newReview2Env(t *testing.T, n int, group string) *rolloutEnv {
	t.Helper()
	e := newEnv(t)
	fix := cleanDebian12(t)
	r := &rolloutEnv{e: e, admin: e.admin()}
	r.admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "off", "high": "off"}}, http.StatusOK)
	for i := 1; i <= n; i++ {
		machine, name := fmt.Sprintf("%032x", 0xa200+i), fmt.Sprintf("%s-%02d.example.test", group, i)
		cfg := e.enroll(r.admin, group)
		e.patchInventory(cfg, fix, machine, name, true, false)
		h := e.fakeHost(t, cfg, machine, name)
		h.id = r.admin.hostIDByMachine(machine)
		r.hosts = append(r.hosts, h)
	}
	return r
}

// newEnvWithExtraDebianOSV creates a test server whose Debian OSV bucket
// includes extra synthetic records and extra KEV CVE IDs.
func newEnvWithExtraDebianOSV(t *testing.T, extraDebian map[string]string, extraKEV []string) *env {
	t.Helper()
	dataDir := t.TempDir()
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "osv"), 0o755); err != nil {
		t.Fatal(err)
	}

	var debBuf bytes.Buffer
	zw := zip.NewWriter(&debBuf)
	files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", "Debian", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Debian OSV fixtures: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		w, err := zw.Create(filepath.Base(f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range extraDebian {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "osv", "Debian.zip"), debBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "osv", "Rocky Linux.zip"), bucketZip(t, "Rocky Linux"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "kev.json"), kevWith(t, extraKEV...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "epss.csv"), readFixture(t, "feeds", "epss.csv"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := (vulndb.Store{Dir: filepath.Join(dataDir, "vulndb")}).Import(srcDir, testEcosystems); err != nil {
		t.Fatalf("import custom vulndb: %v", err)
	}

	e := &env{t: t, clock: newClock(), rec: &recorder{}, dataDir: dataDir}
	srv, err := server.New(server.Config{DataDir: dataDir, Now: e.clock.Now, Notifier: e.rec})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	e.srv = srv
	e.ts = httptest.NewTLSServer(srv.Handler())
	t.Cleanup(e.close)
	sum := sha256.Sum256(e.ts.Certificate().Raw)
	e.fingerprint = hex.EncodeToString(sum[:])
	e.adminPass = secret(t)
	if err := srv.CreateAdmin("admin", e.adminPass); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	return e
}

func makeDebianOSV(advID, cveID, pkg, introduced, fixed string) string {
	doc := map[string]any{
		"schema_version": "1.6.0",
		"id":             advID,
		"aliases":        []string{cveID},
		"modified":       "2026-12-10T00:00:00Z",
		"published":      "2026-12-09T00:00:00Z",
		"affected": []map[string]any{{
			"package": map[string]string{"ecosystem": "Debian:12", "name": pkg},
			"ranges": []map[string]any{{
				"type": "ECOSYSTEM",
				"events": []map[string]string{
					{"introduced": introduced},
					{"fixed": fixed},
				},
			}},
		}},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func customDebianPayload(machineID, hostname string, pkgs []agent.Package, offers []agent.Offer) agent.Payload {
	return agent.Payload{
		Schema: "scve.inventory/v1",
		Host: agent.Host{
			Hostname:     hostname,
			MachineID:    machineID,
			ID:           "debian",
			Version:      "12",
			Codename:     "bookworm",
			Pretty:       "Debian GNU/Linux 12 (bookworm)",
			AgentVersion: "m3b",
		},
		Packages: pkgs,
		Repos: []repo.Repo{{
			Kind:       "apt",
			URL:        "http://apt.example.internal/debian",
			Suite:      "bookworm",
			Components: []string{"main"},
			Enabled:    true,
			Location:   "internal",
		}},
		Offers: offers,
		Patch:  &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"},
	}
}

func decodeSignedJob(t *testing.T, item map[string]any) jobsig.Job {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(str(item, "job"))
	if err != nil {
		t.Fatalf("decode job base64: %v", err)
	}
	j, err := jobsig.Parse(raw)
	if err != nil {
		t.Fatalf("jobsig.Parse: %v\ndoc: %s", err, raw)
	}
	return j
}

// customStubEngine lets server tests return bespoke patch.Tx values (e.g., large
// event lists or RebootRequired=true) through the real agent.Jobs loop.
type customStubEngine struct {
	mu      sync.Mutex
	calls   []patch.Request
	applyFn func(ctx context.Context, r patch.Request, n int) (patch.Tx, error)
}

func (c *customStubEngine) Apply(ctx context.Context, r patch.Request) (patch.Tx, error) {
	c.mu.Lock()
	c.calls = append(c.calls, r)
	n := len(c.calls)
	fn := c.applyFn
	c.mu.Unlock()
	return fn(ctx, r, n)
}

func (c *customStubEngine) List() ([]patch.Tx, error) { return nil, nil }

// Defect 2 & rule "Approval provenance":
// Plans store approved_by_kind (user/policy) and approved_by_user_id;
// re-approval rules use these, never a user name. A remediator named "policy"
// must not bypass re-approval when another team's host joins.
func TestM3bReview2_02_RemediatorNamedPolicyDoesNotBypassReapproval(t *testing.T) {
	t.Run("remediator literally named policy triggers re-approval when other team host joins", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		polPW := admin.createUser("policy", "remediator", teamA)
		polUser := e.login("policy", polPW)

		m1, m2 := fmt.Sprintf("%032x", 0xf201), fmt.Sprintf("%032x", 0xf202)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		e.patchInventory(cfg1, fix, m1, "web-a1.example.test", true, false)
		e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		polUser.want("POST", "/plans/"+pid+"/approve", map[string]any{
			"start_after": T0.Add(time.Hour).Format(time.RFC3339),
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after remediator 'policy' approve = %s, want approved", st)
		}

		// Team B host joins -> must demote to needs-approval despite approver username == "policy".
		e.clock.Set(T0.Add(10 * time.Minute))
		e.patchInventory(cfg2, fix, m2, "web-b1.example.test", true, false)

		p := admin.getMap("/plans/" + pid)
		if str(p, "state") != "needs-approval" {
			t.Fatalf("state after other-team host joined plan approved by remediator named 'policy' = %s, want needs-approval", str(p, "state"))
		}

		e.clock.Set(T0.Add(2 * time.Hour))
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(got) != 0 {
			t.Fatalf("team B host received jobs without re-approval: %v", got)
		}
		polUser.want("POST", "/plans/"+pid+"/approve", nil, http.StatusForbidden)
	})

	t.Run("admin named policy is treated as user approval, not policy approval", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		// T0 is Friday; Monday window keeps plans in "approved" state.
		window := map[string]any{"days": []any{"mon"}, "start": "22:00", "end": "23:00", "tz": "UTC"}
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"groups": map[string]any{
				"web": map[string]any{"window": window},
			},
		}, http.StatusOK)

		polAdminPW := admin.createUser("policy", "admin")
		polAdmin := e.login("policy", polAdminPW)

		m1 := fmt.Sprintf("%032x", 0xf211)
		cfg1 := e.enroll(admin, "web")
		e.patchInventory(cfg1, fix, m1, "web-1.example.test", true, false)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		polAdmin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("state after admin 'policy' approve = %s, want approved", st)
		}

		// Re-saving policy with urgent=approval must NOT demote a plan manually approved by user "policy".
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"groups": map[string]any{
				"web": map[string]any{"window": window},
			},
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("user-approved plan by admin named 'policy' demoted to %s, want approved", st)
		}
	})
}

// Defect 3 & rule "Re-evaluation before every send" (stateful on running plan):
// While a policy-approved plan is already running on ring 0, if a pending host
// in a later ring reports stateful=true, the running host continues but the
// plan demotes to needs-approval before sending to the stateful host.
func TestM3bReview2_03_RunningAutoPlanDemotesWhenHostBecomesStateful(t *testing.T) {
	r := newReview2Env(t, 2, "web")
	fix := cleanDebian12(t)
	r.admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "auto", "high": "off"},
		"canary":      1,
		"rings":       []int{100},
		"soak":        "1m",
	}, http.StatusOK)

	p := findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc")
	pid := str(p, "id")
	if str(p, "state") != "running" {
		t.Fatalf("initial auto plan state = %s, want running", str(p, "state"))
	}
	h0, h1 := r.hosts[0], r.hosts[1]
	job0 := r.jobOf(t, pid, h0.id)
	ag0 := r.e.withToken(h0.cfg.Token)
	if st := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); st != "running" {
		t.Fatalf("canary claim = %s, want running", st)
	}

	// While canary H0 is running, ring 1 host H1 reports stateful=true.
	r.e.clock.Set(T0.Add(2 * time.Minute))
	r.e.patchInventory(h1.cfg, fix, h1.machine, h1.name, true, true)

	// Canary H0 finishes normally.
	ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
		"events": []any{map[string]any{"time": r.e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
		"state":  "done",
		"tx":     "20261218T000200Z-00000003",
	}, http.StatusOK)

	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	p = r.plan(t, pid)
	if str(p, "state") != "needs-approval" {
		t.Fatalf("plan state after ring 1 host became stateful = %s, want needs-approval", str(p, "state"))
	}
	st := hostStates(t, p)
	if st[h0.id] != "done" || st[h1.id] != "pending" {
		t.Fatalf("host states = %v, want h0=done h1=pending", st)
	}
	if jobs := r.e.withToken(h1.cfg.Token).getItems("/agent/jobs"); len(jobs) != 0 {
		t.Fatalf("stateful host H1 received job without approval: %v", jobs)
	}

	// Once an admin approves, H1 runs and completes the plan.
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	h1.poll(t)
	if st := str(r.plan(t, pid), "state"); st != "done" {
		t.Fatalf("plan state after manual approval = %s, want done", st)
	}
}

// Defect 4 & rule "Final results of started jobs are always processed":
// Regardless of plan state (stopped, rejected, paused), failures and expiries
// of already-running jobs record a hold (and paused becomes halted).
func TestM3bReview2_04_StartedJobFailureAndExpiryInStoppedRejectedPaused(t *testing.T) {
	t.Run("stopped plan records hold when running canary reports rolled-back", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		if st := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("claim = %s, want running", st)
		}

		// Operator stops plan while canary is running.
		r.admin.want("POST", "/plans/"+pid+"/stop", map[string]any{"reason": "operator stop"}, http.StatusOK)

		// Canary later finishes with rolled-back -> hold MUST be recorded.
		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{"time": T0.Add(time.Minute).Format(time.RFC3339), "step": "rolled-back", "status": "passed"}},
			"state":  "rolled-back",
			"tx":     "20261218T000100Z-00000004",
		}, http.StatusOK)

		if st := r.states(t, pid)[h0.id]; st != "rolled-back" {
			t.Fatalf("h0 state = %s, want rolled-back", st)
		}
		holds := r.admin.getItems("/holds")
		if len(holds) != 1 || str(holds[0], "host_id") != h0.id || str(holds[0], "package") != "glibc" || str(holds[0], "reason") != "rolled-back" {
			t.Fatalf("holds after rolled-back in stopped plan = %v, want 1 hold for h0/glibc", holds)
		}
	})

	t.Run("stopped plan marks running canary lost and records hold on expiry", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK)

		r.admin.want("POST", "/plans/"+pid+"/stop", map[string]any{"reason": "operator stop"}, http.StatusOK)

		// Advance past not_after without any report from canary.
		r.e.clock.Set(T0.Add(2 * time.Hour))
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := r.states(t, pid)[h0.id]; st != "lost" {
			t.Fatalf("h0 state after expiry in stopped plan = %s, want lost", st)
		}
		holds := r.admin.getItems("/holds")
		if len(holds) != 1 || str(holds[0], "host_id") != h0.id || str(holds[0], "reason") != "lost" {
			t.Fatalf("holds after expiry in stopped plan = %v, want 1 lost hold", holds)
		}
	})

	t.Run("rejected plan records hold when previously running canary fails or expires", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			expire bool
		}{
			{name: "rolled-back report", expire: false},
			{name: "job expiry", expire: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newEnv(t)
				admin := e.admin()
				fix := cleanDebian12(t)
				admin.want("PUT", "/policy", map[string]any{
					"by_priority": map[string]any{"urgent": "approval", "high": "off"},
					"soak":        "1m",
				}, http.StatusOK)
				teamA := admin.createTeam("team-a")
				teamB := admin.createTeam("team-b")
				alice := e.login("alice", admin.createUser("alice", "remediator", teamA))

				m1, m2 := fmt.Sprintf("%032x", 0xf401), fmt.Sprintf("%032x", 0xf402)
				cfg1 := e.enroll(admin, "web")
				cfg2 := e.enroll(admin, "web")
				e.patchInventory(cfg1, fix, m1, "web-a1.example.test", true, false)
				e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
				h1 := admin.hostIDByMachine(m1)
				h2 := admin.hostIDByMachine(m2)
				admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
				admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

				pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
				alice.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
				job1 := str(hostEntry(t, admin.getMap("/plans/"+pid), h1), "job_id")
				ag1 := e.withToken(cfg1.Token)
				if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body), "state"); st != "running" {
					t.Fatalf("claim = %s, want running", st)
				}

				// Team B host joins -> plan demotes to needs-approval while H1 is still running.
				e.clock.Set(T0.Add(2 * time.Minute))
				e.patchInventory(cfg2, fix, m2, "web-b1.example.test", true, false)
				if st := str(admin.getMap("/plans/"+pid), "state"); st != "needs-approval" {
					t.Fatalf("state after join = %s, want needs-approval", st)
				}

				// Admin rejects the plan while H1's job is still running.
				admin.want("POST", "/plans/"+pid+"/reject", map[string]any{"reason": "reject running"}, http.StatusOK)

				wantState := "rolled-back"
				if tc.expire {
					wantState = "lost"
					e.clock.Set(T0.Add(2 * time.Hour))
					if err := e.srv.RolloutTick(context.Background()); err != nil {
						t.Fatal(err)
					}
				} else {
					ag1.want("POST", "/agent/jobs/"+job1+"/events", map[string]any{
						"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "rolled-back", "status": "passed"}},
						"state":  "rolled-back",
						"tx":     "20261218T000200Z-00000005",
					}, http.StatusOK)
				}

				if st := hostStates(t, admin.getMap("/plans/"+pid))[h1]; st != wantState {
					t.Fatalf("h1 state in rejected plan = %s, want %s", st, wantState)
				}
				holds := admin.getItems("/holds")
				if len(holds) != 1 || str(holds[0], "host_id") != h1 || str(holds[0], "reason") != wantState {
					t.Fatalf("holds in rejected plan = %v, want 1 hold with reason %s", holds, wantState)
				}
			})
		}
	})

	t.Run("paused plan halts and records hold when running canary fails", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK)

		r.admin.want("POST", "/plans/"+pid+"/pause", nil, http.StatusOK)
		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{"time": T0.Add(time.Minute).Format(time.RFC3339), "step": "rolled-back", "status": "passed"}},
			"state":  "rolled-back",
			"tx":     "20261218T000100Z-00000006",
		}, http.StatusOK)

		if st := str(r.plan(t, pid), "state"); st != "halted" {
			t.Fatalf("paused plan state after running host rolled back = %s, want halted", st)
		}
		if holds := r.admin.getItems("/holds"); len(holds) != 1 || str(holds[0], "host_id") != h0.id {
			t.Fatalf("holds = %v, want 1 hold for h0", holds)
		}
	})
}

// Defect 5 & rule "Unstarted jobs follow host changes":
// When a new inventory makes a host with a "sent" job skipped (allow_patch=false,
// engine="none", or vulnerability already fixed), the sent job is cancelled
// and the host becomes skipped without halting the plan.
func TestM3bReview2_05_SentJobCancelledWhenHostChanges(t *testing.T) {
	cases := []struct {
		name       string
		update     func(t *testing.T, r *rolloutEnv, h *fakeHost)
		wantReason string
	}{
		{
			name: "allow_patch becomes false",
			update: func(t *testing.T, r *rolloutEnv, h *fakeHost) {
				r.e.patchInventoryWithEngine(h.cfg, cleanDebian12(t), h.machine, h.name, false, false, "apt")
			},
			wantReason: "patch.reason.notEnabled",
		},
		{
			name: "engine becomes none",
			update: func(t *testing.T, r *rolloutEnv, h *fakeHost) {
				r.e.patchInventoryWithEngine(h.cfg, cleanDebian12(t), h.machine, h.name, true, false, "none")
			},
			wantReason: "patch.reason.notEnabled",
		},
		{
			name: "vulnerability already fixed",
			update: func(t *testing.T, r *rolloutEnv, h *fakeHost) {
				r.e.patchInventory(h.cfg, upgradedDebian12(t), h.machine, h.name, true, false)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newReview2Env(t, 2, "web")
			r.admin.want("PUT", "/policy", map[string]any{
				"by_priority": map[string]any{"urgent": "approval", "high": "off"},
				"canary":      1,
				"rings":       []int{100},
				"soak":        "1m",
			}, http.StatusOK)

			pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc"), "id")
			r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

			h0, h1 := r.hosts[0], r.hosts[1]
			job0 := r.jobOf(t, pid, h0.id)
			if job0 == "" {
				t.Fatal("canary h0 did not receive a sent job")
			}

			// New inventory arrives while job0 is still sent (unclaimed).
			r.e.clock.Set(T0.Add(time.Minute))
			tc.update(t, r, h0)

			ag0 := r.e.withToken(h0.cfg.Token)
			if list := ag0.getItems("/agent/jobs"); len(list) != 0 {
				t.Fatalf("cancelled job still listed in GET /agent/jobs: %v", list)
			}
			claim := asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body)
			if str(claim, "state") != "cancelled" {
				t.Fatalf("claim of invalidated sent job = %v, want cancelled", claim)
			}

			p := r.plan(t, pid)
			he0 := hostEntry(t, p, h0.id)
			if str(he0, "state") != "skipped" {
				t.Fatalf("h0 state = %s, want skipped", str(he0, "state"))
			}
			if tc.wantReason != "" && str(he0, "reason") != tc.wantReason {
				t.Errorf("h0 skip reason = %q, want %q", str(he0, "reason"), tc.wantReason)
			}
			if str(p, "state") == "halted" {
				t.Fatalf("plan halted when h0 became skipped")
			}

			// Ring 1 (h1) advances and finishes cleanly.
			if st := hostStates(t, p)[h1.id]; st != "sent" {
				t.Fatalf("h1 state after h0 skipped = %s, want sent", st)
			}
			h1.poll(t)
			if st := str(r.plan(t, pid), "state"); st != "done" {
				t.Fatalf("final plan state = %s, want done", st)
			}
			if holds := r.admin.getItems("/holds"); len(holds) != 0 {
				t.Fatalf("unexpected holds = %v", holds)
			}
		})
	}
}

// Defect 6 & rule "Reports need a claim":
// A final state other than "refused" is accepted only for a job that was
// claimed ("running"); an empty report never changes job state.
func TestM3bReview2_06_FinalReportNeedsClaim(t *testing.T) {
	t.Run("unclaimed done report is rejected and does not start ring 1", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc"), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		h0, h1 := r.hosts[0], r.hosts[1]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)

		// Without calling GET /agent/jobs/{job0}, POST final state "done" must fail.
		res := ag0.do("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{},
			"state":  "done",
		})
		if res.status != http.StatusConflict && res.status != http.StatusBadRequest {
			t.Fatalf("unclaimed done report status = %s, want 409 or 400", res)
		}

		st := r.states(t, pid)
		if st[h0.id] != "sent" || st[h1.id] != "pending" {
			t.Fatalf("host states after unclaimed done = %v, want h0=sent h1=pending", st)
		}

		// After a proper claim, done is accepted and ring 1 starts.
		if cs := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); cs != "running" {
			t.Fatalf("claim = %s, want running", cs)
		}
		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{"time": T0.Add(time.Second).Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000001Z-00000006",
		}, http.StatusOK)
		st = r.states(t, pid)
		if st[h0.id] != "done" || st[h1.id] != "sent" {
			t.Fatalf("host states after claimed done = %v, want h0=done h1=sent", st)
		}
	})

	t.Run("empty report on sent job never promotes to running or bypasses window check", func(t *testing.T) {
		r := newReview2Env(t, 2, "pay")
		// Thu 22:00 - Fri 05:00 Asia/Seoul; 19:59Z = Fri 04:59 KST (inside window).
		r.e.clock.Set(time.Date(2026, 12, 17, 19, 59, 0, 0, time.UTC))
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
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
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)

		// Window closes (Fri 05:10 KST). An empty report must NOT flip sent -> running.
		r.e.clock.Set(time.Date(2026, 12, 17, 20, 10, 0, 0, time.UTC))
		res := ag0.do("POST", "/agent/jobs/"+job0+"/events", map[string]any{"events": []any{}})
		if res.status == http.StatusOK {
			if st := str(asMap(t, res.body), "state"); st != "sent" {
				t.Fatalf("empty report returned job state %q, want sent", st)
			}
		} else if res.status != http.StatusConflict && res.status != http.StatusBadRequest {
			t.Fatalf("empty report status = %s, want 200(sent), 400, or 409", res)
		}
		if st := r.states(t, pid)[h0.id]; st != "sent" {
			t.Fatalf("host state after empty report = %s, want sent", st)
		}

		// Claim outside the closed window must still cancel the job.
		claim := asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body)
		if str(claim, "state") != "cancelled" {
			t.Fatalf("claim outside window after empty report = %v, want cancelled", claim)
		}
	})

	t.Run("unclaimed refused report is still accepted", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)

		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{
				"time":       T0.Add(time.Second).Format(time.RFC3339),
				"step":       "job",
				"status":     "failed",
				"detail_key": "job.reason.allow-patch-off",
			}},
			"state": "refused",
		}, http.StatusOK)
		if st := str(r.plan(t, pid), "state"); st != "halted" {
			t.Fatalf("plan state after unclaimed refused = %s, want halted", st)
		}
		if st := r.states(t, pid)[h0.id]; st != "refused" {
			t.Fatalf("h0 state = %s, want refused", st)
		}
	})
}

// Defect 9 & rule "Re-evaluation before every send" (new hold):
// Before sending to a host in a running policy-approved plan, the server
// re-checks holds for (host, package); a new hold demotes the plan to
// needs-approval instead of patching the held host.
func TestM3bReview2_09_RunningAutoPlanReevaluatesNewHold(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	fix := cleanDebian12(t)
	admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "auto", "high": "off"},
		"canary":      1,
		"rings":       []int{100},
		"soak":        "1m",
	}, http.StatusOK)

	// H1 is in g2, H2 starts in g1 so each gets its own auto-approved running glibc plan.
	m1, m2 := fmt.Sprintf("%032x", 0xf901), fmt.Sprintf("%032x", 0xf902)
	cfg1 := e.enroll(admin, "g2")
	cfg2 := e.enroll(admin, "g1")
	e.patchInventory(cfg1, fix, m1, "g2-01.example.test", true, false)
	e.patchInventory(cfg2, fix, m2, "g1-01.example.test", true, false)
	h1 := admin.hostIDByMachine(m1)
	h2 := admin.hostIDByMachine(m2)

	planG1 := str(findPlanByPackage(t, admin.getItems("/plans"), "g1", "glibc"), "id")
	planG2 := str(findPlanByPackage(t, admin.getItems("/plans"), "g2", "glibc"), "id")

	jobG1 := str(hostEntry(t, admin.getMap("/plans/"+planG1), h2), "job_id")
	jobG2 := str(hostEntry(t, admin.getMap("/plans/"+planG2), h1), "job_id")
	ag1 := e.withToken(cfg1.Token)
	ag2 := e.withToken(cfg2.Token)
	if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+jobG2, nil, http.StatusOK).body), "state"); st != "running" {
		t.Fatalf("H1 claim = %s, want running", st)
	}
	if st := str(asMap(t, ag2.want("GET", "/agent/jobs/"+jobG1, nil, http.StatusOK).body), "state"); st != "running" {
		t.Fatalf("H2 claim = %s, want running", st)
	}

	// Move H2 into group g2 while both jobs are running -> H2 joins planG2 in ring 1 as pending.
	admin.want("PATCH", "/hosts/"+h2, map[string]any{"group": "g2"}, http.StatusOK)
	if err := e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := hostStates(t, admin.getMap("/plans/"+planG2))[h2]; st != "pending" {
		t.Fatalf("H2 state in planG2 after joining = %s, want pending", st)
	}

	// H2 fails with rolled-back in planG1 -> creates a new hold for (H2, glibc).
	e.clock.Set(T0.Add(time.Minute))
	ag2.want("POST", "/agent/jobs/"+jobG1+"/events", map[string]any{
		"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "rolled-back", "status": "passed"}},
		"state":  "rolled-back",
		"tx":     "20261218T000100Z-00000009",
	}, http.StatusOK)
	if holds := admin.getItems("/holds"); len(holds) != 1 || str(holds[0], "host_id") != h2 || str(holds[0], "package") != "glibc" {
		t.Fatalf("holds = %v, want 1 hold for H2/glibc", holds)
	}

	// H1 finishes planG2's ring 0 -> planG2 must see the new hold on H2, demote to needs-approval,
	// and NOT send a job to H2.
	ag1.want("POST", "/agent/jobs/"+jobG2+"/events", map[string]any{
		"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
		"state":  "done",
		"tx":     "20261218T000101Z-00000009",
	}, http.StatusOK)
	if err := e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}

	p2 := admin.getMap("/plans/" + planG2)
	if str(p2, "state") != "needs-approval" {
		t.Fatalf("planG2 state after new hold on H2 = %s, want needs-approval", str(p2, "state"))
	}
	if st := hostStates(t, p2); st[h1] != "done" || st[h2] != "pending" {
		t.Fatalf("planG2 host states = %v, want h1=done h2=pending", st)
	}
	if jobs := ag2.getItems("/agent/jobs"); len(jobs) != 0 {
		t.Fatalf("held host H2 received a job from running auto plan: %v", jobs)
	}
}

// Defect 10 & rule "Re-evaluation before every send" (policy mode change):
// Changing a priority's policy mode to "off" expires an unstarted plan and
// stops new sends on a running plan; changing to "approval" demotes a
// policy-approved plan to needs-approval (while keeping human approvals).
func TestM3bReview2_10_PolicyModeChangeReevaluatedBeforeSend(t *testing.T) {
	// T0 is Friday; Monday window keeps new auto-approved plans in "approved" until window opens.
	monWindow := map[string]any{"days": []any{"mon"}, "start": "22:00", "end": "23:00", "tz": "UTC"}
	monOpen := time.Date(2026, 12, 21, 22, 10, 0, 0, time.UTC)

	t.Run("policy auto to off expires unstarted plan and sends nothing when window opens", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"groups":      map[string]any{"pay": map[string]any{"window": monWindow}},
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xfa01)
		cfg1 := e.enroll(admin, "pay")
		e.patchInventory(cfg1, fix, m1, "pay-01.example.test", true, false)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "pay", "glibc"), "id")
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("initial state = %s, want approved", st)
		}

		// Admin changes urgent to off.
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "off"},
			"groups":      map[string]any{"pay": map[string]any{"window": monWindow}},
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "expired" {
			t.Fatalf("state after policy set to off = %s, want expired", st)
		}

		e.clock.Set(monOpen)
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if jobs := e.withToken(cfg1.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("host received jobs after policy set to off: %v", jobs)
		}
	})

	t.Run("policy auto to off sends no new jobs on already-running plan", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc"), "id")
		h0, h1 := r.hosts[0], r.hosts[1]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK)

		// Turn urgent off while canary H0 is running.
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		// H0 finishes -> H1 must NOT receive a job.
		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{"time": T0.Add(time.Minute).Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000100Z-00000010",
		}, http.StatusOK)
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}

		st := r.states(t, pid)
		if st[h0.id] != "done" || st[h1.id] != "pending" {
			t.Fatalf("host states after policy=off = %v, want h0=done h1=pending", st)
		}
		if jobs := r.e.withToken(h1.cfg.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("H1 received job after policy changed to off: %v", jobs)
		}
	})

	t.Run("policy auto to approval demotes policy-approved plan to needs-approval", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"groups":      map[string]any{"pay": map[string]any{"window": monWindow}},
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xfa11)
		cfg1 := e.enroll(admin, "pay")
		e.patchInventory(cfg1, fix, m1, "pay-01.example.test", true, false)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "pay", "glibc"), "id")
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "approved" {
			t.Fatalf("initial state = %s, want approved", st)
		}

		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"groups":      map[string]any{"pay": map[string]any{"window": monWindow}},
		}, http.StatusOK)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "needs-approval" {
			t.Fatalf("state after policy auto->approval = %s, want needs-approval", st)
		}

		e.clock.Set(monOpen)
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if jobs := e.withToken(cfg1.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("host received job after policy changed to approval: %v", jobs)
		}
	})

	t.Run("policy auto to approval demotes running policy-approved plan before next ring", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc"), "id")
		h0, h1 := r.hosts[0], r.hosts[1]
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK)

		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events": []any{map[string]any{"time": T0.Add(time.Minute).Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000101Z-00000010",
		}, http.StatusOK)
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}

		if st := str(r.plan(t, pid), "state"); st != "needs-approval" {
			t.Fatalf("running auto plan state after policy=approval = %s, want needs-approval", st)
		}
		if jobs := r.e.withToken(h1.cfg.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("H1 received job without human approval: %v", jobs)
		}
	})
}

// Defect 11 (updated for "Rules added after the real 3-host run"):
// Plan key is (group, ecosystem, package) — at most one unfinished plan per
// package, with per-host targets from offers. Hosts whose findings for the
// package all have mode "off" are excluded; when normal becomes "approval",
// H2 joins the same plan, forcing needs-approval (normal -> approval is
// stricter than plan priority urgent -> auto), and each host receives its own
// target (H1: 2.0-1, H2: 3.0-1).
func TestM3bReview2_11_UpgradeKeyIncludesTargetVersionAndPriority(t *testing.T) {
	extraOSV := map[string]string{
		"DEBIAN-CVE-2026-99001.json": makeDebianOSV("DEBIAN-CVE-2026-99001", "CVE-2026-99001", "demo", "0", "2.0-1"),
		"DEBIAN-CVE-2026-99002.json": makeDebianOSV("DEBIAN-CVE-2026-99002", "CVE-2026-99002", "demo", "2.0-1", "3.0-1"),
	}
	e := newEnvWithExtraDebianOSV(t, extraOSV, []string{"CVE-2026-99001"})
	admin := e.admin()
	admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
		"soak":        "1m",
	}, http.StatusOK)

	offersSeparate := []agent.Offer{
		{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
		{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
	}

	// H1 has demo 1.0-1 -> matches ONLY CVE-2026-99001 (urgent, fixed 2.0-1).
	// H2 has demo 2.0-1 -> matches ONLY CVE-2026-99002 (normal, fixed 3.0-1).
	m1, m2 := fmt.Sprintf("%032x", 0xfb01), fmt.Sprintf("%032x", 0xfb02)
	cfg1 := e.enroll(admin, "web")
	cfg2 := e.enroll(admin, "web")
	p1 := customDebianPayload(m1, "web-h1.example.test",
		[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
		offersSeparate)
	p2 := customDebianPayload(m2, "web-h2.example.test",
		[]agent.Package{{Name: "demo", Version: "2.0-1", Arch: "amd64", Source: "demo", SourceVersion: "2.0-1", Manager: "dpkg"}},
		offersSeparate)
	if err := e.trySend(cfg1, p1); err != nil {
		t.Fatalf("send H1: %v", err)
	}
	if err := e.trySend(cfg2, p2); err != nil {
		t.Fatalf("send H2: %v", err)
	}
	h1 := admin.hostIDByMachine(m1)
	h2 := admin.hostIDByMachine(m2)

	// With urgent=auto and normal=off: ONLY one plan for demo (urgent) containing ONLY H1.
	plans := admin.getItems("/plans?group=web")
	if len(plans) != 1 {
		t.Fatalf("plans with urgent=auto normal=off = %v, want exactly 1 plan (demo for H1)", plans)
	}
	pl1 := plans[0]
	pid := str(pl1, "id")
	if str(pl1, "package") != "demo" || str(pl1, "priority") != "urgent" {
		t.Fatalf("plan 1 = %v, want package=demo priority=urgent", pl1)
	}
	if gotHosts := idList(pl1["hosts"]); strings.Join(gotHosts, ",") != h1 {
		t.Fatalf("plan 1 hosts = %v, want only H1 (%s), not H2 (%s)", gotHosts, h1, h2)
	}
	if jobs2 := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(jobs2) != 0 {
		t.Fatalf("H2 (normal finding only, normal=off) received jobs: %v", jobs2)
	}

	// Verify H1's signed job targets 2.0-1, not 3.0-1.
	jobs1 := e.withToken(cfg1.Token).getItems("/agent/jobs")
	if len(jobs1) != 1 {
		t.Fatalf("H1 jobs = %v, want 1", jobs1)
	}
	j1 := decodeSignedJob(t, jobs1[0])
	if len(j1.Targets) != 1 || j1.Targets[0].Name != "demo" || j1.Targets[0].Version != "2.0-1" {
		t.Fatalf("H1 job targets = %+v, want demo=2.0-1", j1.Targets)
	}

	// Turning normal=approval adds H2 to the SAME unfinished demo plan (one plan
	// per package) and demotes it to needs-approval because H2's highest priority
	// (normal -> approval) is stricter than the plan's (urgent -> auto).
	admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "approval"},
		"soak":        "1m",
	}, http.StatusOK)

	plans = admin.getItems("/plans?group=web")
	if len(plans) != 1 || str(plans[0], "id") != pid {
		t.Fatalf("plans after normal=approval = %v, want still 1 plan (id=%s)", plans, pid)
	}
	pl := admin.getMap("/plans/" + pid)
	if str(pl, "priority") != "urgent" || str(pl, "state") != "needs-approval" {
		t.Fatalf("plan after H2 joined = %v, want priority=urgent state=needs-approval", pl)
	}
	wantHosts := h1 + "," + h2
	if h2 < h1 {
		wantHosts = h2 + "," + h1
	}
	if gotHosts := strings.Join(idList(pl["hosts"]), ","); gotHosts != wantHosts {
		t.Fatalf("plan hosts = %s, want %s", gotHosts, wantHosts)
	}
	if got := e.withToken(cfg1.Token).getItems("/agent/jobs"); len(got) != 0 {
		t.Fatalf("H1 still has open job while needs-approval: %v", got)
	}
	if got := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(got) != 0 {
		t.Fatalf("H2 has open job while needs-approval: %v", got)
	}

	// After approval, each host gets its own target: H1 -> 2.0-1, H2 -> 3.0-1.
	admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	fh1 := e.fakeHost(t, cfg1, m1, "web-h1.example.test")
	fh1.id = h1
	fh2 := e.fakeHost(t, cfg2, m2, "web-h2.example.test")
	fh2.id = h2

	seenTarget := map[string]string{}
	for step := 0; step < 6 && str(admin.getMap("/plans/"+pid), "state") != "done"; step++ {
		for _, fh := range []*fakeHost{fh1, fh2} {
			if items := e.withToken(fh.cfg.Token).getItems("/agent/jobs"); len(items) > 0 {
				job := decodeSignedJob(t, items[0])
				if len(job.Targets) != 1 || job.Targets[0].Name != "demo" {
					t.Fatalf("%s job targets = %+v, want single demo target", fh.name, job.Targets)
				}
				seenTarget[fh.id] = job.Targets[0].Version
				fh.poll(t)
			}
		}
	}
	if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
		t.Fatalf("final plan state = %s, want done", st)
	}
	if seenTarget[h1] != "2.0-1" || seenTarget[h2] != "3.0-1" {
		t.Fatalf("per-host signed targets = %v, want h1=2.0-1 h2=3.0-1", seenTarget)
	}
}

// Defect 12 & rule "Targets come from real offers":
// Job targets are computed like M3a target selection (lowest offered version
// >= fixed version, per binary, exact version strings from reported offers),
// never the advisory's fixed_version directly.
func TestM3bReview2_12_TargetsComeFromRealOffers(t *testing.T) {
	t.Run("lowest offered version above advisory fixed_version is selected", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-99010.json": makeDebianOSV("DEBIAN-CVE-2026-99010", "CVE-2026-99010", "demo", "0", "1.2-1"),
		}
		e := newEnvWithExtraDebianOSV(t, extraOSV, []string{"CVE-2026-99010"})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		// Advisory fixed_version is 1.2-1, but internal repo only offers 1.3-1 and 1.5-1.
		m1 := fmt.Sprintf("%032x", 0xfc01)
		cfg1 := e.enroll(admin, "web")
		payload := customDebianPayload(m1, "web-offer.example.test",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			[]agent.Offer{
				{Repo: 0, Name: "demo", Versions: []string{"1.5-1"}, Source: "demo", SourceVersion: "1.5-1"},
				{Repo: 0, Name: "demo", Versions: []string{"1.3-1"}, Source: "demo", SourceVersion: "1.3-1"},
			})
		if err := e.trySend(cfg1, payload); err != nil {
			t.Fatalf("send inventory: %v", err)
		}

		jobs := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs) != 1 {
			t.Fatalf("jobs = %v, want 1", jobs)
		}
		job := decodeSignedJob(t, jobs[0])
		if len(job.Targets) != 1 || job.Targets[0].Name != "demo" || job.Targets[0].Version != "1.3-1" {
			t.Fatalf("job targets = %+v, want demo=1.3-1 (lowest offered >= 1.2-1, not 1.2-1 or 1.5-1)", job.Targets)
		}
	})

	t.Run("Debian binNMU binary keeps its exact binary version (1.2-1+b1)", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-99011.json": makeDebianOSV("DEBIAN-CVE-2026-99011", "CVE-2026-99011", "demo", "0", "1.2-1"),
		}
		e := newEnvWithExtraDebianOSV(t, extraOSV, []string{"CVE-2026-99011"})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xfc02)
		cfg1 := e.enroll(admin, "web")
		payload := customDebianPayload(m1, "web-binnmu.example.test",
			[]agent.Package{
				{Name: "demo-bin", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"},
				{Name: "libdemo1", Version: "1.0-1+b1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"},
			},
			[]agent.Offer{
				{Repo: 0, Name: "demo-bin", Versions: []string{"1.2-1"}, Source: "demo", SourceVersion: "1.2-1"},
				{Repo: 0, Name: "libdemo1", Versions: []string{"1.2-1+b1"}, Source: "demo", SourceVersion: "1.2-1"},
			})
		if err := e.trySend(cfg1, payload); err != nil {
			t.Fatalf("send inventory: %v", err)
		}

		jobs := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs) != 1 {
			t.Fatalf("jobs = %v, want 1", jobs)
		}
		job := decodeSignedJob(t, jobs[0])
		got := map[string]string{}
		for _, tg := range job.Targets {
			got[tg.Name] = tg.Version
		}
		if len(got) != 2 || got["demo-bin"] != "1.2-1" || got["libdemo1"] != "1.2-1+b1" {
			t.Fatalf("binNMU job targets = %v, want demo-bin=1.2-1 and libdemo1=1.2-1+b1", got)
		}
	})

	t.Run("RPM targets use exact offered version above fixed_version", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "auto"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0xfc03)
		cfg1 := e.enroll(admin, "rpm")
		p := toPayload(t, payloadMap(t, rocky9, m1, "rpm-01.example.test"))
		p.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "dnf"}
		// Replace openssl/openssl-libs internal offers (1:3.2.2-6.el9_5) with 1:3.2.2-8.el9_5 and 1:3.2.2-9.el9_5.
		for i, o := range p.Offers {
			if o.Name == "openssl" || o.Name == "openssl-libs" {
				p.Offers[i].Versions = []string{"1:3.2.2-9.el9_5", "1:3.2.2-8.el9_5"}
			}
		}
		if err := e.trySend(cfg1, p); err != nil {
			t.Fatalf("send rocky9 inventory: %v", err)
		}

		jobs := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs) != 1 {
			t.Fatalf("rocky9 jobs = %v, want 1", jobs)
		}
		job := decodeSignedJob(t, jobs[0])
		got := map[string]string{}
		for _, tg := range job.Targets {
			got[tg.Name] = tg.Version
		}
		if len(got) != 2 || got["openssl"] != "1:3.2.2-8.el9_5" || got["openssl-libs"] != "1:3.2.2-8.el9_5" {
			t.Fatalf("RPM job targets = %v, want both at 1:3.2.2-8.el9_5", got)
		}
	})
}

// Defect 13 & rule "Claim recovery" (server + agent integration):
// GET /agent/jobs also lists this host's running jobs; an agent starting up
// without an engine journal for a running job reports refused with
// job.reason.notStarted.
func TestM3bReview2_13_AgentJobsListsRunningAndClaimRecovery(t *testing.T) {
	r := newReview2Env(t, 2, "web")
	pid := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

	h0, h1 := r.hosts[0], r.hosts[1]
	job0 := r.jobOf(t, pid, h0.id)
	ag0 := r.e.withToken(h0.cfg.Token)
	ag1 := r.e.withToken(h1.cfg.Token)

	// Host 0 claims job0 (simulating dropped claim response or crash before journal).
	if st := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); st != "running" {
		t.Fatalf("claim = %s, want running", st)
	}

	// GET /agent/jobs for host 0 MUST still list the running job; host 1 must NOT see it.
	listed0 := ag0.getItems("/agent/jobs")
	if len(listed0) != 1 || str(listed0[0], "id") != job0 {
		t.Fatalf("GET /agent/jobs while job running = %v, want [%s]", listed0, job0)
	}
	if listed1 := ag1.getItems("/agent/jobs"); len(listed1) != 0 {
		t.Fatalf("other host saw running job: %v", listed1)
	}

	// Start a fresh agent for host 0 with no engine journal for job0 via agent.RunWith.
	hostRoot := cleanDebian12(t).root
	if err := os.WriteFile(filepath.Join(hostRoot, "etc", "machine-id"), []byte(h0.machine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "etc", "hostname"), []byte(h0.name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := h0.cfg
	cfg.AllowPatch = true
	if err := agent.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	eng := &stubEngine{clock: r.e.clock, state: patch.StateDone}
	opt := agent.RunOptions{
		Collector:  &agent.Collector{Root: hostRoot},
		LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine:     eng,
		EngineName: "apt",
		SeenFile:   filepath.Join(dir, "jobs-seen.json"),
		Now:        r.e.clock.Now,
		Sleep:      func(context.Context, time.Duration) error { return nil },
		Logf:       t.Logf,
	}
	if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
		t.Fatalf("RunWith: %v", err)
	}
	if n := len(eng.requests()); n != 0 {
		t.Fatalf("Apply called %d times for never-started claimed job, want 0", n)
	}

	// Server records refused with job.reason.notStarted, halts plan, and no longer lists job0.
	p := r.plan(t, pid)
	if str(p, "state") != "halted" {
		t.Fatalf("plan state after notStarted refusal = %s, want halted", str(p, "state"))
	}
	if st := hostStates(t, p)[h0.id]; st != "refused" {
		t.Fatalf("h0 state = %s, want refused", st)
	}
	foundReason := false
	for _, ev := range toItems(t, p["events"]) {
		if str(ev, "detail_key") == "job.reason.notStarted" {
			foundReason = true
		}
	}
	if !foundReason {
		t.Errorf("plan events missing job.reason.notStarted: %v", p["events"])
	}
	if after := ag0.getItems("/agent/jobs"); len(after) != 0 {
		t.Fatalf("finalized job still listed in GET /agent/jobs: %v", after)
	}
}

// Defect 14 & rule "Final results of started jobs are always processed":
// When a running plan returned to needs-approval (e.g. other-team host joined)
// and its already-running canary fails or expires, the plan immediately
// becomes halted with a hold.
func TestM3bReview2_14_NeedsApprovalPlanHaltsOnRunningFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		expire bool
	}{
		{name: "canary reports rolled-back", expire: false},
		{name: "canary job expires", expire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			admin := e.admin()
			fix := cleanDebian12(t)
			setTargets(t, admin, map[string]any{"kind": "webhook", "url": "https://hooks.example.test/services/" + secret(t), "lang": "en"})
			admin.want("PUT", "/policy", map[string]any{
				"by_priority": map[string]any{"urgent": "approval", "high": "off"},
				"soak":        "1m",
			}, http.StatusOK)

			teamA := admin.createTeam("team-a")
			teamB := admin.createTeam("team-b")
			alice := e.login("alice", admin.createUser("alice", "remediator", teamA))

			m1, m2 := fmt.Sprintf("%032x", 0xfd01), fmt.Sprintf("%032x", 0xfd02)
			cfg1 := e.enroll(admin, "web")
			cfg2 := e.enroll(admin, "web")
			e.patchInventory(cfg1, fix, m1, "web-a1.example.test", true, false)
			e.patchInventory(cfg2, upgradedDebian12(t), m2, "web-b1.example.test", true, false)
			h1 := admin.hostIDByMachine(m1)
			h2 := admin.hostIDByMachine(m2)
			admin.want("PATCH", "/hosts/"+h1, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
			admin.want("PATCH", "/hosts/"+h2, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

			pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
			alice.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
			job1 := str(hostEntry(t, admin.getMap("/plans/"+pid), h1), "job_id")
			ag1 := e.withToken(cfg1.Token)
			if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body), "state"); st != "running" {
				t.Fatalf("claim = %s, want running", st)
			}

			// Team B host joins -> plan demotes to needs-approval while H1 is running.
			e.clock.Set(T0.Add(2 * time.Minute))
			e.patchInventory(cfg2, fix, m2, "web-b1.example.test", true, false)
			if st := str(admin.getMap("/plans/"+pid), "state"); st != "needs-approval" {
				t.Fatalf("state after join = %s, want needs-approval", st)
			}

			wantHostState := "rolled-back"
			if tc.expire {
				wantHostState = "lost"
				e.clock.Set(T0.Add(2 * time.Hour))
				if err := e.srv.RolloutTick(context.Background()); err != nil {
					t.Fatal(err)
				}
			} else {
				ag1.want("POST", "/agent/jobs/"+job1+"/events", map[string]any{
					"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "rolled-back", "status": "passed"}},
					"state":  "rolled-back",
					"tx":     "20261218T000200Z-00000014",
				}, http.StatusOK)
			}

			p := admin.getMap("/plans/" + pid)
			if str(p, "state") != "halted" {
				t.Fatalf("plan state after canary %s while needs-approval = %s, want halted", wantHostState, str(p, "state"))
			}
			if st := hostStates(t, p)[h1]; st != wantHostState {
				t.Fatalf("h1 state = %s, want %s", st, wantHostState)
			}
			holds := admin.getItems("/holds")
			if len(holds) != 1 || str(holds[0], "host_id") != h1 || str(holds[0], "reason") != wantHostState {
				t.Fatalf("holds = %v, want 1 hold with reason %s", holds, wantHostState)
			}
			// A halted plan cannot simply be approved.
			admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusConflict)
			eventually(t, "rollout-halted notification", func() bool {
				return len(e.rec.ofKind("rollout-halted")) == 1
			})
		})
	}
}

// Defect 15 & rule "Host deletion keeps plan history":
// Deleting a host with a sent or running job is refused (409) until the job is
// final or the plan is stopped and the job expired; finished plan rows keep
// the hostname and events.
func TestM3bReview2_15_HostDeletionRefusedWithOpenJobAndKeepsHistory(t *testing.T) {
	findByHostname := func(t *testing.T, p map[string]any, hostname string) map[string]any {
		t.Helper()
		for _, h := range toItems(t, p["hosts"]) {
			if str(h, "hostname") == hostname {
				return h
			}
		}
		t.Fatalf("hostname %q missing from plan %v hosts=%v", hostname, p["id"], p["hosts"])
		return nil
	}

	t.Run("delete refused with 409 while sent or running, allowed once stopped job expires", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		h0 := r.hosts[0]
		job0 := r.jobOf(t, pid, h0.id)

		// Sent job -> 409.
		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusConflict)

		// Running job -> 409.
		ag0 := r.e.withToken(h0.cfg.Token)
		if st := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("claim = %s, want running", st)
		}
		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusConflict)

		// Plan stopped while job is still running (not expired) -> still 409.
		r.admin.want("POST", "/plans/"+pid+"/stop", map[string]any{"reason": "decommission"}, http.StatusOK)
		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusConflict)

		// Once the stopped plan's running job expires -> DELETE succeeds (204) and history keeps hostname.
		r.e.clock.Set(T0.Add(2 * time.Hour))
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusNoContent)

		p := r.plan(t, pid)
		row := findByHostname(t, p, h0.name)
		if str(row, "state") != "lost" {
			t.Fatalf("deleted host plan row = %v, want state=lost with hostname preserved", row)
		}
	})

	t.Run("deleting rolled-back canary preserves halted state, hostname, and events", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		r.hosts[0].eng.state = patch.StateRolledBack
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		h0, h1 := r.hosts[0], r.hosts[1]
		h0.poll(t)
		if st := str(r.plan(t, pid), "state"); st != "halted" {
			t.Fatalf("plan state = %s, want halted", st)
		}

		// Canary job is final -> deletion allowed, but plan history must stay intact.
		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusNoContent)
		if err := r.e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}

		p := r.plan(t, pid)
		if str(p, "state") != "halted" {
			t.Fatalf("plan state after deleting failed canary = %s, want halted", str(p, "state"))
		}
		row := findByHostname(t, p, h0.name)
		if str(row, "state") != "rolled-back" {
			t.Fatalf("deleted canary row = %v, want state=rolled-back", row)
		}
		if len(toItems(t, p["events"])) == 0 {
			t.Errorf("canary job events were lost when host was deleted")
		}
		if st := hostStates(t, p)[h1.id]; st != "pending" {
			t.Fatalf("ring 1 host H1 state = %s after deleting failed canary, want pending", st)
		}
		if jobs := r.e.withToken(h1.cfg.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("ring 1 received job after deleting failed canary: %v", jobs)
		}
	})

	t.Run("deleting host after done plan keeps hostname in plan history", func(t *testing.T) {
		r := newReview2Env(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]
		h0.poll(t)
		if st := str(r.plan(t, pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}

		r.admin.want("DELETE", "/hosts/"+h0.id, nil, http.StatusNoContent)
		p := r.plan(t, pid)
		row := findByHostname(t, p, h0.name)
		if str(row, "state") != "done" {
			t.Fatalf("deleted host row in done plan = %v, want state=done with hostname preserved", row)
		}
	})
}

// Defect 16 & rule "Event delivery" (server + agent end-to-end):
// Large event streams (1,005 events or >1 MiB total) are delivered in batches
// and stored completely on the server with zero dropped events.
func TestM3bReview2_16_LargeEventReportPreserved(t *testing.T) {
	t.Run("1005 events delivered via real agent and server keep first and last events", func(t *testing.T) {
		r := newReview2Env(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]

		const total = 1005
		h0.jobs.Engine = &customStubEngine{
			applyFn: func(ctx context.Context, req patch.Request, n int) (patch.Tx, error) {
				evs := make([]patch.Event, total)
				for i := range evs {
					evs[i] = patch.Event{
						Time:   T0.Add(time.Duration(i) * time.Millisecond),
						Step:   patch.StateChecking,
						Status: "passed",
						Detail: fmt.Sprintf("srv-ev-%04d", i),
					}
				}
				return patch.Tx{
					ID:      "20261218T000016Z-00000001",
					State:   patch.StateDone,
					Request: req,
					Events:  evs,
				}, nil
			},
		}
		h0.poll(t)

		p := r.plan(t, pid)
		if str(p, "state") != "done" {
			t.Fatalf("plan state = %s, want done", str(p, "state"))
		}
		events := toItems(t, p["events"])
		if len(events) != total {
			t.Fatalf("stored events = %d, want all %d", len(events), total)
		}
		if str(events[0], "detail") != "srv-ev-0000" || str(events[total-1], "detail") != "srv-ev-1004" {
			t.Errorf("first=%q last=%q, want srv-ev-0000 .. srv-ev-1004", str(events[0], "detail"), str(events[total-1], "detail"))
		}
	})

	t.Run("120 large events totaling >1 MiB are preserved without 413 or event stripping", func(t *testing.T) {
		r := newReview2Env(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		h0 := r.hosts[0]

		const total = 120
		pad := strings.Repeat("x", 16*1024)
		h0.jobs.Engine = &customStubEngine{
			applyFn: func(ctx context.Context, req patch.Request, n int) (patch.Tx, error) {
				evs := make([]patch.Event, total)
				for i := range evs {
					evs[i] = patch.Event{
						Time:   T0.Add(time.Duration(i) * time.Millisecond),
						Step:   patch.StateInstalling,
						Status: "passed",
						Detail: fmt.Sprintf("large-%03d-%s", i, pad),
					}
				}
				return patch.Tx{
					ID:      "20261218T000016Z-00000002",
					State:   patch.StateDone,
					Request: req,
					Events:  evs,
				}, nil
			},
		}
		h0.poll(t)

		p := r.plan(t, pid)
		if str(p, "state") != "done" {
			t.Fatalf("plan state = %s, want done", str(p, "state"))
		}
		events := toItems(t, p["events"])
		if len(events) != total {
			t.Fatalf("stored large events = %d, want all %d (none dropped by 413)", len(events), total)
		}
		if !strings.HasPrefix(str(events[0], "detail"), "large-000-") || !strings.HasPrefix(str(events[total-1], "detail"), "large-119-") {
			t.Errorf("first=%q last=%q, want large-000 .. large-119", truncate(str(events[0], "detail"), 32), truncate(str(events[total-1], "detail"), 32))
		}
	})
}

// Defect 18 & rule "Re-enroll of an existing machine":
// An enroll token from an admin may take over the host row with the same
// machine_id (history and holds kept, old agent token revoked), audited.
func TestM3bReview2_18_ReenrollExistingMachine(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	fix := cleanDebian12(t)
	admin.want("PUT", "/policy", map[string]any{
		"by_priority": map[string]any{"urgent": "approval", "high": "off"},
		"soak":        "1m",
	}, http.StatusOK)

	// Enroll H1 and create plan history + a hold via rollback.
	m1 := fmt.Sprintf("%032x", 0xfe01)
	cfgOld := e.enroll(admin, "web")
	e.patchInventory(cfgOld, fix, m1, "web-01.example.test", true, false)
	h1 := admin.hostIDByMachine(m1)

	pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
	admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	fh := e.fakeHost(t, cfgOld, m1, "web-01.example.test")
	fh.id = h1
	fh.eng.state = patch.StateRolledBack
	fh.poll(t)

	if holds := admin.getItems("/holds"); len(holds) != 1 {
		t.Fatalf("initial holds = %v, want 1", holds)
	}
	auditBefore := len(admin.getItems("/audit"))

	// Admin issues a fresh enroll token; same machine re-enrolls without deleting host row.
	cfgNew := e.enroll(admin, "web")
	if cfgNew.Token == cfgOld.Token || cfgNew.ServerKey != e.srv.PublicKey() {
		t.Fatalf("re-enroll returned unexpected config")
	}

	e.clock.Set(T0.Add(5 * time.Minute))
	p := toPayload(t, payloadMap(t, fix, m1, "web-01.example.test"))
	p.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"}
	if err := e.trySend(cfgNew, p); err != nil {
		t.Fatalf("inventory with re-enrolled token failed (defect 18 returned 409): %v", err)
	}

	// Host row identity, plan history, and holds are preserved.
	if hosts := admin.hosts(); len(hosts) != 1 || str(hosts[0], "id") != h1 {
		t.Fatalf("hosts after re-enroll = %v, want single host id=%s", hosts, h1)
	}
	if holds := admin.getItems("/holds"); len(holds) != 1 || str(holds[0], "host_id") != h1 {
		t.Fatalf("holds lost on re-enroll: %v", holds)
	}
	if st := hostStates(t, admin.getMap("/plans/"+pid))[h1]; st != "rolled-back" {
		t.Fatalf("plan history lost on re-enroll: h1 state=%s, want rolled-back", st)
	}

	// Old agent token is revoked; new token works.
	e.withToken(cfgOld.Token).want("GET", "/agent/jobs", nil, http.StatusUnauthorized)
	if r := e.withToken(cfgOld.Token).rawInventory(payloadMap(t, fix, m1, "web-01.example.test")); r.status != http.StatusUnauthorized {
		t.Fatalf("old agent token inventory status = %s, want 401", r)
	}
	e.withToken(cfgNew.Token).want("GET", "/agent/jobs", nil, http.StatusOK)

	// Re-enroll takeover is audited.
	auditAfter := admin.getItems("/audit")
	if len(auditAfter) <= auditBefore {
		t.Fatalf("audit count did not grow on re-enroll (%d -> %d)", auditBefore, len(auditAfter))
	}
	audited := false
	for _, ev := range auditAfter[:len(auditAfter)-auditBefore] {
		act := strings.ToLower(str(ev, "action"))
		tgt := str(ev, "target")
		det := strings.ToLower(str(ev, "detail"))
		if strings.Contains(act, "enroll") || strings.Contains(act, "revoke") || strings.Contains(act, "takeover") ||
			strings.Contains(tgt, "hosts/"+h1) || strings.Contains(det, "reenroll") || strings.Contains(det, "re-enroll") ||
			strings.Contains(det, "revoke") || strings.Contains(det, "takeover") {
			audited = true
			break
		}
	}
	if !audited {
		t.Errorf("no audit entry recorded host takeover / old token revocation: %v", auditAfter[:len(auditAfter)-auditBefore])
	}

	// Security check: an already-bound token of another host still cannot hijack H1's machine_id.
	m2 := fmt.Sprintf("%032x", 0xfe02)
	cfg2 := e.enroll(admin, "web")
	e.patchInventory(cfg2, fix, m2, "web-02.example.test", true, false)
	if r := e.withToken(cfg2.Token).rawInventory(payloadMap(t, fix, m1, "web-02.example.test")); r.status != http.StatusForbidden && r.status != http.StatusConflict {
		t.Fatalf("bound host 2 token spoofing host 1 machine_id = %s, want 403 or 409", r)
	}
}

// Defect 19 & rule "Admin-only writes":
// Emergency stop, hold release, and policy changes require a session of an
// admin user, never an API token (neither "act" nor "read").
func TestM3bReview2_19_AdminOnlyWritesRejectAPITokens(t *testing.T) {
	r := newReview2Env(t, 1, "web")
	r.hosts[0].eng.state = patch.StateRolledBack
	pid := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	r.hosts[0].poll(t)

	holds := r.admin.getItems("/holds")
	if len(holds) != 1 {
		t.Fatalf("holds = %v, want 1", holds)
	}
	holdID := str(holds[0], "id")

	// Admin session turns emergency stop ON.
	r.admin.want("POST", "/emergency-stop", map[string]any{"on": true, "reason": "incident 19"}, http.StatusOK)

	actTok := r.e.withToken(r.admin.apiToken("act"))
	readTok := r.e.withToken(r.admin.apiToken("read"))

	for name, cl := range map[string]*apiClient{"act token": actTok, "read token": readTok} {
		if res := cl.do("POST", "/emergency-stop", map[string]any{"on": false, "reason": "token bypass"}); res.status != http.StatusForbidden {
			t.Errorf("%s POST /emergency-stop (off) = %s, want 403", name, res)
		}
		if res := cl.do("POST", "/emergency-stop", map[string]any{"on": true, "reason": "token bypass"}); res.status != http.StatusForbidden {
			t.Errorf("%s POST /emergency-stop (on) = %s, want 403", name, res)
		}
		if res := cl.do("DELETE", "/holds/"+holdID, nil); res.status != http.StatusForbidden {
			t.Errorf("%s DELETE /holds/%s = %s, want 403", name, holdID, res)
		}
		if res := cl.do("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "auto"}}); res.status != http.StatusForbidden {
			t.Errorf("%s PUT /policy = %s, want 403", name, res)
		}
	}

	// Verify nothing changed.
	if !boolean(r.admin.getMap("/emergency-stop"), "on") {
		t.Fatalf("emergency stop was disabled by an API token")
	}
	if len(r.admin.getItems("/holds")) != 1 {
		t.Fatalf("hold was deleted by an API token")
	}

	// Admin UI session can still perform all three writes.
	r.admin.want("POST", "/emergency-stop", map[string]any{"on": false, "reason": "cleared by admin"}, http.StatusOK)
	r.admin.want("DELETE", "/holds/"+holdID, nil, http.StatusNoContent)
	r.admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]any{"urgent": "approval", "high": "off"}}, http.StatusOK)
}

// Defect 20 & rule "Signing key":
// A signing key with permissions wider than 0600 is refused at server start
// with an error explaining how to fix it.
func TestM3bReview2_20_SigningKeyPermissionsChecked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}

	dir := t.TempDir()
	srv, err := server.New(server.Config{DataDir: dir})
	if err != nil {
		t.Fatalf("initial server.New: %v", err)
	}
	pub := srv.PublicKey()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	keyPath := filepath.Join(dir, server.SigningKeyFile)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666} {
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatalf("chmod %#o: %v", mode, err)
		}
		badSrv, err := server.New(server.Config{DataDir: dir})
		if err == nil {
			badSrv.Close()
			t.Fatalf("server.New accepted signing.key with mode %#o, want refusal", mode)
		}
		msg := strings.ToLower(err.Error())
		if !strings.Contains(msg, "0600") && !strings.Contains(msg, "600") && !strings.Contains(msg, "chmod") {
			t.Errorf("error for mode %#o = %q, want remediation guidance mentioning 0600 or chmod", mode, err.Error())
		}
	}

	// Restoring 0600 allows startup with the original key intact.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	srv2, err := server.New(server.Config{DataDir: dir})
	if err != nil {
		t.Fatalf("server.New after restoring 0600: %v", err)
	}
	defer srv2.Close()
	if srv2.PublicKey() != pub {
		t.Errorf("public key changed after restoring permissions")
	}
}

// Defect 21 & rule "reboot_required":
// reboot_required from the final report is stored on the host and shown in
// GET /hosts/{id}.
func TestM3bReview2_21_RebootRequiredStoredOnHost(t *testing.T) {
	t.Run("final report with reboot_required updates GET /hosts/{id}", func(t *testing.T) {
		r := newReview2Env(t, 2, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		h0, h1 := r.hosts[0], r.hosts[1]
		if boolean(r.admin.getMap("/hosts/"+h0.id), "reboot_required") {
			t.Fatalf("h0 reboot_required = true before patch, want false")
		}

		// Direct HTTP final report with reboot_required=true.
		job0 := r.jobOf(t, pid, h0.id)
		ag0 := r.e.withToken(h0.cfg.Token)
		if st := str(asMap(t, ag0.want("GET", "/agent/jobs/"+job0, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("h0 claim = %s, want running", st)
		}
		ag0.want("POST", "/agent/jobs/"+job0+"/events", map[string]any{
			"events":          []any{map[string]any{"time": r.e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":           "done",
			"tx":              "20261218T000021Z-00000001",
			"reboot_required": true,
		}, http.StatusOK)

		got0 := r.admin.getMap("/hosts/" + h0.id)
		rr0, ok := got0["reboot_required"].(bool)
		if !ok || !rr0 {
			t.Fatalf("GET /hosts/%s reboot_required = %v (present=%v), want true", h0.id, got0["reboot_required"], ok)
		}

		// Host 1 runs through agent.Jobs with RebootRequired=false -> stays false.
		h1.poll(t)
		got1 := r.admin.getMap("/hosts/" + h1.id)
		rr1, ok := got1["reboot_required"].(bool)
		if !ok || rr1 {
			t.Fatalf("GET /hosts/%s reboot_required = %v (present=%v), want false", h1.id, got1["reboot_required"], ok)
		}
	})

	t.Run("end-to-end agent engine RebootRequired=true propagates to host", func(t *testing.T) {
		r := newReview2Env(t, 1, "web")
		pid := str(r.start(t), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		h0 := r.hosts[0]
		h0.jobs.Engine = &customStubEngine{
			applyFn: func(ctx context.Context, req patch.Request, n int) (patch.Tx, error) {
				return patch.Tx{
					ID:             "20261218T000021Z-00000002",
					State:          patch.StateDone,
					RebootRequired: true,
					Request:        req,
					Events: []patch.Event{
						{Time: r.e.clock.Now(), Step: patch.StateDone, Status: "passed"},
					},
				}, nil
			},
		}
		h0.poll(t)

		got0 := r.admin.getMap("/hosts/" + h0.id)
		rr0, ok := got0["reboot_required"].(bool)
		if !ok || !rr0 {
			t.Fatalf("GET /hosts/%s reboot_required = %v (present=%v), want true", h0.id, got0["reboot_required"], ok)
		}
	})
}
