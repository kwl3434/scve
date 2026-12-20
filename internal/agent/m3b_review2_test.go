package agent_test

// Regression tests for the second M3b review findings
// (review-input/m3b-review2-findings.md) and the rules added after it
// (review-input/m3-patch.md, "Rules added after the second M3b review").

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

// review2Engine is a configurable fake agent.Engine that lets tests return
// custom transactions (large event lists, reboot_required, etc.) without
// modifying shared helpers in jobs_test.go.
type review2Engine struct {
	mu      sync.Mutex
	calls   []patch.Request
	applyFn func(ctx context.Context, r patch.Request, n int) (patch.Tx, error)
	list    []patch.Tx
}

func (e *review2Engine) Apply(ctx context.Context, r patch.Request) (patch.Tx, error) {
	e.mu.Lock()
	e.calls = append(e.calls, r)
	n := len(e.calls)
	fn := e.applyFn
	e.mu.Unlock()
	if fn != nil {
		return fn(ctx, r, n)
	}
	return patch.Tx{
		ID:      fmt.Sprintf("20261219T100000Z-%08x", n),
		State:   patch.StateDone,
		Request: r,
		Events: []patch.Event{
			{Time: jobNow, Step: patch.StateCheckingBefore, Status: "started"},
			{Time: jobNow.Add(time.Second), Step: patch.StateDone, Status: "passed"},
		},
	}, nil
}

func (e *review2Engine) List() ([]patch.Tx, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]patch.Tx(nil), e.list...), nil
}

func (e *review2Engine) requests() []patch.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]patch.Request(nil), e.calls...)
}

func hasRefusalKey(reports []agent.Report, key string) bool {
	for _, r := range reports {
		if r.State != patch.StateRefused {
			continue
		}
		for _, ev := range r.Events {
			if ev.DetailKey == key {
				return true
			}
		}
	}
	return false
}

// Defect 1 & rule "Re-check right before Apply":
// The local allow_patch switch and local checks file are re-checked immediately
// before Apply, after the claim; any failure reports refused and never runs
// Apply.
func TestM3bReview2_01_RecheckAllowPatchAndChecksBeforeApply(t *testing.T) {
	t.Run("allow-patch turned off during claim prevents Apply", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && r.URL.Path == "/api/v1/agent/jobs/"+jobID {
				// Admin disables patching while the agent is waiting for the claim reply.
				if err := agent.SetAllowPatch(cfgPath, false); err != nil {
					t.Errorf("SetAllowPatch(false): %v", err)
				}
			}
			cs.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)

		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		eng := &fakeEngine{}
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if n := len(eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times after allow-patch off during claim, want 0", n)
		}
		if got := js.got(jobID); !hasRefusalKey(got, jobsig.ReasonAllowPatch) {
			t.Fatalf("reports = %+v, want refused with %s", got, jobsig.ReasonAllowPatch)
		}
	})

	t.Run("allow-patch turned off during first job prevents second queued job", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, cs)

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		job1, doc1, sig1 := signJobFor(t, priv, machineID, jobNow.Add(-2*time.Minute))
		job2, doc2, sig2 := signJobFor(t, priv, machineID, jobNow.Add(-time.Minute))
		js.add(doc1, sig1, job1)
		js.add(doc2, sig2, job2)

		eng := &fakeEngine{
			during: func() {
				if err := agent.SetAllowPatch(cfgPath, false); err != nil {
					t.Errorf("SetAllowPatch(false): %v", err)
				}
			},
		}
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		reqs := eng.requests()
		if len(reqs) != 1 || reqs[0].Origin != "job:"+job1 {
			t.Fatalf("Apply calls = %+v, want only job1 (%s)", reqs, job1)
		}
		if got := js.got(job1); len(got) != 1 || got[0].State != patch.StateDone {
			t.Fatalf("job1 reports = %+v, want done", got)
		}
		if got := js.got(job2); !hasRefusalKey(got, jobsig.ReasonAllowPatch) {
			t.Fatalf("job2 reports = %+v, want refused with %s", got, jobsig.ReasonAllowPatch)
		}
	})

	t.Run("local checks file broken during claim prevents Apply", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		checksPath := filepath.Join(dir, "checks.json")
		if err := os.WriteFile(checksPath, []byte(`{"checks":[],"stateful":false}`), 0o600); err != nil {
			t.Fatal(err)
		}
		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && r.URL.Path == "/api/v1/agent/jobs/"+jobID {
				// checks.json becomes corrupted right before Apply.
				if err := os.WriteFile(checksPath, []byte(`{corrupt`), 0o600); err != nil {
					t.Errorf("corrupt checks.json: %v", err)
				}
			}
			cs.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)

		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		eng := &fakeEngine{}
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  loadChecksFile(checksPath),
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if n := len(eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times with broken checks.json before Apply, want 0", n)
		}
		if got := js.got(jobID); !hasRefusalKey(got, agent.ReasonInvalidConfig) {
			t.Fatalf("reports = %+v, want refused with %s", got, agent.ReasonInvalidConfig)
		}
	})
}

// Defect 7 & rule "Re-check right before Apply":
// The job's not_after and issued_at skew are checked again immediately before
// Apply, after the claim and repository resolution.
func TestM3bReview2_07_RecheckExpiryAndSkewBeforeApply(t *testing.T) {
	t.Run("expired during repository lookup after claim refuses without Apply", func(t *testing.T) {
		f := newJobFixture(t)
		var mu sync.Mutex
		now := jobNow.Add(time.Hour + time.Minute - time.Second) // 1s before not_after
		f.jobs.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		f.jobs.Sources = func(ctx context.Context, job jobsig.Job) (patch.Sources, error) {
			// Sources lookup takes 10s, pushing now past not_after.
			mu.Lock()
			now = now.Add(10 * time.Second)
			mu.Unlock()
			return patch.Sources{InternalOnly: true}, nil
		}

		id := f.addJob(t, jobNow, nil) // not_after = jobNow + 1h1m
		f.poll(t)

		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times on job expired during Sources, want 0", n)
		}
		refusedWith(t, f.srv.got(id), jobsig.ReasonExpired)
	})

	t.Run("expired during claim HTTP round-trip refuses without Apply", func(t *testing.T) {
		f := newJobFixture(t)
		var mu sync.Mutex
		now := jobNow.Add(time.Hour + time.Minute - time.Second) // 1s before not_after
		f.jobs.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		id := f.addJob(t, jobNow, nil)
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.srv.ServeHTTP(w, r)
			if r.Method == "GET" && r.URL.Path == "/api/v1/agent/jobs/"+id {
				mu.Lock()
				now = now.Add(10 * time.Second)
				mu.Unlock()
			}
		})
		ts, fp := tlsServer(t, handler)
		f.jobs.Client = agent.HTTPClient(fp)
		f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp

		f.poll(t)

		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times on job expired during claim, want 0", n)
		}
		refusedWith(t, f.srv.got(id), jobsig.ReasonExpired)
	})

	t.Run("clock stepped backward beyond issued_at skew before Apply refuses", func(t *testing.T) {
		f := newJobFixture(t)
		var mu sync.Mutex
		now := jobNow
		f.jobs.Now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		f.jobs.Sources = func(ctx context.Context, job jobsig.Job) (patch.Sources, error) {
			// System clock steps backward by 10m so issued_at > now + 5m skew.
			mu.Lock()
			now = jobNow.Add(-10 * time.Minute)
			mu.Unlock()
			return patch.Sources{InternalOnly: true}, nil
		}

		id := f.addJob(t, jobNow, nil)
		f.poll(t)

		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times when issued_at exceeded skew before Apply, want 0", n)
		}
		refusedWith(t, f.srv.got(id), jobsig.ReasonNotYet)
	})
}

// Defect 8 & rule "Replay list is clock-safe":
// The agent keeps every job id it has claimed or refused until 7 days after
// that job's not_after measured by the job's own times, and never forgets an
// id while its not_after is later than the newest issued_at it has seen.
// Removing entries never depends on the current wall clock alone.
func TestM3bReview2_08_ReplayListClockSafe(t *testing.T) {
	t.Run("wall clock jumping forward 8 days and back cannot replay job A", func(t *testing.T) {
		f := newJobFixture(t)
		now := jobNow
		f.jobs.Now = func() time.Time { return now }

		// Job A runs and completes at jobNow (not_after = jobNow + 1h1m).
		jobA := f.addJob(t, jobNow, nil)
		f.poll(t)
		if n := len(f.eng.requests()); n != 1 {
			t.Fatalf("Apply calls after job A = %d, want 1", n)
		}

		// Host wall clock jumps 8 days forward; job B (with normal issued_at = jobNow+10m)
		// is processed and refused as expired, which saves the replay list.
		now = jobNow.Add(8 * 24 * time.Hour)
		jobB := f.addJob(t, jobNow.Add(10*time.Minute), nil)
		f.poll(t)
		refusedWith(t, f.srv.got(jobB), jobsig.ReasonExpired)

		// Wall clock returns to normal (still inside job A's validity window).
		// Even after restarting with a fresh agent.Jobs reading the same SeenFile,
		// job A must still be rejected as replayed.
		now = jobNow.Add(5 * time.Minute)
		f.srv.setState(jobA, "sent")
		restarted := &agent.Jobs{
			Client:     f.jobs.Client,
			Config:     f.jobs.Config,
			MachineID:  f.jobs.MachineID,
			Engine:     f.eng,
			EngineName: f.jobs.EngineName,
			Local:      f.jobs.Local,
			SeenFile:   f.jobs.SeenFile,
			Now:        func() time.Time { return now },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}
		if _, err := restarted.Poll(context.Background()); err != nil {
			t.Fatalf("restarted Poll: %v", err)
		}
		if n := len(f.eng.requests()); n != 1 {
			t.Fatalf("replayed job A ran again after clock jump: Apply calls = %d, want 1", n)
		}
		gotA := f.srv.got(jobA)
		if len(gotA) < 2 || gotA[len(gotA)-1].State != patch.StateRefused || len(gotA[len(gotA)-1].Events) == 0 ||
			gotA[len(gotA)-1].Events[0].DetailKey != jobsig.ReasonReplayed {
			t.Fatalf("job A reports after replay attempt = %+v, want refused with %s", gotA, jobsig.ReasonReplayed)
		}
	})

	t.Run("long-lived job with not_after after newest issued_at is never pruned by wall clock", func(t *testing.T) {
		f := newJobFixture(t)
		now := jobNow
		f.jobs.Now = func() time.Time { return now }

		// Job A is valid for 20 hours.
		jobA := f.addJob(t, jobNow, func(j *jobsig.Job) {
			j.NotAfter = jobNow.Add(20 * time.Hour)
		})
		f.poll(t)
		if len(f.eng.requests()) != 1 {
			t.Fatalf("Apply calls = %d, want 1", len(f.eng.requests()))
		}

		// Wall clock jumps 15 days ahead while newest server issued_at is only jobNow+1h.
		now = jobNow.Add(15 * 24 * time.Hour)
		f.addJob(t, jobNow.Add(time.Hour), nil)
		f.poll(t)

		// Clock returns to jobNow+2h; job A must still be in the replay list.
		now = jobNow.Add(2 * time.Hour)
		f.srv.setState(jobA, "sent")
		f.poll(t)
		if len(f.eng.requests()) != 1 {
			t.Fatalf("job A ran again after wall-clock jump: Apply calls = %d, want 1", len(f.eng.requests()))
		}
		if !hasRefusalKey(f.srv.got(jobA), jobsig.ReasonReplayed) {
			t.Fatalf("job A reports = %+v, want refused with %s", f.srv.got(jobA), jobsig.ReasonReplayed)
		}
	})

	t.Run("refused job id is persisted in replay list and cannot be replayed", func(t *testing.T) {
		f := newJobFixture(t)
		f.jobs.Config.AllowPatch = false
		id := f.addJob(t, jobNow, nil)
		f.poll(t)
		refusedWith(t, f.srv.got(id), jobsig.ReasonAllowPatch)

		// Even after allow_patch is enabled, the same refused job ID must be rejected as replayed.
		f.jobs.Config.AllowPatch = true
		f.srv.setState(id, "sent")
		f.poll(t)
		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("previously refused job ran when re-listed: Apply calls = %d, want 0", n)
		}
		got := f.srv.got(id)
		if len(got) != 2 || got[1].State != patch.StateRefused || len(got[1].Events) == 0 ||
			got[1].Events[0].DetailKey != jobsig.ReasonReplayed {
			t.Fatalf("reports for replayed refused job = %+v, want second report refused with %s", got, jobsig.ReasonReplayed)
		}
	})
}

// Defect 13 & rule "Claim recovery" (agent side):
// GET /agent/jobs also lists this host's running jobs; the agent, on start,
// reports a job it claimed but never started (no engine journal for job:<id>)
// as refused with job.reason.notStarted.
func TestM3bReview2_13_ClaimRecoveryReportsNotStarted(t *testing.T) {
	// runningListServer wraps combinedServer so GET /api/v1/agent/jobs returns
	// both "sent" and "running" jobs with their state, matching the M3b review 2 server contract.
	wrapRunningList := func(cs *combinedServer) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/agent/jobs" && r.Method == "GET" {
				if r.Header.Get("Authorization") != "Bearer "+cs.jobs.token {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				cs.jobs.mu.Lock()
				out := []map[string]any{}
				for _, j := range cs.jobs.jobs {
					st := cs.jobs.state[j.id]
					if st == "sent" || st == "running" {
						out = append(out, map[string]any{"id": j.id, "job": j.doc, "sig": j.sig, "state": st})
					}
				}
				cs.jobs.mu.Unlock()
				json.NewEncoder(w).Encode(out)
				return
			}
			cs.ServeHTTP(w, r)
		})
	}

	t.Run("claimed job with dropped claim response (not in seen list, no journal) reported notStarted", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, wrapRunningList(cs))

		// Server already marked the job running on claim, but the agent never received the reply.
		id, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, id)
		js.setState(id, "running")

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		eng := &fakeEngine{} // no engine journal for job:<id>
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if n := len(eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times for never-started running job, want 0", n)
		}
		if got := js.got(id); !hasRefusalKey(got, "job.reason.notStarted") {
			t.Fatalf("reports for never-started running job = %+v, want refused with job.reason.notStarted", got)
		}
	})

	t.Run("claimed job in seen list without engine journal reported notStarted", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, wrapRunningList(cs))

		id, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, id)
		js.setState(id, "running")

		dir := t.TempDir()
		seenPath := filepath.Join(dir, "jobs-seen.json")
		seenData, _ := json.Marshal(map[string]any{
			"jobs": map[string]any{
				id: map[string]any{"not_after": jobNow.Add(time.Hour), "reported": false},
			},
		})
		if err := os.WriteFile(seenPath, seenData, 0o600); err != nil {
			t.Fatal(err)
		}

		cfgPath := filepath.Join(dir, "agent.json")
		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		eng := &fakeEngine{} // crashed before creating engine journal
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   seenPath,
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if n := len(eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times, want 0", n)
		}
		if got := js.got(id); !hasRefusalKey(got, "job.reason.notStarted") {
			t.Fatalf("reports = %+v, want refused with job.reason.notStarted", got)
		}
	})

	t.Run("running job with finished engine journal reports actual tx state instead of notStarted", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, wrapRunningList(cs))

		id, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, id)
		js.setState(id, "running")

		dir := t.TempDir()
		seenPath := filepath.Join(dir, "jobs-seen.json")
		seenData, _ := json.Marshal(map[string]any{
			"jobs": map[string]any{
				id: map[string]any{"not_after": jobNow.Add(time.Hour), "reported": false},
			},
		})
		if err := os.WriteFile(seenPath, seenData, 0o600); err != nil {
			t.Fatal(err)
		}

		cfgPath := filepath.Join(dir, "agent.json")
		cfg := agent.Config{
			Server: ts.URL, Token: js.token, Fingerprint: fp,
			ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		eng := &fakeEngine{
			list: []patch.Tx{{
				ID:      "20261219T100000Z-00000099",
				State:   patch.StateDone,
				Request: patch.Request{Origin: "job:" + id},
				Events:  []patch.Event{{Time: jobNow, Step: patch.StateDone, Status: "passed"}},
			}},
		}
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   seenPath,
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		got := js.got(id)
		if len(got) != 1 || got[0].State != patch.StateDone || got[0].Tx != "20261219T100000Z-00000099" {
			t.Fatalf("reports = %+v, want single done report from engine journal", got)
		}
	})
}

// Defect 16 & rule "Event delivery" (agent side):
// The agent sends events in batches of at most 200 events and at most 512 KiB,
// preserving every engine event without triggering 413 or dropping events.
func TestM3bReview2_16_EventBatchingLimits(t *testing.T) {
	const (
		maxBatchEvents = 200
		maxBatchBytes  = 512 * 1024
		serverMaxBody  = 1 << 20
	)

	type batchRecord struct {
		bytes  int
		report agent.Report
	}

	runBatchCase := func(t *testing.T, events []patch.Event) ([]batchRecord, int) {
		t.Helper()
		f := newJobFixture(t)
		eng := &review2Engine{
			applyFn: func(ctx context.Context, r patch.Request, n int) (patch.Tx, error) {
				return patch.Tx{
					ID:      "20261219T100000Z-00001016",
					State:   patch.StateDone,
					Request: r,
					Events:  events,
				}, nil
			},
		}
		f.jobs.Engine = eng

		var mu sync.Mutex
		var batches []batchRecord
		var tooLarge int
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/events") {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if len(raw) > serverMaxBody {
					mu.Lock()
					tooLarge++
					mu.Unlock()
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				var rep agent.Report
				if err := json.Unmarshal(raw, &rep); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				batches = append(batches, batchRecord{bytes: len(raw), report: rep})
				mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
			f.srv.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)
		f.jobs.Client = agent.HTTPClient(fp)
		f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp

		f.addJob(t, jobNow, nil)
		f.poll(t)

		mu.Lock()
		defer mu.Unlock()
		return append([]batchRecord(nil), batches...), tooLarge
	}

	t.Run("1005 events split into <=200 event batches with zero loss", func(t *testing.T) {
		const total = 1005
		events := make([]patch.Event, total)
		for i := range events {
			events[i] = patch.Event{
				Time:   jobNow.Add(time.Duration(i) * time.Millisecond),
				Step:   patch.StateChecking,
				Status: "passed",
				Detail: fmt.Sprintf("ev-%04d", i),
			}
		}

		batches, tooLarge := runBatchCase(t, events)
		if tooLarge != 0 {
			t.Fatalf("received %d 413 responses, want 0", tooLarge)
		}
		if len(batches) < 6 {
			t.Fatalf("batches = %d, want >= 6 for %d events", len(batches), total)
		}
		seen := map[string]bool{}
		finalState := ""
		finalTx := ""
		for i, b := range batches {
			if len(b.report.Events) > maxBatchEvents {
				t.Errorf("batch %d had %d events, want <= %d", i, len(b.report.Events), maxBatchEvents)
			}
			if b.bytes > maxBatchBytes {
				t.Errorf("batch %d was %d bytes, want <= %d", i, b.bytes, maxBatchBytes)
			}
			for _, ev := range b.report.Events {
				seen[ev.Detail] = true
			}
			if b.report.State != "" {
				finalState = b.report.State
				finalTx = b.report.Tx
			}
		}
		if len(seen) != total || !seen["ev-0000"] || !seen["ev-1004"] {
			t.Fatalf("delivered %d unique events (first=%v last=%v), want all %d", len(seen), seen["ev-0000"], seen["ev-1004"], total)
		}
		if finalState != patch.StateDone || finalTx != "20261219T100000Z-00001016" {
			t.Fatalf("final state=%q tx=%q, want done / 20261219T100000Z-00001016", finalState, finalTx)
		}
	})

	t.Run("120 events exceeding 1 MiB total split into <=512 KiB batches without 413", func(t *testing.T) {
		const total = 120
		pad := strings.Repeat("a", 16*1024)
		events := make([]patch.Event, total)
		for i := range events {
			events[i] = patch.Event{
				Time:   jobNow.Add(time.Duration(i) * time.Millisecond),
				Step:   patch.StateInstalling,
				Status: "passed",
				Detail: fmt.Sprintf("big-%03d-%s", i, pad),
			}
		}

		batches, tooLarge := runBatchCase(t, events)
		if tooLarge != 0 {
			t.Fatalf("received %d 413 responses on >1 MiB event list, want 0", tooLarge)
		}
		if len(batches) < 4 {
			t.Fatalf("batches = %d, want >= 4 to stay under 512 KiB per batch", len(batches))
		}
		seen := map[string]bool{}
		finalState := ""
		for i, b := range batches {
			if len(b.report.Events) > maxBatchEvents {
				t.Errorf("batch %d had %d events, want <= %d", i, len(b.report.Events), maxBatchEvents)
			}
			if b.bytes > maxBatchBytes {
				t.Errorf("batch %d was %d bytes, want <= %d", i, b.bytes, maxBatchBytes)
			}
			for _, ev := range b.report.Events {
				if idx := strings.Index(ev.Detail, "-aaa"); idx > 0 {
					seen[ev.Detail[:idx]] = true
				}
			}
			if b.report.State != "" {
				finalState = b.report.State
			}
		}
		if len(seen) != total || !seen["big-000"] || !seen["big-119"] {
			t.Fatalf("delivered %d unique big events (first=%v last=%v), want all %d", len(seen), seen["big-000"], seen["big-119"], total)
		}
		if finalState != patch.StateDone {
			t.Fatalf("final state = %q, want done", finalState)
		}
	})
}

// Defect 17 & rule "Event delivery" (persistent undelivered reports):
// Final reports that could not be delivered (including pre-engine refusals
// after claim when there is no engine transaction) are stored on disk
// (job-reports/ alongside jobs-seen.json, fsynced) and resent after restart.
func TestM3bReview2_17_UndeliveredFinalReportPersistsAcrossRestart(t *testing.T) {
	t.Run("post-claim Sources refusal survives restart after 503", func(t *testing.T) {
		f := newJobFixture(t)
		stateDir := t.TempDir()
		seenPath := filepath.Join(stateDir, "jobs-seen.json")
		f.jobs.SeenFile = seenPath
		f.jobs.Attempts = 2
		f.jobs.Sources = func(context.Context, jobsig.Job) (patch.Sources, error) {
			return patch.Sources{}, errors.New("internal repo unavailable")
		}
		f.srv.mu.Lock()
		f.srv.fail = 10
		f.srv.failCode = http.StatusServiceUnavailable
		f.srv.mu.Unlock()

		id := f.addJob(t, jobNow, nil)
		f.poll(t)

		if len(f.eng.requests()) != 0 {
			t.Fatalf("Apply called %d times, want 0", len(f.eng.requests()))
		}
		if got := f.srv.got(id); len(got) != 0 {
			t.Fatalf("reports during 503 outage = %+v, want none yet", got)
		}

		// Server recovers; agent restarts with empty memory and empty engine journal list.
		f.srv.mu.Lock()
		f.srv.fail = 0
		f.srv.mu.Unlock()

		restarted := &agent.Jobs{
			Client:     f.jobs.Client,
			Config:     f.jobs.Config,
			MachineID:  f.jobs.MachineID,
			Engine:     &fakeEngine{},
			EngineName: "apt",
			SeenFile:   seenPath,
			Now:        func() time.Time { return jobNow.Add(time.Minute) },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}
		restarted.Recovered(context.Background(), nil)
		if _, err := restarted.Poll(context.Background()); err != nil {
			t.Fatalf("restarted Poll: %v", err)
		}

		refusedWith(t, f.srv.got(id), jobsig.ReasonSources)

		// Once delivered, a subsequent restart must not resend the report again.
		restarted2 := &agent.Jobs{
			Client:     f.jobs.Client,
			Config:     f.jobs.Config,
			MachineID:  f.jobs.MachineID,
			Engine:     &fakeEngine{},
			EngineName: "apt",
			SeenFile:   seenPath,
			Now:        func() time.Time { return jobNow.Add(2 * time.Minute) },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}
		restarted2.Recovered(context.Background(), nil)
		if _, err := restarted2.Poll(context.Background()); err != nil {
			t.Fatalf("second restart Poll: %v", err)
		}
		if len(f.srv.got(id)) != 1 {
			t.Errorf("report duplicated after successful delivery: %+v", f.srv.got(id))
		}
	})

	t.Run("pre-claim allow_patch refusal survives restart after 503", func(t *testing.T) {
		f := newJobFixture(t)
		stateDir := t.TempDir()
		seenPath := filepath.Join(stateDir, "jobs-seen.json")
		f.jobs.SeenFile = seenPath
		f.jobs.Attempts = 2
		f.jobs.Config.AllowPatch = false
		f.srv.mu.Lock()
		f.srv.fail = 10
		f.srv.failCode = http.StatusServiceUnavailable
		f.srv.mu.Unlock()

		id := f.addJob(t, jobNow, nil)
		f.poll(t)
		if len(f.srv.got(id)) != 0 {
			t.Fatalf("reports during 503 = %+v, want none yet", f.srv.got(id))
		}

		// Server recovers and removes the job from GET /jobs (or keeps it);
		// the persisted report must be resent on restart.
		f.srv.mu.Lock()
		f.srv.fail = 0
		f.srv.state[id] = "running"
		f.srv.mu.Unlock()

		restarted := &agent.Jobs{
			Client:     f.jobs.Client,
			Config:     f.jobs.Config,
			MachineID:  f.jobs.MachineID,
			Engine:     &fakeEngine{},
			EngineName: "apt",
			SeenFile:   seenPath,
			Now:        func() time.Time { return jobNow.Add(time.Minute) },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}
		restarted.Recovered(context.Background(), nil)
		if _, err := restarted.Poll(context.Background()); err != nil {
			t.Fatalf("restarted Poll: %v", err)
		}
		refusedWith(t, f.srv.got(id), jobsig.ReasonAllowPatch)
	})
}

// Defect 21 & rule "reboot_required" (agent side):
// The agent includes reboot_required from the engine's final transaction in
// the final job report sent to POST /agent/jobs/{id}/events.
func TestM3bReview2_21_FinalReportIncludesRebootRequired(t *testing.T) {
	f := newJobFixture(t)
	eng := &review2Engine{
		applyFn: func(ctx context.Context, r patch.Request, n int) (patch.Tx, error) {
			return patch.Tx{
				ID:             "20261219T100000Z-00002121",
				State:          patch.StateDone,
				RebootRequired: true,
				Request:        r,
				Events: []patch.Event{
					{Time: jobNow, Step: patch.StateDone, Status: "passed"},
				},
			}, nil
		},
	}
	f.jobs.Engine = eng

	var mu sync.Mutex
	var rawReports []map[string]any
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/events") {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			rawReports = append(rawReports, m)
			mu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		f.srv.ServeHTTP(w, r)
	})
	ts, fp := tlsServer(t, handler)
	f.jobs.Client = agent.HTTPClient(fp)
	f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp

	f.addJob(t, jobNow, nil)
	f.poll(t)

	mu.Lock()
	got := append([]map[string]any(nil), rawReports...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("no report posted")
	}
	foundFinal := false
	for _, m := range got {
		if s, _ := m["state"].(string); s == patch.StateDone {
			foundFinal = true
			rr, ok := m["reboot_required"].(bool)
			if !ok || !rr {
				t.Fatalf("final report = %v, want reboot_required=true", m)
			}
		}
	}
	if !foundFinal {
		t.Fatalf("no final done report in %v", got)
	}
}
