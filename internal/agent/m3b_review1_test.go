package agent_test

// Regression tests for the first M3b review findings
// (review-input/m3b-review1-findings.md) and the rules added after it
// (review-input/m3-patch.md, "Rules added after the first M3b review").
//
// Expected package contract for the agent run-loop tests (Run delegates to
// RunWith with zero RunOptions):
//
//   type RunOptions struct {
//       Collector  *Collector                                       // nil = Collector{Root: "/"}
//       LoadLocal  func() (patch.LocalConfig, error)                // nil = patch.LoadLocalConfig(patch.LocalConfigPath)
//       Engine     Engine                                           // non-nil enables the job loop even off Linux
//       EngineName string                                           // "apt", "dnf" or "yum" when Engine != nil
//       Recover    func(context.Context) ([]patch.Tx, error)        // nil = no-op when Engine != nil; production uses eng.Recover
//       SeenFile   string                                           // "" = SeenPath()
//       Now        func() time.Time                                 // nil = time.Now
//       Sleep      func(ctx context.Context, d time.Duration) error // nil = real timer
//       Logf       func(format string, args ...any)                 // nil = log.Printf
//   }
//
//   func RunWith(ctx context.Context, path string, once bool, interval time.Duration, opt RunOptions) error

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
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

// Defect 4 & rule "Foreign jobs":
// The agent checks the signature first, then the machine id; a document for
// another machine is never reported, whatever else is wrong with it.
func TestForeignJobNeverReported(t *testing.T) {
	otherMachine := strings.Repeat("f", 32)

	t.Run("unknown schema for another machine is silent", func(t *testing.T) {
		f := newJobFixture(t)
		id, doc, sig := f.job(t, jobNow, func(j *jobsig.Job) {
			j.Schema = "scve.job/v2"
			j.MachineID = otherMachine
		})
		f.srv.add(doc, sig, id)
		f.poll(t)
		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times, want 0", n)
		}
		if got := f.srv.got(id); len(got) != 0 {
			t.Fatalf("reported %+v for another machine's job with unknown schema, want nothing reported", got)
		}
		if len(f.logs) == 0 {
			t.Error("expected a local log entry for ignored foreign job")
		}
	})

	t.Run("strict parse failure for another machine is silent", func(t *testing.T) {
		f := newJobFixture(t)
		id, doc, _ := f.job(t, jobNow, func(j *jobsig.Job) {
			j.MachineID = otherMachine
		})
		// Add an unknown v2 field so strict Parse fails while the signature is valid.
		modified := []byte(strings.Replace(string(doc), `"plan":7`, `"plan":7,"v2_extra":true`, 1))
		if bytes.Equal(modified, doc) {
			t.Fatal("test setup failed to inject unknown field")
		}
		sig := jobsig.Sign(f.priv, modified)
		f.srv.add(modified, sig, id)
		f.poll(t)
		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times, want 0", n)
		}
		if got := f.srv.got(id); len(got) != 0 {
			t.Fatalf("reported %+v for another machine's unparseable job, want nothing reported", got)
		}
		if len(f.logs) == 0 {
			t.Error("expected a local log entry for ignored foreign job")
		}
	})

	t.Run("unknown schema for this machine is still reported as refused", func(t *testing.T) {
		f := newJobFixture(t)
		id := f.addJob(t, jobNow, func(j *jobsig.Job) {
			j.Schema = "scve.job/v2"
		})
		f.poll(t)
		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times, want 0", n)
		}
		refusedWith(t, f.srv.got(id), jobsig.ReasonSchema)
	})

	t.Run("bad signature is checked first and never reported", func(t *testing.T) {
		f := newJobFixture(t)
		_, wrongPriv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		id, doc, _ := f.job(t, jobNow, func(j *jobsig.Job) {
			j.Schema = "scve.job/v2"
		})
		f.srv.add(doc, jobsig.Sign(wrongPriv, doc), id)
		f.poll(t)
		if n := len(f.eng.requests()); n != 0 {
			t.Fatalf("Apply called %d times, want 0", n)
		}
		if got := f.srv.got(id); len(got) != 0 {
			t.Fatalf("reported %+v for bad signature, want nothing reported", got)
		}
		if len(f.logs) == 0 {
			t.Error("expected a local log entry for bad signature")
		}
	})

	t.Run("jobsig.Check checks machine id before schema", func(t *testing.T) {
		err := jobsig.Check(jobsig.Job{Schema: "scve.job/v2", MachineID: otherMachine}, jobMachine, jobNow, nil)
		if err == nil {
			t.Fatal("Check accepted unknown schema + wrong machine id")
		}
		if !jobsig.Silent(err) || jobsig.Reason(err) != jobsig.ReasonMachine {
			t.Fatalf("Check error = %v (reason=%s silent=%v), want silent %s", err, jobsig.Reason(err), jobsig.Silent(err), jobsig.ReasonMachine)
		}
	})
}

// Defect 2 & rule "Long event fields" (agent side):
// The agent keeps a report that got a 5xx or a network error and retries it;
// on 4xx it retries once with all details dropped (state and tx id only).
func TestReportRetryOn5xxAndStrippedRetryOn4xx(t *testing.T) {
	t.Run("4xx retries once with details dropped (state and tx id only)", func(t *testing.T) {
		f := newJobFixture(t)
		f.eng.state = patch.StateRolledBack

		var mu sync.Mutex
		var received []agent.Report
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/events") {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var rep agent.Report
				if err := json.Unmarshal(raw, &rep); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				received = append(received, rep)
				attempt := len(received)
				mu.Unlock()
				if attempt == 1 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
			f.srv.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)
		f.jobs.Client = agent.HTTPClient(fp)
		f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp

		id := f.addJob(t, jobNow, nil)
		f.poll(t)

		if n := len(f.eng.requests()); n != 1 {
			t.Fatalf("Apply called %d times, want 1", n)
		}
		mu.Lock()
		got := append([]agent.Report(nil), received...)
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("POST /events attempts = %d (%+v), want 2 (original + 1 stripped retry)", len(got), got)
		}
		if got[0].State != patch.StateRolledBack || got[0].Tx == "" || len(got[0].Events) == 0 {
			t.Fatalf("first report = %+v, want rolled-back with tx and events", got[0])
		}
		if got[1].State != patch.StateRolledBack || got[1].Tx != got[0].Tx || len(got[1].Events) != 0 {
			t.Fatalf("stripped 4xx retry = %+v, want state=%q tx=%q with no events/details", got[1], patch.StateRolledBack, got[0].Tx)
		}
		if saved := f.srv.got(id); len(saved) != 1 || saved[0].State != patch.StateRolledBack || saved[0].Tx != got[0].Tx {
			t.Fatalf("server saved reports = %+v, want stripped rolled-back report accepted", saved)
		}
	})

	t.Run("4xx stripped retry stops after one retry when 4xx persists", func(t *testing.T) {
		f := newJobFixture(t)
		var mu sync.Mutex
		var received []agent.Report
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/events") {
				var rep agent.Report
				_ = json.NewDecoder(r.Body).Decode(&rep)
				mu.Lock()
				received = append(received, rep)
				mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.srv.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)
		f.jobs.Client = agent.HTTPClient(fp)
		f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp

		f.addJob(t, jobNow, nil)
		f.poll(t)
		f.poll(t)

		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n != 2 {
			t.Fatalf("POST /events attempts on persistent 400 = %d, want 2 (1 full + 1 stripped retry)", n)
		}
	})

	t.Run("5xx keeps full report and retries on next poll", func(t *testing.T) {
		f := newJobFixture(t)
		f.jobs.Attempts = 2
		f.srv.failCode = http.StatusInternalServerError
		f.srv.fail = 2

		id := f.addJob(t, jobNow, nil)
		f.poll(t)
		if got := f.srv.got(id); len(got) != 0 {
			t.Fatalf("reports after 500s = %+v, want none yet", got)
		}
		f.poll(t)
		got := f.srv.got(id)
		if len(got) != 1 || got[0].State != patch.StateDone || got[0].Tx == "" || len(got[0].Events) != 2 {
			t.Fatalf("retried report after 500 = %+v, want full report with 2 events", got)
		}
	})
}

// combinedServer handles both /api/v1/agent/inventory and /api/v1/agent/jobs*
// for RunWith tests, recording fake-clock timestamps for each request.
type combinedServer struct {
	jobs *jobServer
	now  func() time.Time

	mu        sync.Mutex
	invTimes  []time.Time
	invs      []agent.Payload
	pollTimes []time.Time
	onPoll    func(n int)
	onInv     func(n int)
}

func (s *combinedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.jobs.token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/v1/agent/inventory" && r.Method == "POST" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var p agent.Payload
		if err := json.NewDecoder(zr).Decode(&p); err != nil {
			zr.Close()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		zr.Close()
		s.mu.Lock()
		s.invTimes = append(s.invTimes, s.now())
		s.invs = append(s.invs, p)
		n := len(s.invTimes)
		cb := s.onInv
		s.mu.Unlock()
		if cb != nil {
			cb(n)
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Path == "/api/v1/agent/jobs" && r.Method == "GET" {
		s.mu.Lock()
		s.pollTimes = append(s.pollTimes, s.now())
		n := len(s.pollTimes)
		cb := s.onPoll
		s.mu.Unlock()
		if cb != nil {
			cb(n)
		}
	}
	s.jobs.ServeHTTP(w, r)
}

func (s *combinedServer) snapshot() (invTimes, pollTimes []time.Time, invs []agent.Payload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.invTimes...),
		append([]time.Time(nil), s.pollTimes...),
		append([]agent.Payload(nil), s.invs...)
}

func signJobFor(t *testing.T, priv ed25519.PrivateKey, mid string, issued time.Time) (string, []byte, []byte) {
	t.Helper()
	id, err := jobsig.NewID()
	if err != nil {
		t.Fatal(err)
	}
	j := jobsig.Job{
		Schema:    jobsig.Schema,
		ID:        id,
		MachineID: mid,
		Plan:      11,
		IssuedAt:  issued,
		NotAfter:  issued.Add(time.Hour + time.Minute),
		Targets:   []jobsig.Target{{Name: "libc6", Arch: "amd64", Version: "2.36-9+deb12u8"}},
		Sources:   jobsig.Sources{InternalOnly: true},
		Checks:    []patch.Check{{Kind: "http", URL: "http://127.0.0.1/health"}},
		Soak:      "1m",
	}
	doc, err := jobsig.Encode(j)
	if err != nil {
		t.Fatal(err)
	}
	return id, doc, jobsig.Sign(priv, doc)
}

func loadChecksFile(path string) func() (patch.LocalConfig, error) {
	return func() (patch.LocalConfig, error) {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return patch.LocalConfig{}, nil
		}
		if err != nil {
			return patch.LocalConfig{}, err
		}
		defer f.Close()
		return patch.ParseLocalConfig(f)
	}
}

// Note & rule "Job polling":
// Besides the inventory interval, the agent asks GET /agent/jobs every
// 5 minutes (jitter ±30 s) and every 60 s while a job is open. Inventory
// stays at its own interval.
func TestRunWithJobPollingEvery5MinutesBetweenInventories(t *testing.T) {
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	now := jobNow
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	js := &jobServer{
		t: t, token: randomToken(t),
		state: map[string]string{}, reports: map[string][]agent.Report{},
		failCode: http.StatusServiceUnavailable,
	}
	cs := &combinedServer{jobs: js, now: getNow}
	var openJobMu sync.Mutex
	var openJobID string
	cs.onPoll = func(n int) {
		// On the 4th job poll (~15m in, well before the 6h inventory interval),
		// offer one valid signed job so Poll reports open=true.
		if n == 4 {
			id, doc, sig := signJobFor(t, priv, machineID, getNow())
			openJobMu.Lock()
			openJobID = id
			openJobMu.Unlock()
			js.add(doc, sig, id)
		}
	}

	ts, fp := tlsServer(t, cs)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := agent.Config{
		Server:      ts.URL,
		Token:       js.token,
		Fingerprint: fp,
		ServerKey:   base64.StdEncoding.EncodeToString(pub),
		AllowPatch:  true,
	}
	if err := agent.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	eng := &fakeEngine{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	steps := 0
	opt := agent.RunOptions{
		Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
		LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine:     eng,
		EngineName: "apt",
		SeenFile:   filepath.Join(dir, "jobs-seen.json"),
		Now:        getNow,
		Sleep: func(ctx context.Context, d time.Duration) error {
			invTimes, _, _ := cs.snapshot()
			// Stop once a periodic inventory arrives (~6h after startup or post-job inventory),
			// ignoring the immediate post-final-job-report inventory around ~15m.
			if len(invTimes) >= 2 && invTimes[len(invTimes)-1].Sub(jobNow) >= 4*time.Hour {
				cancel()
				return context.Canceled
			}
			clockMu.Lock()
			steps++
			if steps > 300 {
				clockMu.Unlock()
				cancel()
				return context.Canceled
			}
			if d > 0 {
				now = now.Add(d)
			}
			clockMu.Unlock()
			return nil
		},
		Logf: t.Logf,
	}

	err = agent.RunWith(ctx, cfgPath, false, 6*time.Hour, opt)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunWith returned %v, want context.Canceled", err)
	}

	invTimes, pollTimes, _ := cs.snapshot()
	// Initial inventory (0), post-final-report inventory right after poll 4 (~15m),
	// and the periodic 6h inventory.
	if len(invTimes) != 3 {
		t.Fatalf("inventory count = %d (times=%v), want 3 (initial, post-job, periodic)", len(invTimes), invTimes)
	}
	periodic := invTimes[len(invTimes)-1]
	// Periodic inventory stays at its own 6h (±10%) interval: [5h24m, 6h36m]
	// from either the initial or post-job inventory.
	gapFromInit := periodic.Sub(invTimes[0])
	gapFromPost := periodic.Sub(invTimes[1])
	inRange := func(d time.Duration) bool {
		return d >= 5*time.Hour+24*time.Minute && d <= 6*time.Hour+36*time.Minute
	}
	if !inRange(gapFromInit) && !inRange(gapFromPost) {
		t.Fatalf("periodic inventory gaps (from init=%v, from post-job=%v), want within [5h24m, 6h36m]", gapFromInit, gapFromPost)
	}

	// Count polls strictly before the periodic inventory.
	var between []time.Time
	for _, pt := range pollTimes {
		if pt.Before(periodic) {
			between = append(between, pt)
		}
	}
	if len(between) < 50 {
		t.Fatalf("job polls between 6h inventories = %d, want >= 50 (~5m cadence)", len(between))
	}

	// Idle gaps before the open job (poll 0->1, 1->2, 2->3) must be 5m ± 30s.
	const minIdle = 5*time.Minute - 30*time.Second
	const maxIdle = 5*time.Minute + 30*time.Second
	for i := 1; i <= 3; i++ {
		gap := between[i].Sub(between[i-1])
		if gap < minIdle || gap > maxIdle {
			t.Errorf("idle poll gap #%d = %v, want within [%v, %v]", i, gap, minIdle, maxIdle)
		}
	}

	// Poll index 3 (4th poll) had an open job -> poll index 4 must be 60s later (agent.JobPoll).
	openGap := between[4].Sub(between[3])
	if openGap != agent.JobPoll {
		t.Errorf("poll gap after open job = %v, want %v", openGap, agent.JobPoll)
	}

	// Poll index 4 saw no open jobs -> poll index 5 returns to 5m ± 30s.
	afterOpenGap := between[5].Sub(between[4])
	if afterOpenGap < minIdle || afterOpenGap > maxIdle {
		t.Errorf("idle poll gap after open job cleared = %v, want within [%v, %v]", afterOpenGap, minIdle, maxIdle)
	}

	openJobMu.Lock()
	gotJobID := openJobID
	openJobMu.Unlock()
	if gotJobID == "" || len(eng.requests()) != 1 {
		t.Fatalf("openJobID=%q Apply calls=%d, want 1", gotJobID, len(eng.requests()))
	}
	if got := js.got(gotJobID); len(got) != 1 || got[0].State != patch.StateDone {
		t.Fatalf("job reports = %+v, want done", got)
	}
}

// Defect 6 & rule "Broken local checks file while running":
// The agent logs it, keeps sending inventory and refuses jobs with
// patch.invalidConfig until the file is valid again.
func TestRunWithBrokenChecksFileKeepsInventoryAndRefusesJobs(t *testing.T) {
	t.Run("breaks while running then recovers", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		now := jobNow
		getNow := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		cs := &combinedServer{jobs: js, now: getNow}
		ts, fp := tlsServer(t, cs)

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		checksPath := filepath.Join(dir, "checks.json")
		if err := os.WriteFile(checksPath, []byte(`{"checks":[{"kind":"command","argv":["/usr/local/bin/ok"]}],"stateful":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := agent.Config{
			Server:      ts.URL,
			Token:       js.token,
			Fingerprint: fp,
			ServerKey:   base64.StdEncoding.EncodeToString(pub),
			AllowPatch:  true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		job1, doc1, sig1 := signJobFor(t, priv, machineID, jobNow)
		js.add(doc1, sig1, job1)

		var job2, job3 string
		phase := 0
		steps := 0
		var logs []string
		eng := &fakeEngine{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  loadChecksFile(checksPath),
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        getNow,
			Logf: func(format string, args ...any) {
				mu.Lock()
				logs = append(logs, fmt.Sprintf(format, args...))
				mu.Unlock()
			},
			Sleep: func(ctx context.Context, d time.Duration) error {
				mu.Lock()
				steps++
				if steps > 100 {
					mu.Unlock()
					cancel()
					return context.Canceled
				}
				if d > 0 {
					now = now.Add(d)
				}
				cur := now
				p := phase
				mu.Unlock()

				invTimes, _, _ := cs.snapshot()
				switch p {
				case 0:
					if len(js.got(job1)) >= 1 {
						// Corrupt checks.json while running and queue job2.
						if err := os.WriteFile(checksPath, []byte(`{broken json`), 0o600); err != nil {
							t.Error(err)
						}
						id, doc, sig := signJobFor(t, priv, machineID, cur)
						mu.Lock()
						job2 = id
						phase = 1
						mu.Unlock()
						js.add(doc, sig, id)
					}
				case 1:
					mu.Lock()
					j2 := job2
					mu.Unlock()
					// Wait until job2 has been refused AND a second inventory has been sent while broken.
					if j2 != "" && len(js.got(j2)) >= 1 && len(invTimes) >= 2 {
						// Restore valid checks.json and queue job3.
						if err := os.WriteFile(checksPath, []byte(`{"checks":[],"stateful":false}`), 0o600); err != nil {
							t.Error(err)
						}
						id, doc, sig := signJobFor(t, priv, machineID, cur)
						mu.Lock()
						job3 = id
						phase = 2
						mu.Unlock()
						js.add(doc, sig, id)
					}
				case 2:
					mu.Lock()
					j3 := job3
					mu.Unlock()
					if j3 != "" && len(js.got(j3)) >= 1 {
						cancel()
						return context.Canceled
					}
				}
				return nil
			},
		}

		err = agent.RunWith(ctx, cfgPath, false, 15*time.Minute, opt)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunWith exited with %v instead of continuing while checks.json was broken", err)
		}

		_, _, invs := cs.snapshot()
		if len(invs) < 2 {
			t.Fatalf("inventories sent = %d, want >= 2 (inventory must keep running with broken checks.json)", len(invs))
		}
		if invs[0].Patch == nil || !invs[0].Patch.Stateful {
			t.Errorf("inventory #1 patch = %+v, want stateful=true", invs[0].Patch)
		}
		if invs[1].Patch == nil || !invs[1].Patch.Stateful {
			t.Errorf("inventory #2 patch while checks.json broken = %+v, want previous stateful=true retained", invs[1].Patch)
		}

		if got := js.got(job1); len(got) != 1 || got[0].State != patch.StateDone {
			t.Fatalf("job1 reports = %+v, want done", got)
		}
		if job2 == "" {
			t.Fatal("job2 was never queued")
		}
		refusedWith(t, js.got(job2), "patch.invalidConfig")

		if job3 == "" {
			t.Fatal("job3 was never queued")
		}
		if got := js.got(job3); len(got) != 1 || got[0].State != patch.StateDone {
			t.Fatalf("job3 reports after checks.json fixed = %+v, want done", got)
		}

		reqs := eng.requests()
		if len(reqs) != 2 || reqs[0].Origin != "job:"+job1 || !reqs[0].Stateful || reqs[1].Origin != "job:"+job3 || reqs[1].Stateful {
			t.Fatalf("Apply calls = %+v, want only job1 (stateful=true) and job3 (stateful=false)", reqs)
		}

		mu.Lock()
		logCount := len(logs)
		mu.Unlock()
		if logCount == 0 {
			t.Error("expected a local log entry when checks.json broke")
		}
	})

	t.Run("broken checks file on startup still sends inventory and refuses jobs", func(t *testing.T) {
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
		checksPath := filepath.Join(dir, "checks.json")
		if err := os.WriteFile(checksPath, []byte(`{broken`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := agent.Config{
			Server:      ts.URL,
			Token:       js.token,
			Fingerprint: fp,
			ServerKey:   base64.StdEncoding.EncodeToString(pub),
			AllowPatch:  true,
		}
		if err := agent.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		eng := &fakeEngine{}
		var logs []string
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  loadChecksFile(checksPath),
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith(once=true) with broken checks.json returned %v, want nil", err)
		}
		invTimes, _, _ := cs.snapshot()
		if len(invTimes) < 1 {
			t.Fatalf("inventories sent = %d, want >= 1", len(invTimes))
		}
		if len(eng.requests()) != 0 {
			t.Fatalf("Apply called %d times with broken checks.json, want 0", len(eng.requests()))
		}
		refusedWith(t, js.got(jobID), "patch.invalidConfig")
		if len(logs) == 0 {
			t.Error("expected a local log entry for broken checks.json")
		}
	})
}

// Weak test strengthening (findings: recovery_start_test.go tested dead helper
// recoverBeforeInventory instead of the actual Run startup path).
func TestRunWithRecoveryAtStart(t *testing.T) {
	t.Run("recovers and reports final job state before sending inventory", func(t *testing.T) {
		pub, _, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		crashedID, err := jobsig.NewID()
		if err != nil {
			t.Fatal(err)
		}
		js.setState(crashedID, "running")

		var orderMu sync.Mutex
		var order []string
		record := func(step string) {
			orderMu.Lock()
			order = append(order, step)
			orderMu.Unlock()
		}

		cs := &combinedServer{
			jobs:  js,
			now:   func() time.Time { return jobNow },
			onInv: func(int) { record("inventory") },
		}
		ts, fp := tlsServer(t, cs)

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "agent.json")
		cfg := agent.Config{
			Server:      ts.URL,
			Token:       js.token,
			Fingerprint: fp,
			ServerKey:   base64.StdEncoding.EncodeToString(pub),
			AllowPatch:  true,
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
			Recover: func(context.Context) ([]patch.Tx, error) {
				record("recover")
				return []patch.Tx{{
					ID:      "20261219T090000Z-00000001",
					State:   patch.StateRolledBack,
					Request: patch.Request{Origin: "job:" + crashedID},
					Events:  []patch.Event{{Time: jobNow, Step: patch.StateRolledBack, Status: "passed"}},
				}}, nil
			},
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if len(order) < 2 || order[0] != "recover" || order[1] != "inventory" {
			t.Fatalf("startup order = %v, want recover before inventory", order)
		}
		if got := js.got(crashedID); len(got) != 1 || got[0].State != patch.StateRolledBack {
			t.Fatalf("recovered job report = %+v, want rolled-back", got)
		}
	})

	t.Run("stops startup when recovery fails or needs human intervention", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rec  func(jobID string) func(context.Context) ([]patch.Tx, error)
			want bool // expect final report before returning error
		}{
			{
				name: "broken journal error",
				rec: func(string) func(context.Context) ([]patch.Tx, error) {
					return func(context.Context) ([]patch.Tx, error) { return nil, errors.New("corrupt journal") }
				},
			},
			{
				name: "rollback-failed needs human",
				rec: func(jobID string) func(context.Context) ([]patch.Tx, error) {
					return func(context.Context) ([]patch.Tx, error) {
						return []patch.Tx{{
							ID:      "20261219T090000Z-00000002",
							State:   patch.StateRollbackFailed,
							Request: patch.Request{Origin: "job:" + jobID},
							Events:  []patch.Event{{Time: jobNow, Step: patch.StateRollbackFailed, Status: "failed"}},
						}}, nil
					}
				},
				want: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pub, _, err := jobsig.GenerateKey()
				if err != nil {
					t.Fatal(err)
				}
				js := &jobServer{
					t: t, token: randomToken(t),
					state: map[string]string{}, reports: map[string][]agent.Report{},
					failCode: http.StatusServiceUnavailable,
				}
				jobID, _ := jobsig.NewID()
				js.setState(jobID, "running")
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
				opt := agent.RunOptions{
					Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
					LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
					Engine:     &fakeEngine{},
					EngineName: "apt",
					SeenFile:   filepath.Join(dir, "jobs-seen.json"),
					Now:        func() time.Time { return jobNow },
					Sleep:      func(context.Context, time.Duration) error { return nil },
					Logf:       t.Logf,
					Recover:    tc.rec(jobID),
				}
				if err := agent.RunWith(context.Background(), cfgPath, true, time.Hour, opt); err == nil {
					t.Fatalf("RunWith returned nil for %s, want error", tc.name)
				}
				if invTimes, _, _ := cs.snapshot(); len(invTimes) != 0 {
					t.Errorf("sent %d inventories after recovery failure, want 0", len(invTimes))
				}
				if tc.want {
					if got := js.got(jobID); len(got) != 1 || got[0].State != patch.StateRollbackFailed {
						t.Errorf("rollback-failed job reports = %+v, want rollback-failed reported before exit", got)
					}
				}
			})
		}
	})
}
