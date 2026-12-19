package agent_test

// M3b agent job loop against a fake job server and a fake engine. Nothing
// here runs a package manager.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

const jobMachine = "0123456789abcdef0123456789abcdef"

var jobNow = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

type listedJob struct {
	id       string
	doc, sig []byte
}

// jobServer is a fake scve server for the agent job endpoints.
type jobServer struct {
	t     *testing.T
	token string

	mu       sync.Mutex
	jobs     []listedJob
	state    map[string]string // sent, running, final, cancelled
	reports  map[string][]agent.Report
	log      []string // "claim <id>", "report <id> <state>"
	fail     int      // answer the next report requests with 503
	failCode int
}

func (s *jobServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/agent/jobs")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if rest == "" && r.Method == "GET" {
		out := []map[string]any{}
		for _, j := range s.jobs {
			if s.state[j.id] == "sent" {
				out = append(out, map[string]any{"id": j.id, "job": j.doc, "sig": j.sig})
			}
		}
		json.NewEncoder(w).Encode(out)
		return
	}
	id, sub, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	if _, known := s.state[id]; !known {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch {
	case sub == "" && r.Method == "GET":
		s.log = append(s.log, "claim "+id)
		if s.state[id] == "sent" {
			s.state[id] = "running"
		}
		json.NewEncoder(w).Encode(map[string]string{"id": id, "state": s.state[id]})
	case sub == "events" && r.Method == "POST":
		if s.fail > 0 {
			s.fail--
			w.WriteHeader(s.failCode)
			return
		}
		var rep agent.Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.reports[id] = append(s.reports[id], rep)
		s.log = append(s.log, "report "+id+" "+rep.State)
		if rep.State != "" {
			s.state[id] = "final"
		}
		json.NewEncoder(w).Encode(map[string]string{"id": id, "state": s.state[id]})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *jobServer) add(doc, sig []byte, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = append(s.jobs, listedJob{id, doc, sig})
	s.state[id] = "sent"
}

func (s *jobServer) setState(id, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state[id] = state
}

func (s *jobServer) got(id string) []agent.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agent.Report(nil), s.reports[id]...)
}

func (s *jobServer) events() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

// fakeEngine records Apply calls and checks that they never overlap.
type fakeEngine struct {
	mu         sync.Mutex
	calls      []patch.Request
	running    int
	maxRunning int
	state      string // final state of every Apply, default done
	list       []patch.Tx
	during     func() // called while Apply runs
}

func (f *fakeEngine) Apply(ctx context.Context, r patch.Request) (patch.Tx, error) {
	f.mu.Lock()
	f.running++
	f.maxRunning = max(f.maxRunning, f.running)
	f.calls = append(f.calls, r)
	n := len(f.calls)
	state := f.state
	during := f.during
	f.mu.Unlock()
	if during != nil {
		during()
	}
	time.Sleep(5 * time.Millisecond)
	f.mu.Lock()
	f.running--
	f.mu.Unlock()
	if state == "" {
		state = patch.StateDone
	}
	return patch.Tx{ID: fmt.Sprintf("20261219T100000Z-%08x", n), State: state, Request: r, Events: []patch.Event{
		{Time: jobNow, Step: patch.StateCheckingBefore, Status: "started"},
		{Time: jobNow.Add(time.Second), Step: state, Status: "passed"},
	}}, nil
}

func (f *fakeEngine) List() ([]patch.Tx, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]patch.Tx(nil), f.list...), nil
}

func (f *fakeEngine) requests() []patch.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]patch.Request(nil), f.calls...)
}

type jobFixture struct {
	srv  *jobServer
	priv ed25519.PrivateKey
	eng  *fakeEngine
	jobs *agent.Jobs
	logs []string
}

func newJobFixture(t *testing.T) *jobFixture {
	t.Helper()
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := &jobServer{t: t, token: randomToken(t), state: map[string]string{}, reports: map[string][]agent.Report{}, failCode: http.StatusServiceUnavailable}
	ts, fp := tlsServer(t, s)
	f := &jobFixture{srv: s, priv: priv, eng: &fakeEngine{}}
	f.jobs = &agent.Jobs{
		Client:    agent.HTTPClient(fp),
		Config:    agent.Config{Server: ts.URL, Token: s.token, Fingerprint: fp, ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true},
		MachineID: jobMachine,
		Engine:    f.eng, EngineName: "apt",
		Local:    patch.LocalConfig{Checks: []patch.Check{{Kind: "command", Argv: []string{"/usr/local/bin/ok"}, Local: true}}},
		SeenFile: filepath.Join(t.TempDir(), "jobs-seen.json"),
		Now:      func() time.Time { return jobNow },
		Sleep:    func(context.Context, time.Duration) error { return nil },
		Logf:     func(format string, args ...any) { f.logs = append(f.logs, fmt.Sprintf(format, args...)) },
	}
	return f
}

// job builds a valid signed job; edit changes it before signing.
func (f *jobFixture) job(t *testing.T, issued time.Time, edit func(*jobsig.Job)) (string, []byte, []byte) {
	t.Helper()
	id, err := jobsig.NewID()
	if err != nil {
		t.Fatal(err)
	}
	j := jobsig.Job{Schema: jobsig.Schema, ID: id, MachineID: jobMachine, Plan: 7, IssuedAt: issued, NotAfter: issued.Add(time.Hour + time.Minute),
		Targets: []jobsig.Target{{Name: "libc6", Arch: "amd64", Version: "2.36-9+deb12u8"}},
		Sources: jobsig.Sources{InternalOnly: true},
		Checks:  []patch.Check{{Kind: "http", URL: "http://127.0.0.1/health"}}, Soak: "1m"}
	if edit != nil {
		edit(&j)
	}
	doc, err := jobsig.Encode(j)
	if err != nil {
		t.Fatal(err)
	}
	return j.ID, doc, jobsig.Sign(f.priv, doc)
}

func (f *jobFixture) addJob(t *testing.T, issued time.Time, edit func(*jobsig.Job)) string {
	t.Helper()
	id, doc, sig := f.job(t, issued, edit)
	f.srv.add(doc, sig, id)
	return id
}

func (f *jobFixture) poll(t *testing.T) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	open, err := f.jobs.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	return open
}

// refusedWith checks a single refused report with the reason key.
func refusedWith(t *testing.T, reports []agent.Report, key string) {
	t.Helper()
	if len(reports) != 1 || reports[0].State != patch.StateRefused || len(reports[0].Events) != 1 || reports[0].Events[0].DetailKey != key {
		t.Fatalf("reports = %+v, want one refused report with %s", reports, key)
	}
}

func TestJobRunsThroughEngine(t *testing.T) {
	f := newJobFixture(t)
	id := f.addJob(t, jobNow, nil)
	if !f.poll(t) {
		t.Error("Poll reported no open job")
	}
	reqs := f.eng.requests()
	if len(reqs) != 1 {
		t.Fatalf("Apply called %d times, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Origin != "job:"+id || len(r.Targets) != 1 || r.Targets[0] != (patch.Pkg{Name: "libc6", Arch: "amd64", Version: "2.36-9+deb12u8"}) || r.Soak != time.Minute {
		t.Errorf("request = %+v", r)
	}
	// Server checks first, then the host's own checks; only local ones may be commands.
	if len(r.Checks) != 2 || r.Checks[0].Kind != "http" || r.Checks[0].Local || r.Checks[1].Kind != "command" || !r.Checks[1].Local {
		t.Errorf("checks = %+v", r.Checks)
	}
	reports := f.srv.got(id)
	if len(reports) != 1 || reports[0].State != patch.StateDone || reports[0].Tx == "" || len(reports[0].Events) != 2 {
		t.Fatalf("reports = %+v", reports)
	}
	if log := f.srv.events(); len(log) != 2 || log[0] != "claim "+id {
		t.Errorf("server log = %v, want the claim before the report", log)
	}
	// The id is now in the replay list: listed again, it is refused.
	f.srv.setState(id, "sent")
	f.poll(t)
	if len(f.eng.requests()) != 1 {
		t.Fatal("a replayed job ran again")
	}
	if got := f.srv.got(id); len(got) != 2 || got[1].State != patch.StateRefused || got[1].Events[0].DetailKey != jobsig.ReasonReplayed {
		t.Errorf("replayed job reports = %+v", got)
	}
}

func TestJobRefusedWithoutAllowPatch(t *testing.T) {
	f := newJobFixture(t)
	f.jobs.Config.AllowPatch = false
	id := f.addJob(t, jobNow, nil)
	f.poll(t)
	if n := len(f.eng.requests()); n != 0 {
		t.Fatalf("Apply called %d times with allow_patch off", n)
	}
	refusedWith(t, f.srv.got(id), jobsig.ReasonAllowPatch)
	for _, l := range f.srv.events() {
		if strings.HasPrefix(l, "claim") {
			t.Error("a refused job was claimed")
		}
	}
}

func TestJobRefusals(t *testing.T) {
	_, otherKey, _ := jobsig.GenerateKey()
	cases := []struct {
		name   string
		edit   func(*jobsig.Job)
		badSig bool
		tamper bool
		seen   bool
		reason string // "" = silent: nothing reported
	}{
		{name: "bad signature", badSig: true},
		{name: "tampered payload", tamper: true},
		{name: "other machine", edit: func(j *jobsig.Job) { j.MachineID = strings.Repeat("f", 32) }},
		{name: "expired", edit: func(j *jobsig.Job) { j.IssuedAt, j.NotAfter = jobNow.Add(-3*time.Hour), jobNow.Add(-time.Minute) }, reason: jobsig.ReasonExpired},
		{name: "future", edit: func(j *jobsig.Job) { j.IssuedAt, j.NotAfter = jobNow.Add(10*time.Minute), jobNow.Add(2*time.Hour) }, reason: jobsig.ReasonNotYet},
		{name: "replayed", seen: true, reason: jobsig.ReasonReplayed},
		{name: "command check", edit: func(j *jobsig.Job) { j.Checks = []patch.Check{{Kind: "command", Argv: []string{"/bin/true"}}} }, reason: jobsig.ReasonCheck},
		{name: "unknown schema", edit: func(j *jobsig.Job) { j.Schema = "scve.job/v2" }, reason: jobsig.ReasonSchema},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newJobFixture(t)
			id, doc, sig := f.job(t, jobNow, c.edit)
			if c.badSig {
				sig = jobsig.Sign(otherKey, doc)
			}
			if c.tamper {
				doc = append([]byte(nil), doc...)
				doc = []byte(strings.Replace(string(doc), `"plan":7`, `"plan":8`, 1))
			}
			if c.seen {
				b, _ := json.Marshal(map[string]any{"jobs": map[string]any{id: map[string]any{"not_after": jobNow.Add(time.Hour), "reported": true}}})
				if err := os.WriteFile(f.jobs.SeenFile, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f.srv.add(doc, sig, id)
			f.poll(t)
			if n := len(f.eng.requests()); n != 0 {
				t.Fatalf("Apply called %d times", n)
			}
			if c.reason == "" {
				if got := f.srv.got(id); len(got) != 0 {
					t.Fatalf("reported %+v; signature and machine id failures are only logged", got)
				}
				if len(f.logs) == 0 {
					t.Error("nothing logged locally")
				}
				return
			}
			refusedWith(t, f.srv.got(id), c.reason)
		})
	}
}

func TestJobsWithoutServerKeyAreIgnored(t *testing.T) {
	f := newJobFixture(t)
	f.jobs.Config.ServerKey = "" // enrolled before M3b
	id := f.addJob(t, jobNow, nil)
	if f.poll(t) {
		t.Error("an agent without a server key polls for jobs")
	}
	if len(f.eng.requests()) != 0 || len(f.srv.got(id)) != 0 {
		t.Error("an agent without a pinned key handled a job")
	}
}

func TestJobsRunOneAtATimeOldestFirst(t *testing.T) {
	f := newJobFixture(t)
	newerID := f.addJob(t, jobNow.Add(-time.Minute), nil)
	olderID := f.addJob(t, jobNow.Add(-2*time.Minute), nil)
	var during []string
	f.eng.during = func() { during = append(during, strings.Join(f.srv.events(), ",")) }
	f.poll(t)
	reqs := f.eng.requests()
	if len(reqs) != 2 || reqs[0].Origin != "job:"+olderID || reqs[1].Origin != "job:"+newerID {
		t.Fatalf("Apply order = %v, want oldest first", reqs)
	}
	if f.eng.maxRunning != 1 {
		t.Errorf("%d jobs ran at once", f.eng.maxRunning)
	}
	// The second job is claimed only after the first one reported its final state.
	want := []string{"claim " + olderID, "report " + olderID + " done", "claim " + newerID, "report " + newerID + " done"}
	if got := f.srv.events(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("server log = %v, want %v", got, want)
	}
	if len(during) != 2 || strings.Contains(during[0], newerID) {
		t.Errorf("server log while the first job ran: %v", during)
	}
}

func TestCancelledJobDoesNotStart(t *testing.T) {
	f := newJobFixture(t)
	id := f.addJob(t, jobNow, nil)
	// The server cancels the job between the list and the last check.
	f.srv.mu.Lock()
	f.srv.state[id] = "sent"
	f.srv.mu.Unlock()
	cancelOnClaim := &cancellingServer{jobServer: f.srv, cancel: id}
	ts, fp := tlsServer(t, cancelOnClaim)
	f.jobs.Client = agent.HTTPClient(fp)
	f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp
	f.poll(t)
	if n := len(f.eng.requests()); n != 0 {
		t.Fatalf("Apply called %d times for a cancelled job", n)
	}
	if got := f.srv.got(id); len(got) != 0 {
		t.Errorf("reported %+v for a job that never started", got)
	}
}

// cancellingServer answers the claim of one job with "cancelled".
type cancellingServer struct {
	*jobServer
	cancel string
}

func (c *cancellingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/jobs/"+c.cancel) {
		c.setState(c.cancel, "cancelled")
	}
	c.jobServer.ServeHTTP(w, r)
}

func TestRecoveredJobReportsFinalState(t *testing.T) {
	f := newJobFixture(t)
	crashed := f.addJob(t, jobNow, nil)
	unreported := f.addJob(t, jobNow, nil)
	reported := f.addJob(t, jobNow, nil)
	other := f.addJob(t, jobNow, nil)
	for _, id := range []string{crashed, unreported, reported, other} {
		f.srv.setState(id, "running")
	}
	seen := map[string]any{
		crashed:    map[string]any{"not_after": jobNow.Add(time.Hour), "reported": false},
		unreported: map[string]any{"not_after": jobNow.Add(time.Hour), "reported": false},
		reported:   map[string]any{"not_after": jobNow.Add(time.Hour), "reported": true},
	}
	b, _ := json.Marshal(map[string]any{"jobs": seen})
	if err := os.WriteFile(f.jobs.SeenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	tx := func(id, txID, state string) patch.Tx {
		return patch.Tx{ID: txID, State: state, Request: patch.Request{Origin: "job:" + id},
			Events: []patch.Event{{Time: jobNow, Step: patch.StateRollingBack, Status: "started"}, {Time: jobNow.Add(time.Second), Step: state, Status: "passed"}}}
	}
	// Recover finished the crashed job's transaction by rolling it back.
	recovered := []patch.Tx{tx(crashed, "20261219T090000Z-00000001", patch.StateRolledBack)}
	f.eng.list = []patch.Tx{
		recovered[0],
		tx(unreported, "20261219T080000Z-00000002", patch.StateDone),
		tx(reported, "20261219T070000Z-00000003", patch.StateDone),
		tx(other, "20261219T060000Z-00000004", patch.StateInstalling), // not final yet
		{ID: "20261219T050000Z-00000005", State: patch.StateDone, Request: patch.Request{Origin: "cli"}},
	}
	f.jobs.Recovered(context.Background(), recovered)
	if got := f.srv.got(crashed); len(got) != 1 || got[0].State != patch.StateRolledBack || got[0].Tx != recovered[0].ID || len(got[0].Events) != 2 {
		t.Errorf("crashed job reports = %+v, want its rolled-back state", got)
	}
	if got := f.srv.got(unreported); len(got) != 1 || got[0].State != patch.StateDone {
		t.Errorf("unreported job reports = %+v", got)
	}
	if got := f.srv.got(reported); len(got) != 0 {
		t.Errorf("already reported job sent again: %+v", got)
	}
	if got := f.srv.got(other); len(got) != 0 {
		t.Errorf("unfinished job reported: %+v", got)
	}
	if len(f.eng.requests()) != 0 {
		t.Error("recovery reporting called Apply")
	}
	// Both are now marked reported: a second start sends nothing new.
	f.jobs.Recovered(context.Background(), nil)
	if len(f.srv.got(crashed)) != 1 || len(f.srv.got(unreported)) != 1 {
		t.Error("final reports repeated after they were acknowledged")
	}
}

func TestReportsAreRetried(t *testing.T) {
	f := newJobFixture(t)
	var delays []time.Duration
	f.jobs.Sleep = func(_ context.Context, d time.Duration) error { delays = append(delays, d); return nil }
	f.srv.fail = 2
	id := f.addJob(t, jobNow, nil)
	f.poll(t)
	if got := f.srv.got(id); len(got) != 1 || got[0].State != patch.StateDone {
		t.Fatalf("reports = %+v", got)
	}
	if len(delays) != 2 || delays[0] != time.Second || delays[1] != 2*time.Second {
		t.Errorf("backoff = %v, want 1s, 2s", delays)
	}

	// A report that keeps failing waits for the next poll.
	f.jobs.Attempts = 2
	f.srv.mu.Lock()
	f.srv.fail = 2
	f.srv.mu.Unlock()
	id2 := f.addJob(t, jobNow, nil)
	f.poll(t)
	if got := f.srv.got(id2); len(got) != 0 {
		t.Fatalf("reports = %+v, want none yet", got)
	}
	f.poll(t)
	if got := f.srv.got(id2); len(got) != 1 || got[0].State != patch.StateDone {
		t.Errorf("reports after the next poll = %+v", got)
	}
	if n := len(f.eng.requests()); n != 2 {
		t.Errorf("Apply called %d times, want 2 (a retried report never reruns a job)", n)
	}
}

func TestSetAllowPatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	c := agent.Config{Server: "https://scve.example.test", Token: randomToken(t)}
	if err := agent.Save(path, c); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		if err := agent.SetAllowPatch(path, on); err != nil {
			t.Fatal(err)
		}
		got, err := agent.Load(path)
		if err != nil || got.AllowPatch != on || got.Token != c.Token {
			t.Fatalf("after allow-patch %v: %+v, %v", on, got.AllowPatch, err)
		}
	}
	if err := agent.SetAllowPatch(filepath.Join(t.TempDir(), "missing.json"), true); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("SetAllowPatch without enrollment = %v", err)
	}
}

func TestJobEnvelopeWithoutOuterID(t *testing.T) {
	f := newJobFixture(t)
	id, doc, sig := f.job(t, jobNow, nil)
	f.srv.state[id] = "sent"
	bare := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/jobs" && r.Method == "GET" {
			json.NewEncoder(w).Encode([]map[string]any{{"job": doc, "sig": sig}})
			return
		}
		f.srv.ServeHTTP(w, r)
	})
	ts, fp := tlsServer(t, bare)
	f.jobs.Client = agent.HTTPClient(fp)
	f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp
	f.poll(t)
	if len(f.eng.requests()) != 1 || f.eng.requests()[0].Origin != "job:"+id {
		t.Fatalf("requests = %+v, want job %s", f.eng.requests(), id)
	}
	if got := f.srv.got(id); len(got) != 1 || got[0].State != patch.StateDone {
		t.Fatalf("reports = %+v", got)
	}
}

func TestReplayListRetention(t *testing.T) {
	f := newJobFixture(t)
	now := jobNow
	f.jobs.Now = func() time.Time { return now }
	first := f.addJob(t, now, nil) // not_after = jobNow + 1h1m
	f.poll(t)
	if len(f.eng.requests()) != 1 {
		t.Fatalf("requests = %d, want 1", len(f.eng.requests()))
	}

	// At not_after + 7d, first is still retained in the replay list.
	notAfter := jobNow.Add(time.Hour + time.Minute)
	now = notAfter.Add(jobsig.SeenKeep)
	second := f.addJob(t, now, nil)
	f.poll(t)
	b, err := os.ReadFile(f.jobs.SeenFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), first) || !strings.Contains(string(b), second) {
		t.Fatalf("seen list at +7d = %s, want both %s and %s", b, first, second)
	}

	// Past not_after + 7d, first is pruned on the next save.
	now = notAfter.Add(jobsig.SeenKeep + time.Second)
	third := f.addJob(t, now, nil)
	f.poll(t)
	b, err = os.ReadFile(f.jobs.SeenFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), first) {
		t.Errorf("expired id %s was not pruned from %s", first, b)
	}
	if !strings.Contains(string(b), third) {
		t.Errorf("new id %s missing from %s", third, b)
	}
}
