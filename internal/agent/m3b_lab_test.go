package agent_test

// Regression tests for the agent side of the real 3-host lab run findings
// (review-input/m3b-lab-findings.md, Finding 3) and "Rules added after the
// real 3-host run" in review-input/m3-patch.md ("Fresh state after a job"):
//
//   - The agent sends a full inventory right after every final job report.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

// labSequenceServer records the exact chronological order of inventory posts,
// job claims, and job final reports without modifying shared helpers.
type labSequenceServer struct {
	jobs *jobServer
	now  func() time.Time

	mu       sync.Mutex
	seq      []string
	invs     []agent.Payload
	invTimes []time.Time
}

func (s *labSequenceServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		s.invs = append(s.invs, p)
		s.invTimes = append(s.invTimes, s.now())
		s.seq = append(s.seq, "inventory:"+pkgVersion(p, "libc6"))
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/agent/jobs/"); ok {
		id, sub, _ := strings.Cut(rest, "/")
		if sub == "" && r.Method == "GET" {
			s.mu.Lock()
			s.seq = append(s.seq, "claim:"+id)
			s.mu.Unlock()
		} else if sub == "events" && r.Method == "POST" {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var rep agent.Report
			if json.Unmarshal(raw, &rep) == nil && rep.State != "" {
				s.mu.Lock()
				s.seq = append(s.seq, "report:"+id+":"+rep.State)
				s.mu.Unlock()
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			s.jobs.ServeHTTP(w, r)
			return
		}
	}
	s.jobs.ServeHTTP(w, r)
}

func (s *labSequenceServer) snapshot() (seq []string, invs []agent.Payload, invTimes []time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seq), slices.Clone(s.invs), slices.Clone(s.invTimes)
}

func pkgVersion(p agent.Payload, name string) string {
	for _, pk := range p.Packages {
		if pk.Name == name {
			return pk.Version
		}
	}
	return ""
}

// Finding 3 & bullet "Fresh state after a job" (agent side):
// Right after a job reports done, the agent sends a full inventory reflecting
// the newly installed package versions without waiting for the inventory interval.
func TestM3bLab_InventorySentRightAfterFinalDoneReport(t *testing.T) {
	t.Run("once mode sends updated full inventory immediately after done report", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		srv := &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, srv)

		hostRoot := copyHost(t, "debian12")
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

		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		// Simulate Apply upgrading libc6/libc-bin in the fake dpkg status file.
		eng := &fakeEngine{
			during: func() {
				statusPath := filepath.Join(hostRoot, "var", "lib", "dpkg", "status")
				b, err := os.ReadFile(statusPath)
				if err != nil {
					t.Errorf("read dpkg status: %v", err)
					return
				}
				updated := strings.ReplaceAll(string(b), "Version: 2.36-9+deb12u7", "Version: 2.36-9+deb12u8")
				if err := os.WriteFile(statusPath, []byte(updated), 0o644); err != nil {
					t.Errorf("write dpkg status: %v", err)
				}
			},
		}
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: hostRoot},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     eng,
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        func() time.Time { return jobNow },
			Sleep:      func(context.Context, time.Duration) error { return nil },
			Logf:       t.Logf,
		}

		if err := agent.RunWith(context.Background(), cfgPath, true, 6*time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}

		seq, invs, _ := srv.snapshot()
		wantSeq := []string{
			"inventory:2.36-9+deb12u7",
			"claim:" + jobID,
			"report:" + jobID + ":done",
			"inventory:2.36-9+deb12u8",
		}
		if !slices.Equal(seq, wantSeq) {
			t.Fatalf("request sequence =\n  %v\nwant:\n  %v", seq, wantSeq)
		}
		if len(invs) != 2 || len(invs[1].Packages) == 0 || invs[1].Patch == nil || !invs[1].Patch.AllowPatch {
			t.Fatalf("post-job inventory missing full payload/patch fields: %+v", invs)
		}
	})

	t.Run("daemon mode sends full inventory right after done without waiting 6h", func(t *testing.T) {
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
		srv := &labSequenceServer{jobs: js, now: getNow}
		ts, fp := tlsServer(t, srv)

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

		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		opt := agent.RunOptions{
			Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
			LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
			Engine:     &fakeEngine{},
			EngineName: "apt",
			SeenFile:   filepath.Join(dir, "jobs-seen.json"),
			Now:        getNow,
			Sleep: func(ctx context.Context, d time.Duration) error {
				// Cancel on the first sleep: the post-job inventory must have already been sent!
				cancel()
				return context.Canceled
			},
			Logf: t.Logf,
		}

		err = agent.RunWith(ctx, cfgPath, false, 6*time.Hour, opt)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunWith returned %v, want context.Canceled", err)
		}
		_, invs, invTimes := srv.snapshot()
		if len(invs) != 2 {
			t.Fatalf("inventories before first sleep = %d, want 2 (initial + immediate post-job)", len(invs))
		}
		if gap := invTimes[1].Sub(invTimes[0]); gap != 0 {
			t.Errorf("post-job inventory delayed by %v, want immediate (0s on fake clock)", gap)
		}
	})
}

// Bullet "Fresh state after a job":
// The agent sends a full inventory right after EVERY final job report, not
// only "done" (also rolled-back and refused).
func TestM3bLab_InventorySentRightAfterEveryFinalReport(t *testing.T) {
	cases := []struct {
		name       string
		allowPatch bool
		engState   string
		wantReport string
		wantClaim  bool
	}{
		{
			name:       "rolled-back",
			allowPatch: true,
			engState:   patch.StateRolledBack,
			wantReport: patch.StateRolledBack,
			wantClaim:  true,
		},
		{
			name:       "refused",
			allowPatch: false,
			engState:   patch.StateDone,
			wantReport: patch.StateRefused,
			wantClaim:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, err := jobsig.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			js := &jobServer{
				t: t, token: randomToken(t),
				state: map[string]string{}, reports: map[string][]agent.Report{},
				failCode: http.StatusServiceUnavailable,
			}
			srv := &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }}
			ts, fp := tlsServer(t, srv)

			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "agent.json")
			cfg := agent.Config{
				Server:      ts.URL,
				Token:       js.token,
				Fingerprint: fp,
				ServerKey:   base64.StdEncoding.EncodeToString(pub),
				AllowPatch:  tc.allowPatch,
			}
			if err := agent.Save(cfgPath, cfg); err != nil {
				t.Fatal(err)
			}

			jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
			js.add(doc, sig, jobID)

			eng := &fakeEngine{state: tc.engState}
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

			if err := agent.RunWith(context.Background(), cfgPath, true, 6*time.Hour, opt); err != nil {
				t.Fatalf("RunWith: %v", err)
			}

			seq, invs, _ := srv.snapshot()
			want := []string{"inventory:2.36-9+deb12u7"}
			if tc.wantClaim {
				want = append(want, "claim:"+jobID)
			}
			want = append(want, "report:"+jobID+":"+tc.wantReport, "inventory:2.36-9+deb12u7")
			if !slices.Equal(seq, want) {
				t.Fatalf("sequence = %v, want %v", seq, want)
			}
			if len(invs) != 2 {
				t.Fatalf("inventories = %d, want 2", len(invs))
			}
		})
	}
}

func TestM3bLab_InventorySentAfterEachJobInMultiJobPoll(t *testing.T) {
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	js := &jobServer{
		t: t, token: randomToken(t),
		state: map[string]string{}, reports: map[string][]agent.Report{},
		failCode: http.StatusServiceUnavailable,
	}
	srv := &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }}
	ts, fp := tlsServer(t, srv)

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

	job1, doc1, sig1 := signJobFor(t, priv, machineID, jobNow.Add(-2*time.Minute))
	job2, doc2, sig2 := signJobFor(t, priv, machineID, jobNow.Add(-time.Minute))
	js.add(doc1, sig1, job1)
	js.add(doc2, sig2, job2)

	opt := agent.RunOptions{
		Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
		LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine:     &fakeEngine{},
		EngineName: "apt",
		SeenFile:   filepath.Join(dir, "jobs-seen.json"),
		Now:        func() time.Time { return jobNow },
		Sleep:      func(context.Context, time.Duration) error { return nil },
		Logf:       t.Logf,
	}

	if err := agent.RunWith(context.Background(), cfgPath, true, 6*time.Hour, opt); err != nil {
		t.Fatalf("RunWith: %v", err)
	}

	seq, _, _ := srv.snapshot()
	want := []string{
		"inventory:2.36-9+deb12u7",
		"claim:" + job1,
		"report:" + job1 + ":done",
		"inventory:2.36-9+deb12u7",
		"claim:" + job2,
		"report:" + job2 + ":done",
		"inventory:2.36-9+deb12u7",
	}
	if !slices.Equal(seq, want) {
		t.Fatalf("multi-job sequence =\n  %v\nwant:\n  %v", seq, want)
	}
}

func TestM3bLab_NoExtraInventoryWhenNoFinalReport(t *testing.T) {
	t.Run("no jobs listed", func(t *testing.T) {
		pub, _, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		srv := &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }}
		ts, fp := tlsServer(t, srv)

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
		}
		if err := agent.RunWith(context.Background(), cfgPath, true, 6*time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if _, invs, _ := srv.snapshot(); len(invs) != 1 {
			t.Fatalf("inventories with no jobs = %d, want 1", len(invs))
		}
	})

	t.Run("job cancelled on claim sends no extra inventory", func(t *testing.T) {
		pub, priv, err := jobsig.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		js := &jobServer{
			t: t, token: randomToken(t),
			state: map[string]string{}, reports: map[string][]agent.Report{},
			failCode: http.StatusServiceUnavailable,
		}
		jobID, doc, sig := signJobFor(t, priv, machineID, jobNow)
		js.add(doc, sig, jobID)

		srv := &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/jobs/"+jobID) {
				js.setState(jobID, "cancelled")
			}
			srv.ServeHTTP(w, r)
		})
		ts, fp := tlsServer(t, handler)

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
		}
		if err := agent.RunWith(context.Background(), cfgPath, true, 6*time.Hour, opt); err != nil {
			t.Fatalf("RunWith: %v", err)
		}
		if _, invs, _ := srv.snapshot(); len(invs) != 1 {
			t.Fatalf("inventories after cancelled job = %d, want 1", len(invs))
		}
	})
}
