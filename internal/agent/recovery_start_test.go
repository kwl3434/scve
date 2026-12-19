package agent_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

func TestRecoverBeforeInventory(t *testing.T) {
	pub, _, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	js := &jobServer{
		t: t, token: randomToken(t),
		state: map[string]string{}, reports: map[string][]agent.Report{},
		failCode: http.StatusServiceUnavailable,
	}
	crashedJobID, err := jobsig.NewID()
	if err != nil {
		t.Fatal(err)
	}
	js.setState(crashedJobID, "running")
	cs := &combinedServer{jobs: js, now: func() time.Time { return jobNow }}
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

	stateDir := filepath.Join(dir, "state")
	txPath := filepath.Join(stateDir, "tx", "abc", "tx.json")
	if err := os.MkdirAll(filepath.Dir(txPath), 0o700); err != nil {
		t.Fatal(err)
	}
	e := &patch.Engine{StateDir: stateDir}
	txJSON := fmt.Sprintf(`{"schema":1,"id":"abc","state":"fetching","request":{"Origin":"job:%s","Targets":[{"Name":"foo","Version":"2","Arch":"amd64"}]},"snapshot":[{"Name":"foo","Version":"1","Arch":"amd64"}]}`, crashedJobID)
	if err := os.WriteFile(txPath, []byte(txJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Leave opt.Recover nil so RunWith exercises the same default eng.Recover
	// wiring that Run uses in production.
	opt := agent.RunOptions{
		Collector:  &agent.Collector{Root: copyHost(t, "debian12")},
		LoadLocal:  func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine:     e,
		EngineName: "apt",
		SeenFile:   filepath.Join(dir, "jobs-seen.json"),
		Now:        func() time.Time { return jobNow },
		Sleep:      func(context.Context, time.Duration) error { return nil },
		Logf:       t.Logf,
	}

	// Real start path (Run delegates to RunWith): default recovery runs, aborts
	// the interrupted fetching transaction and reports it before inventory is sent.
	var stateAtInv string
	var reportsAtInv int
	cs.onInv = func(int) {
		if tx, err := e.Get("abc"); err == nil {
			stateAtInv = tx.State
		}
		reportsAtInv = len(js.got(crashedJobID))
	}
	if err := agent.RunWith(t.Context(), cfgPath, true, time.Hour, opt); err != nil {
		t.Fatalf("RunWith with fetching journal: %v", err)
	}
	if stateAtInv != patch.StateAborted {
		t.Fatalf("tx state when inventory ran = %q, want %q (default eng.Recover must run before inventory)", stateAtInv, patch.StateAborted)
	}
	if reportsAtInv != 1 {
		t.Fatalf("job reports when inventory ran = %d, want 1", reportsAtInv)
	}
	if got := js.got(crashedJobID); len(got) != 1 || got[0].State != patch.StateAborted || got[0].Tx != "abc" {
		t.Fatalf("recovered job report = %+v, want aborted for tx abc", got)
	}
	if tx, err := e.Get("abc"); err != nil || tx.State != patch.StateAborted {
		t.Fatalf("recovered tx = (%q, %v), want aborted", tx.State, err)
	}
	if invTimes, _, _ := cs.snapshot(); len(invTimes) != 1 {
		t.Fatalf("inventories sent = %d, want 1", len(invTimes))
	}

	// Corrupt journal blocks startup through the real start path without sending inventory.
	if err := os.WriteFile(txPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agent.RunWith(t.Context(), cfgPath, true, time.Hour, opt); err == nil {
		t.Fatal("RunWith ignored broken journal")
	}
	if invTimes, _, _ := cs.snapshot(); len(invTimes) != 1 {
		t.Fatalf("inventories sent after broken journal = %d, want still 1", len(invTimes))
	}
}
