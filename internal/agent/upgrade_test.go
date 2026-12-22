package agent_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

// The agent looks for a newly installed version every minute, only between
// jobs: never while one runs.
func TestUpgradeChecksBetweenJobs(t *testing.T) {
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	js := &jobServer{t: t, token: randomToken(t), state: map[string]string{}, reports: map[string][]agent.Report{}, failCode: http.StatusServiceUnavailable}
	ts, fp := tlsServer(t, &labSequenceServer{jobs: js, now: func() time.Time { return jobNow }})
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	if err := agent.Save(cfgPath, agent.Config{Server: ts.URL, Token: js.token, Fingerprint: fp, ServerKey: base64.StdEncoding.EncodeToString(pub), AllowPatch: true}); err != nil {
		t.Fatal(err)
	}
	id, doc, sig := signJobFor(t, priv, machineID, jobNow)
	js.add(doc, sig, id)

	upgraded := errors.New("upgraded")
	checks, slept := 0, time.Duration(0)
	running, ran := false, false
	err = agent.RunWith(t.Context(), cfgPath, false, 6*time.Hour, agent.RunOptions{
		Collector: &agent.Collector{Root: copyHost(t, "debian12")},
		LoadLocal: func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine: &fakeEngine{during: func() {
			running, ran = true, true
			time.Sleep(20 * time.Millisecond)
			running = false
		}},
		EngineName: "apt",
		SeenFile:   filepath.Join(dir, "jobs-seen.json"),
		Now:        func() time.Time { return jobNow },
		Logf:       t.Logf,
		Sleep: func(_ context.Context, d time.Duration) error {
			if slept += d; d > time.Minute {
				t.Errorf("slept %v without looking for a new version", d)
			}
			return nil
		},
		Upgrade: func(_ context.Context, busy func() bool) error {
			if running || !ran || busy() {
				t.Error("asked during or before the waiting job")
			}
			if checks++; checks == 3 {
				return upgraded
			}
			return nil
		},
	})
	if !errors.Is(err, upgraded) || checks != 3 || slept == 0 {
		t.Fatal(err, checks, slept)
	}
}
