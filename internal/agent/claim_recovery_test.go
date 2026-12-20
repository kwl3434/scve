package agent_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/kwl3434/scve/internal/agent"
)

func TestRunningJobWithoutOuterIDOnlyRecovers(t *testing.T) {
	f := newJobFixture(t)
	id, doc, sig := f.job(t, jobNow, nil)
	f.srv.setState(id, "running")
	ts, fp := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/jobs" && r.Method == "GET" {
			json.NewEncoder(w).Encode([]map[string]any{{"state": "running", "job": doc, "sig": sig}})
			return
		}
		f.srv.ServeHTTP(w, r)
	}))
	f.jobs.Client = agent.HTTPClient(fp)
	f.jobs.Config.Server, f.jobs.Config.Fingerprint = ts.URL, fp
	f.poll(t)
	if len(f.eng.requests()) != 0 {
		t.Fatal("an already claimed job ran during recovery")
	}
	refusedWith(t, f.srv.got(id), "job.reason.notStarted")
}
