package agent_test

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/patch"
)

// An agent whose inventory is refused says why, once for each reason.
func TestAgentLogsWhyItWaits(t *testing.T) {
	n := 0
	srv, fp := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"error":"` + agent.NoVulnData + `"}`))
		} else if n == 3 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := agent.Save(path, agent.Config{Server: srv.URL, Token: randomToken(t), Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	var logs []string
	if err := agent.RunWith(t.Context(), path, true, time.Hour, agent.RunOptions{
		Collector: &agent.Collector{Root: copyHost(t, "debian12")},
		LoadLocal: func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
		Engine:    &fakeEngine{}, EngineName: "apt",
		Logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"no vulnerability data", "HTTP 502", "inventory delivered"}
	if !slices.EqualFunc(logs, want, strings.Contains) {
		t.Errorf("logs = %q, want %q", logs, want)
	}
}
