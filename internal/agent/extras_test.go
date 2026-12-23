package agent_test

import (
	"compress/gzip"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/patch"
)

// Agents look for libraries and containers only when the manager asks. A
// manager that does not know the question must not get unknown fields.
func TestDiscoveryIsAskedFor(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		reply  string
		asked  bool
		want   []string
	}{
		"older manager": {http.StatusForbidden, `{"error":"Forbidden"}`, false, nil},
		"off":           {200, `{"discovery":{"libraries":false,"containers":false}}`, false, nil},
		"on":            {200, `{"discovery":{"libraries":true,"containers":false}}`, true, []string{"libraries"}},
	} {
		t.Run(name, func(t *testing.T) {
			var sent map[string]json.RawMessage
			srv, fp := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/agent/settings"):
					w.WriteHeader(tc.status)
					w.Write([]byte(tc.reply))
				case strings.HasSuffix(r.URL.Path, "/agent/inventory"):
					z, err := gzip.NewReader(r.Body)
					if err == nil {
						err = json.NewDecoder(z).Decode(&sent)
					}
					if err != nil {
						t.Error(err)
					}
				}
			}))
			path := filepath.Join(t.TempDir(), "agent.json")
			if err := agent.Save(path, agent.Config{Server: srv.URL, Token: randomToken(t), Fingerprint: fp}); err != nil {
				t.Fatal(err)
			}
			asked := false
			if err := agent.RunWith(t.Context(), path, true, time.Hour, agent.RunOptions{
				Collector: &agent.Collector{Root: copyHost(t, "debian12")},
				LoadLocal: func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil },
				Engine:    &fakeEngine{}, EngineName: "apt",
				Find: func(d agent.Discovery, _ func(string, ...any)) ([]agent.Library, []agent.Image) {
					asked = d.Libraries && !d.Containers
					return []agent.Library{{Ecosystem: "npm", Name: "x", Version: "1.0.0"}}, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			if asked != tc.asked || sent["host"] == nil {
				t.Errorf("asked %v, sent %v", asked, sent["host"] != nil)
			}
			for _, field := range []string{"libraries", "containers"} {
				if want := len(tc.want) > 0 && tc.want[0] == field; (sent[field] != nil) != want {
					t.Errorf("%s sent: %s", field, sent[field])
				}
			}
		})
	}
}
