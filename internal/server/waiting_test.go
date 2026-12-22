package server_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
)

type waitingHosts []struct{ Hostname, Ecosystem string }

func (c *apiClient) waiting() waitingHosts {
	c.e.t.Helper()
	var s struct{ Waiting waitingHosts }
	if err := json.Unmarshal(c.want("GET", "/vulndb", nil, 200).body, &s); err != nil {
		c.e.t.Fatal(err)
	}
	return s.Waiting
}

// A new manager has no vulnerability data: it says which hosts it cannot
// take yet, and takes them once the data is there.
func TestHostsWaitForVulnerabilityData(t *testing.T) {
	e := newEnv(t)
	if err := os.RemoveAll(filepath.Join(e.dataDir, "vulndb")); err != nil {
		t.Fatal(err)
	}
	admin := e.admin()
	pw := admin.createUser("rem", "remediator")
	admin.want("POST", "/vulndb/update", nil, 400) // no host to update for

	cfg := e.enroll(admin, "")
	host := e.withToken(cfg.Token)
	refused := func(machine, name string) {
		t.Helper()
		r := host.rawInventory(payloadMap(t, debian12, machine, name))
		if r.status != 503 || str(asMap(t, r.body), "error") != agent.NoVulnData {
			t.Fatalf("inventory without vulnerability data = %s", r)
		}
	}
	refused(mH1, nH1)
	refused(mH1, nH1)
	if w := admin.waiting(); len(w) != 1 || w[0].Hostname != nH1 || w[0].Ecosystem != "Debian:12" {
		t.Fatalf("waiting = %+v", w)
	}
	if w := e.login("rem", pw).waiting(); w != nil {
		t.Errorf("remediator sees hosts of no team: %+v", w)
	}
	if hosts := admin.hosts(); len(hosts) != 0 {
		t.Errorf("a host that was not checked is listed: %v", hosts)
	}

	// The agent tries at least every minute. A host that stopped is dropped.
	e.clock.Set(T0.Add(6 * time.Minute))
	if w := admin.waiting(); len(w) != 0 {
		t.Errorf("waiting after 6 minutes without a try = %+v", w)
	}

	refused(mH1, nH1)
	importVulnDB(t, filepath.Join(e.dataDir, "vulndb"), nil)
	e.sendInventory(cfg, debian12, mH1, nH1)
	if w := admin.waiting(); len(w) != 0 {
		t.Errorf("waiting after the inventory was taken = %+v", w)
	}
	admin.hostIDByMachine(mH1)
}
