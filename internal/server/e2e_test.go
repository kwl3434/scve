package server_test

// End-to-end test from the "Done when" section of docs/spec/m2-server.md:
// a TLS server on a random port with a temp data dir, an admin, enrollment tokens,
// in-process agents for the debian12 and rocky9 fixtures, inventories, and checks of
// /today, /findings, /upgrades, /hosts, remediator isolation, exceptions and fixed detection.

import (
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	midDeb   = "0d1e2b3a4c5d6e7f8091a2b3c4d5e6f7"
	midRocky = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
)

type upgradeKey struct{ eco, pkg, target string }

type upgradeWant struct {
	cves  map[string]bool
	prio  string
	hosts map[string]bool
}

var prioRank = map[string]int{"normal": 1, "high": 2, "urgent": 3}

// addUpgrades groups expected findings by ecosystem + binary package + fixed version.
// Findings without a known fix have no upgrade.
func addUpgrades(m map[upgradeKey]*upgradeWant, eco, hostID string, want []wantFinding) {
	for _, w := range want {
		if w.fixed == "" {
			continue
		}
		k := upgradeKey{eco, w.pkg, w.fixed}
		u := m[k]
		if u == nil {
			u = &upgradeWant{cves: map[string]bool{}, hosts: map[string]bool{}}
			m[k] = u
		}
		u.cves[w.cve] = true
		u.hosts[hostID] = true
		if prioRank[w.prio] > prioRank[u.prio] {
			u.prio = w.prio
		}
	}
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func checkUpgrades(t *testing.T, got []map[string]any, want map[upgradeKey]*upgradeWant) {
	t.Helper()
	seen := map[upgradeKey]bool{}
	for _, g := range got {
		k := upgradeKey{str(g, "ecosystem"), str(g, "package"), str(g, "target_version")}
		if k.target == "" {
			continue // no known fix: not an upgrade
		}
		w, ok := want[k]
		if !ok {
			t.Errorf("unexpected upgrade group %+v: %v", k, g)
			continue
		}
		seen[k] = true
		if got, want := strings.Join(strs(g["cves"]), ","), strings.Join(keysOf(w.cves), ","); got != want {
			t.Errorf("%+v cves = %s, want %s", k, got, want)
		}
		if got, want := strings.Join(idList(g["hosts"]), ","), strings.Join(keysOf(w.hosts), ","); got != want {
			t.Errorf("%+v hosts = %s, want %s", k, got, want)
		}
		if str(g, "priority") != w.prio {
			t.Errorf("%+v priority = %s, want %s", k, str(g, "priority"), w.prio)
		}
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("missing upgrade group %+v", k)
		}
	}
}

// sameAsMissing checks that a forbidden id answers exactly like an id that does not exist.
func sameAsMissing(t *testing.T, c *apiClient, method, path, missing string, body any, secrets ...string) {
	t.Helper()
	r := c.do(method, path, body)
	m := c.do(method, missing, body)
	if r.status != http.StatusNotFound && r.status != http.StatusForbidden {
		t.Errorf("%s %s = %s, want 403 or 404", method, path, r)
	}
	if r.status != m.status {
		t.Errorf("%s %s = %d but missing id %s = %d; ids can be probed", method, path, r.status, missing, m.status)
	}
	for _, s := range secrets {
		if strings.Contains(string(r.body), s) {
			t.Errorf("%s %s leaks %q: %s", method, path, s, r)
		}
	}
}

const missingID = "999999999"

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	teamA := admin.createTeam("team-a")
	teamB := admin.createTeam("team-b")
	alicePw := admin.createUser("alice", "remediator", teamA)

	// Enroll two in-process agents and post their fixture inventories at T0.
	debCfg := e.enroll(admin, "web")
	rockyCfg := e.enroll(admin, "")
	if debCfg.Server != e.ts.URL {
		t.Errorf("Config.Server = %q, want %q", debCfg.Server, e.ts.URL)
	}
	e.sendInventory(debCfg, debian12, midDeb, "deb-1.example.test")
	e.sendInventory(rockyCfg, rocky9, midRocky, "rocky-1.example.test")

	// /hosts
	hs := admin.hosts()
	if len(hs) != 2 {
		t.Fatalf("GET /hosts: %d hosts, want 2", len(hs))
	}
	debID, rockyID := admin.hostIDByMachine(midDeb), admin.hostIDByMachine(midRocky)
	for _, h := range hs {
		switch str(h, "machine_id") {
		case midDeb:
			if str(h, "hostname") != "deb-1.example.test" || str(h, "ecosystem") != "Debian:12" || str(h, "group") != "web" {
				t.Errorf("debian host = %v", h)
			}
		case midRocky:
			if str(h, "hostname") != "rocky-1.example.test" || str(h, "ecosystem") != "Rocky Linux:9" {
				t.Errorf("rocky host = %v", h)
			}
		}
		if ls := tm(t, h, "last_seen"); !ls.Equal(T0) {
			t.Errorf("%s last_seen = %v, want %v", str(h, "hostname"), ls, T0)
		}
	}

	// /hosts/{id}: packages, repos, findings
	d := admin.getMap("/hosts/" + debID)
	if n := len(toItems(t, d["packages"])); n != 10 {
		t.Errorf("debian packages = %d, want 10 (oldpkg is not installed)", n)
	}
	if n := len(toItems(t, d["repos"])); n != 2 {
		t.Errorf("debian repos = %d, want 2", n)
	}
	if n := len(toItems(t, d["findings"])); n != 10 {
		t.Errorf("debian findings = %d, want 10", n)
	}
	r := admin.getMap("/hosts/" + rockyID)
	if n := len(toItems(t, r["packages"])); n != 8 {
		t.Errorf("rocky packages = %d, want 8", n)
	}

	// /findings
	checkFindings(t, admin.findings("host="+debID+"&status=open"), debian12Want, T0)
	checkFindings(t, admin.findings("host="+rockyID+"&status=open"), rocky9Want, T0)
	if n := len(admin.findings("priority=urgent&status=open")); n != 4 {
		t.Errorf("urgent findings = %d, want 4 (libc6, libc-bin, glibc, glibc-common)", n)
	}
	imp := admin.findings("fix=needs-import&status=open")
	if len(imp) != 2 {
		t.Errorf("needs-import findings = %d, want 2 (tar, python3.9)", len(imp))
	}
	cve := admin.findings("cve=CVE-2026-90002&status=open")
	if len(cve) != 2 {
		t.Errorf("CVE-2026-90002 findings = %d, want 2", len(cve))
	}
	for _, f := range cve {
		if hostOf(f) != debID {
			t.Errorf("CVE-2026-90002 on host %s, want %s", hostOf(f), debID)
		}
	}

	// /today
	c := todayCounts(t, admin)
	for k, v := range map[string]float64{"urgent_open": 4, "past_due": 0, "waiting_import": 2, "exceptions_expiring": 0} {
		if got := num(t, c, k); got != v {
			t.Errorf("/today %s = %v, want %v", k, got, v)
		}
	}
	if n := len(toItems(t, admin.getMap("/today")["urgent"])); n != 4 {
		t.Errorf("/today urgent upgrade groups = %d, want 4", n)
	}

	// /upgrades
	up := map[upgradeKey]*upgradeWant{}
	addUpgrades(up, "Debian:12", debID, debian12Want)
	addUpgrades(up, "Rocky Linux:9", rockyID, rocky9Want)
	checkUpgrades(t, admin.getItems("/upgrades"), up)

	// Owner teams
	admin.want("PATCH", "/hosts/"+debID, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK, http.StatusNoContent)
	admin.want("PATCH", "/hosts/"+rockyID, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK, http.StatusNoContent)

	// Remediator isolation
	alice := e.login("alice", alicePw)
	ah := alice.hosts()
	if len(ah) != 1 || str(ah[0], "id") != debID {
		t.Errorf("alice sees hosts %v, want only %s", ah, debID)
	}
	sameAsMissing(t, alice, "GET", "/hosts/"+rockyID, "/hosts/"+missingID, nil, "rocky-1.example.test", midRocky)
	sameAsMissing(t, alice, "PATCH", "/hosts/"+rockyID, "/hosts/"+missingID, map[string]any{"group": "stolen"})
	sameAsMissing(t, alice, "DELETE", "/hosts/"+rockyID, "/hosts/"+missingID, nil)
	af := alice.findings("status=open")
	if len(af) != 10 {
		t.Errorf("alice open findings = %d, want 10", len(af))
	}
	for _, f := range af {
		if hostOf(f) != debID {
			t.Errorf("alice sees finding on host %s", hostOf(f))
		}
	}
	if rr := alice.do("GET", "/findings?host="+rockyID, nil); rr.status == http.StatusOK && len(items(t, rr.body)) != 0 {
		t.Errorf("alice /findings?host=rocky returned %s", rr)
	}
	if got := num(t, todayCounts(t, alice), "urgent_open"); got != 2 {
		t.Errorf("alice /today urgent_open = %v, want 2", got)
	}
	for _, g := range alice.getItems("/upgrades") {
		if str(g, "ecosystem") != "Debian:12" {
			t.Errorf("alice sees upgrade %v", g)
		}
	}
	if rh := admin.getMap("/hosts/" + rockyID); str(rh, "group") == "stolen" || str(rh, "owner_team_id") != teamB {
		t.Errorf("rocky host changed by alice: %v", rh)
	}

	// Exceptions: alice may except her own host, not the other team's.
	alice.want("POST", "/exceptions", map[string]any{
		"cve_id": "CVE-2026-90002", "host_id": jsonID(debID), "reason": "compensating control",
		"until": T0.Add(7 * day).Format(time.RFC3339),
	}, http.StatusCreated)
	if rr := alice.do("POST", "/exceptions", map[string]any{
		"cve_id": "CVE-2026-92002", "host_id": jsonID(rockyID), "reason": "x", "until": T0.Add(7 * day).Format(time.RFC3339),
	}); rr.status != http.StatusForbidden && rr.status != http.StatusNotFound {
		t.Errorf("alice exception on rocky = %s, want 403 or 404", rr)
	}
	e.clock.Set(T0.Add(time.Hour))
	e.sendInventory(debCfg, debian12, midDeb, "deb-1.example.test")
	if n := len(admin.findings("host=" + debID + "&status=exception")); n != 2 {
		t.Errorf("debian exception findings = %d, want 2 (libc6, libc-bin for CVE-2026-90002)", n)
	}
	if n := len(admin.findings("host=" + debID + "&status=open")); n != 8 {
		t.Errorf("debian open findings = %d, want 8", n)
	}
	if got := num(t, todayCounts(t, admin), "urgent_open"); got != 2 {
		t.Errorf("/today urgent_open after exception = %v, want 2 (rocky only)", got)
	}

	// Fixed detection: second inventory with glibc upgraded to the fixed version.
	fixedAt := T0.Add(2 * time.Hour)
	e.clock.Set(fixedAt)
	e.sendInventory(debCfg, upgradedDebian12(t), midDeb, "deb-1.example.test")
	fixed := admin.findings("host=" + debID + "&status=fixed")
	if len(fixed) != 4 {
		t.Fatalf("fixed findings = %d, want 4", len(fixed))
	}
	for _, f := range fixed {
		if !strings.HasPrefix(str(f, "package"), "libc") || !tm(t, f, "fixed_at").Equal(fixedAt) || !tm(t, f, "first_seen").Equal(T0) {
			t.Errorf("fixed finding = %v, want glibc package, fixed_at %v, first_seen %v", f, fixedAt, T0)
		}
	}
	open := admin.findings("host=" + debID + "&status=open")
	var rest []wantFinding
	for _, w := range debian12Want {
		if w.src != "glibc" {
			rest = append(rest, w)
		}
	}
	checkFindings(t, open, rest, T0)
	for _, f := range open {
		if !tm(t, f, "last_seen").Equal(fixedAt) {
			t.Errorf("%s last_seen = %s, want %v", str(f, "package"), str(f, "last_seen"), fixedAt)
		}
	}
	if got := num(t, todayCounts(t, admin), "urgent_open"); got != 2 {
		t.Errorf("/today urgent_open after fix = %v, want 2", got)
	}
	for _, g := range admin.getItems("/upgrades") {
		if p := str(g, "package"); p == "libc6" || p == "libc-bin" {
			t.Errorf("upgrade for fixed package remains: %v", g)
		}
	}
}
