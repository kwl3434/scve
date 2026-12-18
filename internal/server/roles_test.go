package server_test

// Risk cases 1–7: roles, remediator isolation by guessed ids, auditor and token scopes,
// agent tokens kept apart from the user API, and machine_id spoofing.

import (
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

var otherTeamSecrets = []string{nH2, nH3, nH4, mH2, mH3, mH4, "CVE-2026-92002", "CVE-2026-92001"}

func noLeak(t *testing.T, what string, body []byte, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(string(body), s) {
			t.Errorf("%s leaks %q", what, s)
		}
	}
}

func isDenied(status int) bool {
	return status == http.StatusForbidden || status == http.StatusNotFound
}

// Case 1: alice guesses ids of other teams' hosts and of bob's exception.
func TestRemediatorGuessedIDs(t *testing.T) {
	f := newFleet(t)
	r := f.bob.want("POST", "/exceptions", map[string]any{
		"cve_id": "CVE-2026-90002", "host_id": jsonID(f.h3), "reason": "bob's", "until": T0.Add(7 * day).Format(time.RFC3339),
	}, http.StatusCreated)
	xid := str(asMap(t, r.body), "id")
	if xid == "" {
		t.Fatalf("POST /exceptions: no id in %s", r)
	}

	sameAsMissing(t, f.alice, "GET", "/hosts/"+f.h2, "/hosts/"+missingID, nil, nH2, mH2)
	sameAsMissing(t, f.alice, "GET", "/hosts/"+f.h4, "/hosts/"+missingID, nil, nH4, mH4)
	sameAsMissing(t, f.alice, "PATCH", "/hosts/"+f.h2, "/hosts/"+missingID, map[string]any{"group": "x"})
	sameAsMissing(t, f.alice, "PATCH", "/hosts/"+f.h2, "/hosts/"+missingID, map[string]any{"owner_team_id": jsonID(f.teamA)})
	sameAsMissing(t, f.alice, "DELETE", "/hosts/"+f.h2, "/hosts/"+missingID, nil)
	sameAsMissing(t, f.alice, "DELETE", "/exceptions/"+xid, "/exceptions/"+missingID, nil)

	h2 := f.admin.getMap("/hosts/" + f.h2)
	if str(h2, "group") == "x" || str(h2, "owner_team_id") != f.teamB {
		t.Errorf("H2 changed by alice: %v", h2)
	}
	if len(f.admin.hosts()) != 4 {
		t.Errorf("a host was deleted by alice")
	}
	found := false
	for _, x := range f.admin.getItems("/exceptions") {
		found = found || str(x, "id") == xid
	}
	if !found {
		t.Errorf("bob's exception %s was deleted by alice", xid)
	}
	// alice can still change her own host.
	f.alice.want("PATCH", "/hosts/"+f.h1, map[string]any{"group": "alice-web"}, http.StatusOK, http.StatusNoContent)
	if g := str(f.admin.getMap("/hosts/"+f.h1), "group"); g != "alice-web" {
		t.Errorf("H1 group = %q, want alice-web", g)
	}
}

// Case 2: every list, filter and export shows alice only H1.
func TestRemediatorListsAndExports(t *testing.T) {
	f := newFleet(t)
	f.bob.want("POST", "/exceptions", map[string]any{
		"cve_id": "CVE-2026-90001", "host_id": jsonID(f.h3), "reason": "bob's", "until": T0.Add(7 * day).Format(time.RFC3339),
	}, http.StatusCreated)

	for _, p := range []string{"/findings?status=open", "/findings?cve=CVE-2026-92002", "/upgrades", "/today",
		"/imports", "/imports.csv", "/trends?days=30", "/hosts", "/findings.csv", "/findings.json", "/exceptions"} {
		r := f.alice.want("GET", p, nil, http.StatusOK)
		noLeak(t, "alice GET "+p, r.body, otherTeamSecrets)
	}
	for _, x := range f.alice.getItems("/exceptions") {
		if str(x, "host_id") == f.h3 {
			t.Errorf("alice sees bob's exception %v", x)
		}
	}
	for _, fd := range f.alice.findings("status=open") {
		if hostOf(fd) != f.h1 {
			t.Errorf("alice sees finding of host %s", hostOf(fd))
		}
	}
	for _, x := range toItems(t, decode(t, f.alice.want("GET", "/findings.json", nil, http.StatusOK).body)) {
		if hostOf(x) != f.h1 {
			t.Errorf("alice /findings.json has host %s", hostOf(x))
		}
	}
	csv := string(f.alice.want("GET", "/findings.csv", nil, http.StatusOK).body)
	if !strings.Contains(csv, "CVE-2026-90002") {
		t.Errorf("alice /findings.csv misses her own findings:\n%s", truncate(csv, 400))
	}
	imps := string(f.alice.want("GET", "/imports.csv", nil, http.StatusOK).body)
	if !strings.Contains(imps, "tar") || strings.Contains(imps, "python3.9") {
		t.Errorf("alice /imports.csv = %s, want tar only", truncate(imps, 400))
	}
	for _, g := range f.alice.getItems("/imports") {
		for _, h := range idList(g["hosts"]) {
			if h != f.h1 {
				t.Errorf("alice /imports shows host %s", h)
			}
		}
	}
	for _, q := range []string{"host=" + f.h2, "host=" + f.h4, "team=" + f.teamB} {
		r := f.alice.do("GET", "/findings?"+q, nil)
		if r.status == http.StatusOK {
			if n := len(items(t, r.body)); n != 0 {
				t.Errorf("alice /findings?%s returned %d findings", q, n)
			}
		} else if !isDenied(r.status) {
			t.Errorf("alice /findings?%s = %s, want empty 200, 403 or 404", q, r)
		}
	}
	c := todayCounts(t, f.alice)
	if num(t, c, "urgent_open") != 2 || num(t, c, "waiting_import") != 1 {
		t.Errorf("alice /today counts = %v, want urgent_open 2, waiting_import 1", c)
	}
	// The same calls as admin see all four hosts.
	if n := len(f.admin.hosts()); n != 4 {
		t.Errorf("admin sees %d hosts, want 4", n)
	}
	c = todayCounts(t, f.admin)
	if num(t, c, "urgent_open") != 8 || num(t, c, "waiting_import") != 4 {
		t.Errorf("admin /today counts = %v, want urgent_open 8 (2 per host), waiting_import 4", c)
	}
	adminCSV := string(f.admin.want("GET", "/findings.csv", nil, http.StatusOK).body)
	for _, s := range []string{"CVE-2026-92002", "CVE-2026-90002"} {
		if !strings.Contains(adminCSV, s) {
			t.Errorf("admin /findings.csv misses %s", s)
		}
	}
}

// Case 3: CVE detail lists only the caller's hosts.
func TestRemediatorCVEDetail(t *testing.T) {
	f := newFleet(t)
	r := f.alice.do("GET", "/cves/CVE-2026-92002", nil)
	switch r.status {
	case http.StatusNotFound:
	case http.StatusOK:
		if hs := idList(asMap(t, r.body)["hosts"]); len(hs) != 0 {
			t.Errorf("alice /cves/CVE-2026-92002 hosts = %v, want none", hs)
		}
	default:
		t.Errorf("alice /cves/CVE-2026-92002 = %s, want 404 or 200 without hosts", r)
	}
	noLeak(t, "alice /cves/CVE-2026-92002", r.body, []string{nH2, mH2})

	r = f.alice.want("GET", "/cves/CVE-2026-90002", nil, http.StatusOK)
	if hs := strings.Join(idList(asMap(t, r.body)["hosts"]), ","); hs != f.h1 {
		t.Errorf("alice /cves/CVE-2026-90002 hosts = %s, want %s", hs, f.h1)
	}
	noLeak(t, "alice /cves/CVE-2026-90002", r.body, []string{nH3, nH4, mH3, mH4})

	want := []string{f.h1, f.h3, f.h4}
	if hs := idList(f.admin.getMap("/cves/CVE-2026-90002")["hosts"]); strings.Join(hs, ",") != strings.Join(sortedCopy(want), ",") {
		t.Errorf("admin /cves/CVE-2026-90002 hosts = %v, want %v", hs, want)
	}
}

// Case 4: remediator exceptions: other team's host denied, all-hosts denied, own host allowed.
func TestRemediatorExceptions(t *testing.T) {
	f := newFleet(t)
	until := T0.Add(7 * day).Format(time.RFC3339)
	body := func(host any) map[string]any {
		return map[string]any{"cve_id": "CVE-2026-90002", "host_id": host, "reason": "test", "until": until}
	}
	a := f.alice.do("POST", "/exceptions", body(jsonID(f.h3)))
	m := f.alice.do("POST", "/exceptions", body(jsonID(missingID)))
	if !isDenied(a.status) || a.status != m.status {
		t.Errorf("alice exception on H3 = %d, missing host = %d; want the same 403 or 404", a.status, m.status)
	}
	if r := f.alice.do("POST", "/exceptions", body(nil)); r.status != http.StatusForbidden {
		t.Errorf("alice all-hosts exception = %s, want 403 (it would cover other teams' hosts)", r)
	}
	f.alice.want("POST", "/exceptions", body(jsonID(f.h1)), http.StatusCreated)
	if n := len(f.admin.getItems("/exceptions")); n != 1 {
		t.Errorf("exceptions = %d, want 1", n)
	}

	f.e.clock.Set(T0.Add(time.Hour))
	f.resend(mH1, mH3)
	if n := len(filterFindings(f.admin.findings("host="+f.h1+"&status=exception"), byCVE("CVE-2026-90002"))); n != 2 {
		t.Errorf("H1 CVE-2026-90002 exception findings = %d, want 2", n)
	}
	if n := len(filterFindings(f.admin.findings("host="+f.h3+"&status=open"), byCVE("CVE-2026-90002"))); n != 2 {
		t.Errorf("H3 CVE-2026-90002 open findings = %d, want 2", n)
	}
}

// Case 5: the auditor and read-scoped tokens cannot write; act tokens cannot do admin work.
func TestAuditorAndTokenScopes(t *testing.T) {
	f := newFleet(t)
	until := T0.Add(7 * day).Format(time.RFC3339)
	exc := map[string]any{"cve_id": "CVE-2026-90002", "host_id": jsonID(f.h1), "reason": "x", "until": until}
	writes := []struct {
		method, path string
		body         any
	}{
		{"POST", "/exceptions", exc},
		{"PATCH", "/hosts/" + f.h1, map[string]any{"group": "audited"}},
		{"DELETE", "/hosts/" + f.h1, nil},
		{"POST", "/vulndb/import", []byte("not a zip")},
		{"POST", "/users", map[string]any{"name": "mallory", "password": secret(t), "role": "admin"}},
		{"POST", "/teams", map[string]any{"name": "team-x"}},
		{"POST", "/tokens", map[string]any{"kind": "api", "scope": "act"}},
		{"POST", "/tokens", map[string]any{"kind": "enroll"}},
	}
	read := f.e.withToken(f.admin.apiToken("read"))
	for _, c := range []struct {
		who string
		cl  *apiClient
	}{{"auditor", f.audrey}, {"read token", read}} {
		for _, w := range writes {
			if r := c.cl.do(w.method, w.path, w.body); r.status != http.StatusForbidden {
				t.Errorf("%s %s %s = %s, want 403", c.who, w.method, w.path, r)
			}
		}
	}
	act := f.e.withToken(f.admin.apiToken("act"))
	for _, w := range writes[3:] { // admin-only
		if r := act.do(w.method, w.path, w.body); r.status != http.StatusForbidden {
			t.Errorf("act token %s %s = %s, want 403 (admin only)", w.method, w.path, r)
		}
	}
	h1 := f.admin.getMap("/hosts/" + f.h1)
	if str(h1, "group") == "audited" {
		t.Errorf("H1 changed: %v", h1)
	}
	if n := len(f.admin.getItems("/exceptions")); n != 0 {
		t.Errorf("exceptions = %d, want 0", n)
	}
	if n := len(f.admin.hosts()); n != 4 {
		t.Errorf("hosts = %d, want 4", n)
	}
	// Reads are allowed: the auditor sees everything, including the audit log.
	f.audrey.want("GET", "/audit", nil, http.StatusOK)
	if n := len(f.audrey.hosts()); n != 4 {
		t.Errorf("auditor sees %d hosts, want 4", n)
	}
	read.want("GET", "/findings.csv", nil, http.StatusOK)
	read.want("GET", "/findings?status=open", nil, http.StatusOK)
	// A remediator cannot read the audit log or administer.
	if r := f.alice.do("GET", "/audit", nil); r.status != http.StatusForbidden {
		t.Errorf("remediator GET /audit = %s, want 403", r)
	}
	if r := f.alice.do("POST", "/tokens", map[string]any{"kind": "enroll"}); r.status != http.StatusForbidden {
		t.Errorf("remediator POST /tokens = %s, want 403", r)
	}
}

// Case 6: agent tokens only reach the agent endpoints; user credentials cannot post inventories.
func TestAgentTokenSeparation(t *testing.T) {
	f := newFleet(t)
	ag := f.e.withToken(f.cfg[mH1].Token)
	for _, p := range []string{"/findings", "/hosts", "/me", "/today", "/findings.csv"} {
		r := ag.do("GET", p, nil)
		if r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
			t.Errorf("agent token GET %s = %s, want 401 or 403", p, r)
		}
		noLeak(t, "agent token GET "+p, r.body, []string{nH1, nH2, "CVE-2026-90002"})
	}
	if r := ag.do("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90002", "host_id": jsonID(f.h1),
		"reason": "x", "until": T0.Add(day).Format(time.RFC3339)}); r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
		t.Errorf("agent token POST /exceptions = %s, want 401 or 403", r)
	}

	const mNew = "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5"
	p := payloadMap(t, debian12, mNew, "new.example.test")
	for who, c := range map[string]*apiClient{"admin session": f.admin, "act token": f.e.withToken(f.admin.apiToken("act"))} {
		if r := c.rawInventory(p); r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
			t.Errorf("%s POST /agent/inventory = %s, want 401 or 403", who, r)
		}
	}
	if r := f.e.anon().rawInventory(p); r.status != http.StatusUnauthorized {
		t.Errorf("anonymous POST /agent/inventory = %s, want 401", r)
	}
	if n := len(f.admin.hosts()); n != 4 {
		t.Errorf("hosts = %d, want 4", n)
	}
}

// Case 7: an agent cannot report as another host by sending its machine_id.
func TestAgentMachineIDSpoofing(t *testing.T) {
	f := newFleet(t)
	f.e.clock.Set(T0.Add(time.Hour))
	r := f.e.withToken(f.cfg[mH1].Token).rawInventory(payloadMap(t, debian12, mH2, nH1))
	if r.status != http.StatusForbidden && r.status != http.StatusConflict {
		t.Errorf("H1 token with H2 machine_id = %s, want 403 or 409", r)
	}
	h2 := f.admin.getMap("/hosts/" + f.h2)
	if !tm(t, h2, "last_seen").Equal(T0) || str(h2, "hostname") != nH2 || str(h2, "ecosystem") != "Rocky Linux:9" {
		t.Errorf("H2 changed: %v", h2)
	}
	if h1 := f.admin.getMap("/hosts/" + f.h1); str(h1, "machine_id") != mH1 {
		t.Errorf("H1 machine_id = %q, want %q", str(h1, "machine_id"), mH1)
	}
	checkFindings(t, f.admin.findings("host="+f.h2+"&status=open"), rocky9Want, T0)
	if n := len(f.admin.findings("host=" + f.h2 + "&status=fixed")); n != 0 {
		t.Errorf("H2 has %d fixed findings after a spoofed inventory", n)
	}
	if n := len(f.admin.hosts()); n != 4 {
		t.Errorf("hosts = %d, want 4", n)
	}
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
