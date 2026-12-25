package server_test

// API v1 endpoints from the spec table that the other tests do not cover in depth.

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestMeAndVulnDB(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	me := admin.getMap("/me")
	if str(me, "name") != "admin" || str(me, "role") != "admin" {
		t.Errorf("GET /me = %v", me)
	}
	if body := string(admin.want("GET", "/vulndb", nil, http.StatusOK).body); !strings.Contains(body, "Debian:12") || !strings.Contains(body, "Rocky Linux:9") {
		t.Errorf("GET /vulndb does not list the imported releases: %s", truncate(body, 400))
	}
}

func TestImportsAndExports(t *testing.T) {
	f := newFleet(t)
	type key struct{ pkg, version, eco string }
	want := map[key][]string{
		{"tar", "1.34+dfsg-1.2+deb12u2", "Debian:12"}:      sortedCopy([]string{f.h1, f.h3, f.h4}),
		{"python3.9", "3.9.18-3.el9_4.1", "Rocky Linux:9"}: {f.h2},
	}
	got := f.admin.getItems("/imports")
	if len(got) != len(want) {
		t.Errorf("GET /imports = %d groups, want %d: %v", len(got), len(want), got)
	}
	for _, g := range got {
		k := key{str(g, "package"), str(g, "version"), str(g, "ecosystem")}
		hs, ok := want[k]
		if !ok {
			t.Errorf("unexpected import group %v", g)
			continue
		}
		if strings.Join(idList(g["hosts"]), ",") != strings.Join(hs, ",") {
			t.Errorf("import %+v hosts = %v, want %v", k, idList(g["hosts"]), hs)
		}
	}
	r := f.admin.want("GET", "/imports.csv", nil, http.StatusOK)
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("/imports.csv Content-Type = %q", ct)
	}
	for _, s := range []string{"tar", "1.34+dfsg-1.2+deb12u2", "python3.9", "3.9.18-3.el9_4.1"} {
		if !strings.Contains(string(r.body), s) {
			t.Errorf("/imports.csv misses %s", s)
		}
	}
	r = f.admin.want("GET", "/findings.csv", nil, http.StatusOK)
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("/findings.csv Content-Type = %q", ct)
	}
	r = f.admin.want("GET", "/findings.json?status=open", nil, http.StatusOK)
	if n := len(items(t, r.body)); n != 35 {
		t.Errorf("/findings.json?status=open = %d findings, want 35 (10 per debian host × 3 + 5 rocky)", n)
	}
	tr := f.admin.getMap("/trends?days=30")
	if len(tr) == 0 {
		t.Error("GET /trends returned an empty object")
	}
}

func TestAuditEvents(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)
	admin.want("PATCH", "/hosts/"+h1, map[string]any{"group": "audit-ui"}, http.StatusOK, http.StatusNoContent)
	act := e.withToken(admin.apiToken("act"))
	act.want("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90001", "host_id": jsonID(h1),
		"reason": "audit-api", "until": T0.Add(day).Format("2006-01-02T15:04:05Z07:00")}, http.StatusCreated)

	evs := admin.getItems("/audit")
	via := map[string]bool{}
	for _, ev := range evs {
		via[str(ev, "via")] = true
		if str(ev, "action") == "" || str(ev, "actor") == "" || str(ev, "time") == "" {
			t.Errorf("audit event without action/actor/time: %v", ev)
		}
	}
	if !via["ui"] || !via["api"] {
		t.Errorf("audit via values = %v, want ui (cookie session) and api (token)", via)
	}
	if len(evs) < 4 { // token creations, host change, exception
		t.Errorf("audit has %d events, want at least 4", len(evs))
	}
}

func TestTokenRevokeAndDisabledUser(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	id, tok := admin.createToken(map[string]any{"kind": "api", "scope": "read"})
	rd := e.withToken(tok)
	rd.want("GET", "/hosts", nil, http.StatusOK)
	admin.want("DELETE", "/tokens/"+id, nil, http.StatusOK, http.StatusNoContent)
	if r := rd.do("GET", "/hosts", nil); r.status != http.StatusUnauthorized {
		t.Errorf("revoked token = %s, want 401", r)
	}

	pw := secret(t)
	r := admin.want("POST", "/users", map[string]any{"name": "dave", "password": pw, "role": "auditor", "team_ids": []any{}},
		http.StatusCreated, http.StatusOK)
	uid := str(asMap(t, r.body), "id")
	dave := e.login("dave", pw)
	admin.want("PATCH", "/users/"+uid, map[string]any{"disabled": true}, http.StatusOK, http.StatusNoContent)
	if r := e.anon().do("POST", "/session", map[string]any{"name": "dave", "password": pw}); r.status == http.StatusOK {
		t.Error("disabled user can log in")
	}
	if r := dave.do("GET", "/hosts", nil); r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
		t.Errorf("disabled user's old session = %s, want 401 or 403", r)
	}
}

func TestDeleteHost(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)
	admin.want("DELETE", "/hosts/"+h1, nil, http.StatusOK, http.StatusNoContent)
	if n := len(admin.hosts()); n != 0 {
		t.Errorf("hosts = %d after delete, want 0", n)
	}
	if n := len(admin.findings("status=open")); n != 0 {
		t.Errorf("findings of a deleted host remain: %d", n)
	}
	if r := admin.do("GET", "/hosts/"+h1, nil); r.status != http.StatusNotFound {
		t.Errorf("GET deleted host = %s, want 404", r)
	}
}

// Every API v1 endpoint of the spec is documented in api/openapi.yaml.
func TestOpenAPIDocumentsEndpoints(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	paths := []string{"/session", "/me", "/me/password", "/me/two-factor", "/me/two-factor/off", "/today", "/findings", "/cves/{id}", "/upgrades", "/hosts", "/hosts/{id}",
		"/exceptions", "/exceptions/{id}", "/trends", "/imports", "/imports.csv", "/vulndb", "/vulndb/update",
		"/vulndb/import", "/users", "/teams", "/tokens", "/settings", "/audit", "/findings.csv", "/findings.json",
		"/agent/enroll", "/agent/inventory"}
	sort.Strings(paths)
	for _, p := range paths {
		if !strings.Contains(doc, p+":") {
			t.Errorf("api/openapi.yaml does not document %s", p)
		}
	}
}
