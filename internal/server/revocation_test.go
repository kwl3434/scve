package server_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
)

func TestIssuerAccessRevocation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		patch map[string]any
	}{
		{"delete", nil},
		{"disable", map[string]any{"disabled": true}},
		{"demote", map[string]any{"role": "auditor"}},
		{"password", map[string]any{"password": secret(t)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			admin := e.admin()
			issuer := e.login("issuer", admin.createUser("issuer", "admin"))
			uid := str(issuer.getMap("/me"), "id")
			apiID, api := issuer.createToken(map[string]any{"kind": "api", "scope": "act"})
			unusedID, unused := issuer.createToken(map[string]any{"kind": "enroll"})
			bound := e.enroll(issuer, "east")
			pending := e.enroll(issuer, "west")
			e.sendInventory(bound, debian12, mH1, nH1)
			h1 := admin.hostIDByMachine(mH1)
			other := e.withToken(admin.apiToken("read"))
			e.withToken(api).want("GET", "/hosts", nil, 200)

			if tc.patch == nil {
				admin.want("DELETE", "/users/"+uid, nil, 204)
			} else {
				admin.want("PATCH", "/users/"+uid, tc.patch, 200)
			}
			issuer.want("GET", "/me", nil, 401)
			e.withToken(api).want("GET", "/hosts", nil, 401)
			e.anon().want("POST", "/agent/enroll", map[string]any{"token": unused}, 401)
			other.want("GET", "/hosts", nil, 200)

			// Keep both the already bound agent and a credential that has
			// been exchanged but has not yet sent its first inventory.
			e.clock.Set(T0.Add(time.Hour))
			e.sendInventory(bound, debian12, mH1, nH1)
			e.sendInventory(pending, rocky9, mH2, nH2)
			if admin.hostIDByMachine(mH1) != h1 || len(admin.hosts()) != 2 {
				t.Fatal("host identity changed after issuer access was revoked")
			}
			checkFindings(t, admin.findings("host="+h1+"&status=open"), debian12Want, T0)
			e.withToken(bound.Token).want("GET", "/hosts", nil, 403)
			agents := 0
			var boundID string
			for _, tok := range admin.getItems("/tokens") {
				id := str(tok, "id")
				if id == apiID || id == unusedID {
					t.Fatal("revoked token still listed")
				}
				if str(tok, "kind") != "agent" {
					continue
				}
				agents++
				if creator, ok := tok["created_by"]; !ok || (creator == nil) != (tc.patch == nil) {
					t.Fatal("unexpected agent issuer reference")
				}
				if str(tok, "host_id") == h1 {
					boundID = id
				}
			}
			if agents != 2 || boundID == "" {
				t.Fatal("missing agent credential")
			}
			revoked := map[string]bool{}
			for _, ev := range admin.getItems("/audit") {
				if str(ev, "action") == "revoke" && str(ev, "actor") == "admin" {
					revoked[str(ev, "target")] = true
				}
			}
			if len(revoked) != 2 || !revoked["tokens/"+apiID] || !revoked["tokens/"+unusedID] {
				t.Fatal("audit does not match revoked user credentials")
			}
			admin.want("DELETE", "/tokens/"+boundID, nil, 204)
			if r := e.withToken(bound.Token).rawInventory(payloadMap(t, debian12, mH1, nH1)); r.status != 401 {
				t.Fatalf("explicitly revoked agent got %d, want 401", r.status)
			}
		})
	}
}

func TestTeamAndHostRevocation(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	team := admin.createTeam("ops")
	op := e.login("operator", admin.createUser("operator", "remediator", team))
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	id := admin.hostIDByMachine(mH1)
	path := "/hosts/" + id
	admin.want("PATCH", path, map[string]any{"owner_team_id": jsonID(team)}, 200)
	op.want("GET", path, nil, 200)
	op.want("POST", "/exceptions", map[string]any{"host_id": jsonID(id), "cve_id": "CVE-2026-90002", "reason": "check", "until": T0.Add(time.Hour)}, 201)
	admin.want("DELETE", "/teams/"+team, nil, 204)
	op.want("GET", path, nil, 404)
	op.want("PATCH", path, map[string]any{"group": "changed"}, 404)
	op.want("DELETE", path, nil, 404)
	if admin.getMap(path)["owner_team_id"] != nil {
		t.Fatal("owner team remains")
	}
	admin.want("DELETE", path, nil, 204)
	for _, path := range []string{"/exceptions", "/tokens", "/findings.json"} {
		if len(admin.getItems(path)) != 0 {
			t.Errorf("stale data at %s", path)
		}
	}
	if r := e.withToken(cfg.Token).rawInventory(payloadMap(t, debian12, mH1, nH1)); r.status != 401 {
		t.Fatalf("deleted host's agent got %d, want 401", r.status)
	}
}

func TestEnrollmentWithColonPin(t *testing.T) {
	e := newEnv(t)
	_, token := e.admin().createToken(map[string]any{"kind": "enroll"})
	fp := sha256.Sum256(e.ts.Certificate().Raw)
	hc := agent.HTTPClient(strings.ReplaceAll(fmt.Sprintf("% X", fp[:]), " ", ":"))
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cfg, err := agent.Enroll(ctx, hc, e.ts.URL, token, "")
	if err != nil || cfg.Fingerprint != e.fingerprint {
		t.Fatal("uppercase colon pin not accepted or not canonicalized")
	}
	e.sendInventory(cfg, debian12, mH1, nH1)
}

func TestProfileDuringArchiveValidation(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	// Give the importer a long validation step without a large upload.
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, err := z.Create("kev.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(bytes.Repeat([]byte(" "), 24<<20)); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(readFixture(t, "feeds", "kev.json")); err != nil {
		t.Fatal(err)
	}
	w, err = z.Create("osv/Debian.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(bucketZip(t, "Debian")); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", e.ts.URL+"/api/v1/vulndb/import?ecosystem=Debian:12", &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("X-CSRF-Token", admin.csrf)
	done := make(chan int, 1)
	go func() {
		res, err := admin.hc.Do(req)
		if err != nil {
			done <- 0
			return
		}
		res.Body.Close()
		done <- res.StatusCode
	}()
	staging := func() bool {
		paths, err := filepath.Glob(filepath.Join(e.dataDir, "vulndb", ".scve-*"))
		if err != nil {
			t.Fatal(err)
		}
		return len(paths) != 0
	}
	for !staging() {
		select {
		case status := <-done:
			t.Fatalf("import ended before validation was observed (status %d)", status)
		case <-time.After(time.Millisecond):
		}
	}
	admin.want("GET", "/me", nil, 200)
	if !staging() {
		t.Error("profile request did not complete during validation")
	}
	if status := <-done; status != 202 {
		t.Fatalf("import got %d, want 202", status)
	}
}

func TestImportAndPolicyTriggerBackgroundMatch(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	e.sendInventory(e.enroll(admin, ""), debian12, mH1, nH1)
	const upload = "/vulndb/import?ecosystem=Debian:12"
	admin.want("POST", upload, []byte("invalid"), 400)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"osv/Debian.zip": bucketZip(t, "Debian"),
		"kev.json":       kevWith(t, "CVE-2026-90001"),
		"epss.csv":       readFixture(t, "feeds", "epss.csv"),
	} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(admin.findings("priority=urgent")); got != 2 {
		t.Fatalf("before import got %d urgent findings, want 2", got)
	}
	e.clock.Set(T0.Add(time.Hour))
	headers := http.Header{"Content-Type": {"application/zip"}}
	if r := admin.doRaw("POST", "/api/v1"+upload, buf.Bytes(), headers); r.status != 202 {
		t.Fatalf("import got %d, want 202", r.status)
	}
	eventually(t, "import rematch", func() bool {
		return len(admin.findings("priority=urgent")) == 4
	})
	admin.want("PATCH", "/settings", map[string]any{"policy": map[string]any{"urgent_hours": 12}}, 200)
	eventually(t, "policy rematch", func() bool {
		fs := admin.findings("priority=urgent")
		for _, f := range fs {
			if !tm(t, f, "due").Equal(T0.Add(12 * time.Hour)) {
				return false
			}
		}
		return len(fs) == 4
	})
}
