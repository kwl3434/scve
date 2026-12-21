package server_test

// Regression tests for the third M3b review findings
// (review-input/m3b-review3-findings.md: defects 1-4 and the note on stopped plans)
// and "Rules added after the real 3-host run" in review-input/m3-patch.md.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/server"
	"github.com/kwl3434/scve/internal/vulndb"
)

func makeAlma9OSV(advID, cveID string, pkgs []string, introduced, fixed string) string {
	affected := make([]map[string]any, 0, len(pkgs))
	for _, pkg := range pkgs {
		affected = append(affected, map[string]any{
			"package": map[string]string{"ecosystem": "AlmaLinux:9", "name": pkg},
			"ranges": []map[string]any{{
				"type": "ECOSYSTEM",
				"events": []map[string]string{
					{"introduced": introduced},
					{"fixed": fixed},
				},
			}},
		})
	}
	doc := map[string]any{
		"schema_version": "1.6.0",
		"id":             advID,
		"aliases":        []string{cveID},
		"modified":       "2026-12-10T00:00:00Z",
		"published":      "2026-12-09T00:00:00Z",
		"affected":       affected,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func newReview3Env(t *testing.T, extraDebian, extraAlma map[string]string, extraKEV []string) *env {
	t.Helper()
	dataDir := t.TempDir()
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "osv"), 0o755); err != nil {
		t.Fatal(err)
	}

	var debBuf bytes.Buffer
	zw := zip.NewWriter(&debBuf)
	files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", "Debian", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Debian OSV fixtures: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		w, err := zw.Create(filepath.Base(f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range extraDebian {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "osv", "Debian.zip"), debBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "osv", "Rocky Linux.zip"), bucketZip(t, "Rocky Linux"), 0o644); err != nil {
		t.Fatal(err)
	}

	ecosystems := []string{"Debian:12", "Rocky Linux:9"}
	if len(extraAlma) > 0 {
		var almaBuf bytes.Buffer
		az := zip.NewWriter(&almaBuf)
		for name, content := range extraAlma {
			w, err := az.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := az.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "osv", "AlmaLinux.zip"), almaBuf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		ecosystems = append(ecosystems, "AlmaLinux:9")
	}

	if err := os.WriteFile(filepath.Join(srcDir, "kev.json"), kevWith(t, extraKEV...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "epss.csv"), readFixture(t, "feeds", "epss.csv"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := (vulndb.Store{Dir: filepath.Join(dataDir, "vulndb")}).Import(srcDir, ecosystems); err != nil {
		t.Fatalf("import review3 vulndb: %v", err)
	}

	e := &env{t: t, clock: newClock(), rec: &recorder{}, dataDir: dataDir}
	srv, err := server.New(server.Config{DataDir: dataDir, Now: e.clock.Now, Notifier: e.rec})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	e.srv = srv
	e.ts = httptest.NewTLSServer(srv.Handler())
	t.Cleanup(e.close)
	sum := sha256.Sum256(e.ts.Certificate().Raw)
	e.fingerprint = hex.EncodeToString(sum[:])
	e.adminPass = secret(t)
	if err := srv.CreateAdmin("admin", e.adminPass); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	return e
}

func customAlma9Payload(machineID, hostname string, pkgs []agent.Package, offers []agent.Offer) agent.Payload {
	return agent.Payload{
		Schema: "scve.inventory/v1",
		Host: agent.Host{
			Hostname:     hostname,
			MachineID:    machineID,
			ID:           "almalinux",
			Like:         "rhel centos fedora",
			Version:      "9.4",
			Pretty:       "AlmaLinux 9.4",
			AgentVersion: "m3b",
		},
		Packages: pkgs,
		Repos: []repo.Repo{{
			Kind:     "yum",
			URL:      "http://yum.example.internal/alma/9/baseos",
			Enabled:  true,
			Location: "internal",
		}},
		Offers:      offers,
		Patch:       &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "dnf"},
		AutoUpdates: []string{},
	}
}

func installedPackageVersions(t *testing.T, admin *apiClient, hostID string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, pk := range toItems(t, admin.getMap("/hosts/" + hostID)["packages"]) {
		name := str(pk, "name")
		out[name] = append(out[name], str(pk, "version"))
	}
	for name := range out {
		slices.Sort(out[name])
	}
	return out
}

func findingByPkgCVE(t *testing.T, fs []map[string]any, pkg, cve string) map[string]any {
	t.Helper()
	for _, f := range fs {
		if str(f, "package") == pkg && str(f, "cve_id") == cve {
			return f
		}
	}
	t.Fatalf("finding %s/%s not found in %v", pkg, cve, fs)
	return nil
}

// Defect 1 (review-input/m3b-review3-findings.md):
// Recorded versions after a job reports done must never change a finding's
// first_seen, due date or urgent notification state, and for packages installed
// side by side (kernel, kernel-core, kernel-modules on rpm; linux-image-* on
// deb) a new version is added instead of overwriting existing versions.
func TestM3bReview3_01_RecordedVersionsPreserveFindingStateAndSideBySideKernels(t *testing.T) {
	t.Run("rpm side-by-side kernels add new version and preserve first_seen, due and urgent state", func(t *testing.T) {
		const (
			cveID  = "CVE-2026-99101"
			oldVer = "0:5.14.0-427.el9"
			newVer = "0:5.14.0-503.el9"
		)
		kernelPkgs := []string{"kernel", "kernel-core", "kernel-modules"}
		extraAlma := map[string]string{
			"ALSA-2026-99101.json": makeAlma9OSV("ALSA-2026:99101", cveID, kernelPkgs, "0", newVer),
		}
		e := newReview3Env(t, nil, extraAlma, []string{cveID})
		admin := e.admin()
		setTargets(t, admin, map[string]any{
			"kind": "webhook",
			"url":  "https://hooks.example.test/services/" + secret(t),
			"lang": "en",
		})
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x3101)
		cfg1 := e.enroll(admin, "web")
		initialPkgs := []agent.Package{
			{Name: "kernel", Version: oldVer, Arch: "x86_64", Source: "kernel", SourceVersion: oldVer, Manager: "rpm"},
			{Name: "kernel-core", Version: oldVer, Arch: "x86_64", Source: "kernel", SourceVersion: oldVer, Manager: "rpm"},
			{Name: "kernel-modules", Version: oldVer, Arch: "x86_64", Source: "kernel", SourceVersion: oldVer, Manager: "rpm"},
		}
		offers := []agent.Offer{
			{Repo: 0, Name: "kernel", Versions: []string{newVer}, Source: "kernel", SourceVersion: newVer},
			{Repo: 0, Name: "kernel-core", Versions: []string{newVer}, Source: "kernel", SourceVersion: newVer},
			{Repo: 0, Name: "kernel-modules", Versions: []string{newVer}, Source: "kernel", SourceVersion: newVer},
		}
		if err := e.trySend(cfg1, customAlma9Payload(m1, "alma-01.example.test", initialPkgs, offers)); err != nil {
			t.Fatalf("send initial alma inventory: %v", err)
		}
		h1 := admin.hostIDByMachine(m1)

		// At T0: open urgent findings with due = T0 + 24h; urgent notifications queued once.
		openT0 := admin.findings("host=" + h1 + "&status=open")
		for _, pkg := range kernelPkgs {
			f := findingByPkgCVE(t, openT0, pkg, cveID)
			if got := tm(t, f, "first_seen"); !got.Equal(T0) {
				t.Fatalf("%s initial first_seen = %v, want %v", pkg, got, T0)
			}
			if got := tm(t, f, "due"); !got.Equal(T0.Add(urgentDue)) {
				t.Fatalf("%s initial due = %v, want %v", pkg, got, T0.Add(urgentDue))
			}
		}
		eventually(t, "initial new_urgent notifications", func() bool {
			return mentions(e.rec.ofKind("new_urgent"), cveID) == len(kernelPkgs)
		})

		// Advance past due (T0 + 48h) so the urgent findings are overdue and past_due fires once.
		overdueAt := T0.Add(48 * time.Hour)
		e.clock.Set(overdueAt)
		if err := e.srv.RematchAll(context.Background()); err != nil {
			t.Fatalf("RematchAll at overdue: %v", err)
		}
		eventually(t, "initial past_due notifications", func() bool {
			return mentions(e.rec.ofKind("past_due"), cveID) == len(kernelPkgs)
		})
		urgentBefore := mentions(e.rec.ofKind("new_urgent"), cveID)
		pastDueBefore := mentions(e.rec.ofKind("past_due"), cveID)

		// Approve plan and run the kernel job to done (no real inventory yet).
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "kernel"), "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh := e.fakeHost(t, cfg1, m1, "alma-01.example.test")
		fh.id = h1
		fh.jobs.EngineName = "dnf"
		fh.poll(t)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}

		// Immediately after done (before real inventory): side-by-side RPM kernels
		// must KEEP the old 427 entry and ADD the new 503 entry (never overwrite).
		versAfterDone := installedPackageVersions(t, admin, h1)
		wantBoth := []string{oldVer, newVer}
		for _, pkg := range kernelPkgs {
			if !slices.Equal(versAfterDone[pkg], wantBoth) {
				t.Fatalf("recorded %s versions after done = %v, want side-by-side %v", pkg, versAfterDone[pkg], wantBoth)
			}
		}
		hostFindingsAfterDone := toItems(t, admin.getMap("/hosts/" + h1)["findings"])
		for _, pkg := range kernelPkgs {
			f := findingByPkgCVE(t, hostFindingsAfterDone, pkg, cveID)
			if got := tm(t, f, "first_seen"); !got.Equal(T0) {
				t.Fatalf("%s first_seen right after done = %v, want %v", pkg, got, T0)
			}
			if got := tm(t, f, "due"); !got.Equal(T0.Add(urgentDue)) {
				t.Fatalf("%s due right after done = %v, want %v", pkg, got, T0.Add(urgentDue))
			}
		}

		// Right after done, the real inventory reports both 427 and 503 installed side by side.
		e.clock.Set(overdueAt.Add(time.Minute))
		bothPkgs := append(slices.Clone(initialPkgs),
			agent.Package{Name: "kernel", Version: newVer, Arch: "x86_64", Source: "kernel", SourceVersion: newVer, Manager: "rpm"},
			agent.Package{Name: "kernel-core", Version: newVer, Arch: "x86_64", Source: "kernel", SourceVersion: newVer, Manager: "rpm"},
			agent.Package{Name: "kernel-modules", Version: newVer, Arch: "x86_64", Source: "kernel", SourceVersion: newVer, Manager: "rpm"},
		)
		if err := e.trySend(cfg1, customAlma9Payload(m1, "alma-01.example.test", bothPkgs, offers)); err != nil {
			t.Fatalf("send post-done alma inventory: %v", err)
		}

		// Open findings must keep original first_seen and overdue due date,
		// and must never re-send urgent or past-due notifications.
		openAfter := admin.findings("host=" + h1 + "&status=open")
		for _, pkg := range kernelPkgs {
			f := findingByPkgCVE(t, openAfter, pkg, cveID)
			if got := tm(t, f, "first_seen"); !got.Equal(T0) {
				t.Fatalf("%s first_seen after real inventory = %v, want original %v (must not reset)", pkg, got, T0)
			}
			if got := tm(t, f, "due"); !got.Equal(T0.Add(urgentDue)) {
				t.Fatalf("%s due after real inventory = %v, want original %v (must stay overdue)", pkg, got, T0.Add(urgentDue))
			}
		}
		if got := num(t, todayCounts(t, admin), "past_due"); got < float64(len(kernelPkgs)) {
			t.Fatalf("GET /today past_due = %.0f, want >= %d", got, len(kernelPkgs))
		}
		time.Sleep(250 * time.Millisecond)
		if got := mentions(e.rec.ofKind("new_urgent"), cveID); got != urgentBefore {
			t.Fatalf("new_urgent notifications for %s grew from %d to %d after done + real inventory", cveID, urgentBefore, got)
		}
		if got := mentions(e.rec.ofKind("past_due"), cveID); got != pastDueBefore {
			t.Fatalf("past_due notifications for %s grew from %d to %d after done + real inventory", cveID, pastDueBefore, got)
		}
	})

	t.Run("deb side-by-side linux-image-* adds new version instead of overwriting and preserves finding state", func(t *testing.T) {
		const (
			cveID  = "CVE-2026-99102"
			pkg    = "linux-image-6.1.0-20-amd64"
			oldVer = "6.1.85-1"
			newVer = "6.1.90-1"
		)
		extraDeb := map[string]string{
			"DEBIAN-" + cveID + ".json": makeDebianOSV("DEBIAN-"+cveID, cveID, "linux", "0", newVer),
		}
		e := newReview3Env(t, extraDeb, nil, []string{cveID})
		admin := e.admin()
		setTargets(t, admin, map[string]any{
			"kind": "webhook",
			"url":  "https://hooks.example.test/services/" + secret(t),
			"lang": "en",
		})
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x3102)
		cfg1 := e.enroll(admin, "web")
		offers := []agent.Offer{{Repo: 0, Name: pkg, Versions: []string{newVer}, Source: "linux", SourceVersion: newVer}}
		p1 := customDebianPayload(m1, "deb-kernel.example.test",
			[]agent.Package{{Name: pkg, Version: oldVer, Arch: "amd64", Source: "linux", SourceVersion: oldVer, Manager: "dpkg"}},
			offers)
		p1.AutoUpdates = []string{}
		if err := e.trySend(cfg1, p1); err != nil {
			t.Fatalf("send initial deb kernel inventory: %v", err)
		}
		h1 := admin.hostIDByMachine(m1)
		eventually(t, "initial linux-image new_urgent", func() bool {
			return mentions(e.rec.ofKind("new_urgent"), cveID) == 1
		})

		overdueAt := T0.Add(48 * time.Hour)
		e.clock.Set(overdueAt)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "linux"), "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh := e.fakeHost(t, cfg1, m1, "deb-kernel.example.test")
		fh.id = h1
		fh.poll(t)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}

		// Immediately after done: linux-image-* must add newVer alongside oldVer.
		vers := installedPackageVersions(t, admin, h1)
		wantBoth := []string{oldVer, newVer}
		if !slices.Equal(vers[pkg], wantBoth) {
			t.Fatalf("recorded %s versions after done = %v, want side-by-side %v", pkg, vers[pkg], wantBoth)
		}

		// Real inventory arrives with both installed -> first_seen, due, urgent state unchanged.
		e.clock.Set(overdueAt.Add(time.Minute))
		p2 := customDebianPayload(m1, "deb-kernel.example.test",
			[]agent.Package{
				{Name: pkg, Version: oldVer, Arch: "amd64", Source: "linux", SourceVersion: oldVer, Manager: "dpkg"},
				{Name: pkg, Version: newVer, Arch: "amd64", Source: "linux", SourceVersion: newVer, Manager: "dpkg"},
			},
			offers)
		p2.AutoUpdates = []string{}
		if err := e.trySend(cfg1, p2); err != nil {
			t.Fatalf("send post-done deb kernel inventory: %v", err)
		}
		f := findingByPkgCVE(t, admin.findings("host="+h1+"&status=open"), pkg, cveID)
		if got := tm(t, f, "first_seen"); !got.Equal(T0) {
			t.Fatalf("%s first_seen = %v, want %v", pkg, got, T0)
		}
		if got := tm(t, f, "due"); !got.Equal(T0.Add(urgentDue)) {
			t.Fatalf("%s due = %v, want %v", pkg, got, T0.Add(urgentDue))
		}
		time.Sleep(250 * time.Millisecond)
		if got := mentions(e.rec.ofKind("new_urgent"), cveID); got != 1 {
			t.Fatalf("new_urgent count for %s = %d, want 1", cveID, got)
		}
	})

	t.Run("non-kernel recorded version after done never resets first_seen, due or urgent notification state", func(t *testing.T) {
		const (
			cveID = "CVE-2026-99103"
		)
		extraDeb := map[string]string{
			"DEBIAN-" + cveID + ".json": makeDebianOSV("DEBIAN-"+cveID, cveID, "demo", "0", "2.0-1"),
		}
		e := newReview3Env(t, extraDeb, nil, []string{cveID})
		admin := e.admin()
		setTargets(t, admin, map[string]any{
			"kind": "webhook",
			"url":  "https://hooks.example.test/services/" + secret(t),
			"lang": "en",
		})
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x3103)
		cfg1 := e.enroll(admin, "web")
		offers := []agent.Offer{{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"}}
		pOld := customDebianPayload(m1, "deb-demo.example.test",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			offers)
		pOld.AutoUpdates = []string{}
		if err := e.trySend(cfg1, pOld); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		eventually(t, "initial demo new_urgent", func() bool {
			return mentions(e.rec.ofKind("new_urgent"), cveID) == 1
		})

		overdueAt := T0.Add(48 * time.Hour)
		e.clock.Set(overdueAt)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "demo"), "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh := e.fakeHost(t, cfg1, m1, "deb-demo.example.test")
		fh.id = h1
		fh.poll(t)
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}

		// Regular package replaces its recorded version with 2.0-1.
		if got := installedPackageVersions(t, admin, h1)["demo"]; !slices.Equal(got, []string{"2.0-1"}) {
			t.Fatalf("recorded demo versions after done = %v, want [2.0-1]", got)
		}

		// If the subsequent real inventory still reports 1.0-1, first_seen, due,
		// and urgent notification state must still be untouched by the provisional done record.
		e.clock.Set(overdueAt.Add(time.Minute))
		if err := e.trySend(cfg1, pOld); err != nil {
			t.Fatal(err)
		}
		f := findingByPkgCVE(t, admin.findings("host="+h1+"&status=open"), "demo", cveID)
		if got := tm(t, f, "first_seen"); !got.Equal(T0) {
			t.Fatalf("demo first_seen after real inventory = %v, want original %v", got, T0)
		}
		if got := tm(t, f, "due"); !got.Equal(T0.Add(urgentDue)) {
			t.Fatalf("demo due after real inventory = %v, want original %v", got, T0.Add(urgentDue))
		}
		time.Sleep(250 * time.Millisecond)
		if got := mentions(e.rec.ofKind("new_urgent"), cveID); got != 1 {
			t.Fatalf("new_urgent count for %s = %d, want 1", cveID, got)
		}
	})
}

// Defect 2 (review-input/m3b-review3-findings.md):
// auto_updates unknown (old agent omitting the field, explicit null, or
// detection failure) must be stored and shown as unknown, never as empty,
// and plans containing such a host must note it (fail-closed).
func TestM3bReview3_02_AutoUpdatesUnknownNeverShownAsEmpty(t *testing.T) {
	t.Run("old agent omitting auto_updates is stored and shown as unknown with plan note", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		mOld := fmt.Sprintf("%032x", 0x3201)
		cfgOld := e.enroll(admin, "web")
		m := payloadMap(t, fix, mOld, "old-agent.example.test")
		m["patch"] = map[string]any{"allow_patch": true, "stateful": false, "engine": "apt"}
		delete(m, "auto_updates") // agent from before auto_updates support

		if r := e.withToken(cfgOld.Token).rawInventory(m); r.status != http.StatusOK {
			t.Fatalf("old agent inventory: %s, want 200", r)
		}
		hOld := admin.hostIDByMachine(mOld)

		// GET /hosts/{id} and GET /hosts must show ["unknown"], never [].
		if got := strs(admin.getMap("/hosts/" + hOld)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want [unknown]", hOld, got)
		}
		foundInList := false
		for _, h := range admin.hosts() {
			if str(h, "id") == hOld {
				foundInList = true
				if got := strs(h["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
					t.Fatalf("GET /hosts entry auto_updates = %v, want [unknown]", got)
				}
			}
		}
		if !foundInList {
			t.Fatalf("host %s missing from GET /hosts", hOld)
		}

		// Plan must show ["unknown"] on the host row and include plan.note.autoUpdates.
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		plan := admin.getMap("/plans/" + pid)
		if got := strs(hostEntry(t, plan, hOld)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("plan host auto_updates = %v, want [unknown]", got)
		}
		if notes := strs(plan["notes"]); !slices.Contains(notes, "plan.note.autoUpdates") {
			t.Fatalf("plan notes = %v, want plan.note.autoUpdates for host with unknown auto_updates", notes)
		}
	})

	t.Run("null auto_updates is stored and shown as unknown with plan note", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		mNull := fmt.Sprintf("%032x", 0x3202)
		cfgNull := e.enroll(admin, "web")
		m := payloadMap(t, fix, mNull, "null-auto.example.test")
		m["patch"] = map[string]any{"allow_patch": true, "stateful": false, "engine": "apt"}
		m["auto_updates"] = nil

		if r := e.withToken(cfgNull.Token).rawInventory(m); r.status != http.StatusOK {
			t.Fatalf("null auto_updates inventory: %s, want 200", r)
		}
		hNull := admin.hostIDByMachine(mNull)
		if got := strs(admin.getMap("/hosts/" + hNull)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want [unknown]", hNull, got)
		}
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		if notes := strs(admin.getMap("/plans/" + pid)["notes"]); !slices.Contains(notes, "plan.note.autoUpdates") {
			t.Fatalf("plan notes = %v, want plan.note.autoUpdates", notes)
		}
	})

	t.Run("detection failure is stored and shown as unknown, distinct from explicit empty []", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		mFail := fmt.Sprintf("%032x", 0x3203)
		mClean := fmt.Sprintf("%032x", 0x3204)
		cfgFail := e.enroll(admin, "failgrp")
		cfgClean := e.enroll(admin, "cleangrp")

		pFail := toPayload(t, payloadMap(t, fix, mFail, "detect-fail.example.test"))
		pFail.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"}
		pFail.AutoUpdates = agent.DetectAutoUpdates(
			filepath.Join(t.TempDir(), "missing-root"),
			inventory.OS{ID: "debian", VersionID: "12"},
			nil,
		)
		if err := e.trySend(cfgFail, pFail); err != nil {
			t.Fatalf("send detection-failure inventory: %v", err)
		}

		pClean := toPayload(t, payloadMap(t, fix, mClean, "clean.example.test"))
		pClean.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"}
		pClean.AutoUpdates = []string{}
		if err := e.trySend(cfgClean, pClean); err != nil {
			t.Fatalf("send explicit empty inventory: %v", err)
		}

		hFail := admin.hostIDByMachine(mFail)
		hClean := admin.hostIDByMachine(mClean)
		if got := strs(admin.getMap("/hosts/" + hFail)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("detection failure host auto_updates = %v, want [unknown]", got)
		}
		if got := strs(admin.getMap("/hosts/" + hClean)["auto_updates"]); len(got) != 0 {
			t.Fatalf("explicit empty host auto_updates = %v, want []", got)
		}

		failPlanID := str(findPlanByPackage(t, admin.getItems("/plans"), "failgrp", "glibc"), "id")
		if notes := strs(admin.getMap("/plans/" + failPlanID)["notes"]); !slices.Contains(notes, "plan.note.autoUpdates") {
			t.Fatalf("detection-failure plan notes = %v, want plan.note.autoUpdates", notes)
		}
		cleanPlanID := str(findPlanByPackage(t, admin.getItems("/plans"), "cleangrp", "glibc"), "id")
		if notes := strs(admin.getMap("/plans/" + cleanPlanID)["notes"]); len(notes) != 0 {
			t.Fatalf("clean plan notes = %v, want empty", notes)
		}
	})
}

// Defect 3 (review-input/m3b-review3-findings.md):
// Unknown auto-updater names (such as "dnf5-automatic.timer") must not reject
// the inventory with 400; the inventory is accepted, findings are updated, and
// unknown names are kept as "unknown" entries.
func TestM3bReview3_03_UnknownAutoUpdaterNamesAcceptedAsUnknown(t *testing.T) {
	t.Run("dnf5-automatic.timer inventory is accepted and stored as unknown", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x3301)
		cfg1 := e.enroll(admin, "web")
		m := payloadMap(t, fix, m1, "dnf5-host.example.test")
		m["patch"] = map[string]any{"allow_patch": true, "stateful": false, "engine": "apt"}
		m["auto_updates"] = []string{"dnf5-automatic.timer"}

		if r := e.withToken(cfg1.Token).rawInventory(m); r.status != http.StatusOK {
			t.Fatalf("inventory with unknown updater name: %s, want 200", r)
		}
		h1 := admin.hostIDByMachine(m1)

		// Findings must have been matched and stored (not rejected).
		if fs := admin.findings("host=" + h1 + "&status=open"); len(fs) != len(debian12Want) {
			t.Fatalf("open findings = %d, want %d", len(fs), len(debian12Want))
		}
		// Unknown updater name must be kept as "unknown", never dropped to empty.
		if got := strs(admin.getMap("/hosts/" + h1)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want [unknown]", h1, got)
		}
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		plan := admin.getMap("/plans/" + pid)
		if got := strs(hostEntry(t, plan, h1)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("plan host auto_updates = %v, want [unknown]", got)
		}
		if notes := strs(plan["notes"]); !slices.Contains(notes, "plan.note.autoUpdates") {
			t.Fatalf("plan notes = %v, want plan.note.autoUpdates", notes)
		}
	})

	t.Run("mixed known and unknown updater names keep known names plus unknown", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)

		m1 := fmt.Sprintf("%032x", 0x3302)
		cfg1 := e.enroll(admin, "web")
		m := payloadMap(t, fix, m1, "mixed-auto.example.test")
		m["patch"] = map[string]any{"allow_patch": true, "stateful": false, "engine": "apt"}
		m["auto_updates"] = []string{"unattended-upgrades", "dnf5-automatic.timer", "custom-updater.service"}

		if r := e.withToken(cfg1.Token).rawInventory(m); r.status != http.StatusOK {
			t.Fatalf("mixed auto_updates inventory: %s, want 200", r)
		}
		h1 := admin.hostIDByMachine(m1)
		want := []string{"unattended-upgrades", "unknown"}
		if got := strs(admin.getMap("/hosts/" + h1)["auto_updates"]); !slices.Equal(got, want) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want %v", h1, got, want)
		}
	})

	t.Run("explicit unknown entry is accepted", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)

		m1 := fmt.Sprintf("%032x", 0x3303)
		cfg1 := e.enroll(admin, "web")
		m := payloadMap(t, fix, m1, "explicit-unknown.example.test")
		m["patch"] = map[string]any{"allow_patch": true, "stateful": false, "engine": "apt"}
		m["auto_updates"] = []string{"unknown"}

		if r := e.withToken(cfg1.Token).rawInventory(m); r.status != http.StatusOK {
			t.Fatalf("explicit unknown inventory: %s, want 200", r)
		}
		h1 := admin.hostIDByMachine(m1)
		if got := strs(admin.getMap("/hosts/" + h1)["auto_updates"]); !slices.Equal(got, []string{"unknown"}) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want [unknown]", h1, got)
		}
	})
}

// Note (review-input/m3b-review3-findings.md):
// A stopped plan must not permanently block a new plan for the same package
// (and same target_version) once an officer has stopped it and released the
// holds; the next re-match must create a new plan.
func TestM3bReview3_04_StoppedPlanDoesNotBlockNewPlanAfterHoldRelease(t *testing.T) {
	t.Run("halted plan stopped and hold released creates new plan on next rematch", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		p1 := findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc")
		pid1 := str(p1, "id")
		r.admin.want("POST", "/plans/"+pid1+"/approve", nil, http.StatusOK)

		// Canary rolls back -> plan halts, hold recorded on h0 for glibc, h1 still pending.
		r.hosts[0].eng.state = patch.StateRolledBack
		r.hosts[0].poll(t)
		if st := str(r.plan(t, pid1), "state"); st != "halted" {
			t.Fatalf("plan 1 state = %s, want halted", st)
		}
		holds := r.admin.getItems("/holds")
		if len(holds) != 1 || str(holds[0], "host_id") != r.hosts[0].id || str(holds[0], "package") != "glibc" {
			t.Fatalf("holds = %v, want 1 hold for h0/glibc", holds)
		}

		// Officer stops the halted plan and releases the hold.
		r.admin.want("POST", "/plans/"+pid1+"/stop", map[string]any{"reason": "root cause fixed"}, http.StatusOK)
		if st := str(r.plan(t, pid1), "state"); st != "stopped" {
			t.Fatalf("plan 1 state after stop = %s, want stopped", st)
		}
		r.admin.want("DELETE", "/holds/"+str(holds[0], "id"), nil, http.StatusNoContent)
		if got := r.admin.getItems("/holds"); len(got) != 0 {
			t.Fatalf("holds after delete = %v, want empty", got)
		}

		// Next re-match must create a brand-new plan for the same package and target_version.
		r.e.clock.Set(T0.Add(5 * time.Minute))
		if err := r.e.srv.RematchAll(context.Background()); err != nil {
			t.Fatalf("RematchAll: %v", err)
		}

		var pid2 string
		for _, pl := range r.admin.getItems("/plans?group=web") {
			if str(pl, "package") == "glibc" && str(pl, "id") != pid1 {
				st := str(pl, "state")
				if st == "needs-approval" || st == "approved" || st == "running" {
					pid2 = str(pl, "id")
					break
				}
			}
		}
		if pid2 == "" {
			t.Fatalf("no new plan created for glibc after stop + hold release + rematch; plans = %v", r.admin.getItems("/plans?group=web"))
		}

		p2 := r.plan(t, pid2)
		if got := strings.Join(idList(p2["hosts"]), ","); got != strings.Join(idList([]any{r.hosts[0].id, r.hosts[1].id}), ",") {
			t.Fatalf("new plan %s hosts = %s, want both %s and %s", pid2, got, r.hosts[0].id, r.hosts[1].id)
		}

		// Approving and running the new plan completes both hosts cleanly.
		if str(p2, "state") == "needs-approval" {
			r.admin.want("POST", "/plans/"+pid2+"/approve", nil, http.StatusOK)
		}
		r.hosts[0].eng.state = patch.StateDone
		for _, h := range r.hosts {
			h.poll(t)
		}
		if st := str(r.plan(t, pid2), "state"); st != "done" {
			t.Fatalf("new plan %s final state = %s, want done", pid2, st)
		}
	})

	t.Run("halted auto plan stopped and hold released creates new plan on next rematch", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		p1 := findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc")
		pid1 := str(p1, "id")

		r.hosts[0].eng.state = patch.StateRolledBack
		r.hosts[0].poll(t)
		if st := str(r.plan(t, pid1), "state"); st != "halted" {
			t.Fatalf("auto plan 1 state = %s, want halted", st)
		}
		holds := r.admin.getItems("/holds")
		if len(holds) != 1 {
			t.Fatalf("holds = %v, want 1", holds)
		}

		r.admin.want("POST", "/plans/"+pid1+"/stop", map[string]any{"reason": "retrying after fix"}, http.StatusOK)
		r.admin.want("DELETE", "/holds/"+str(holds[0], "id"), nil, http.StatusNoContent)

		r.e.clock.Set(T0.Add(5 * time.Minute))
		if err := r.e.srv.RematchAll(context.Background()); err != nil {
			t.Fatalf("RematchAll: %v", err)
		}

		var pid2 string
		for _, pl := range r.admin.getItems("/plans?group=web") {
			if str(pl, "package") == "glibc" && str(pl, "id") != pid1 {
				st := str(pl, "state")
				if st == "needs-approval" || st == "approved" || st == "running" {
					pid2 = str(pl, "id")
					break
				}
			}
		}
		if pid2 == "" {
			t.Fatalf("no new plan created for auto glibc after stop + hold release + rematch; plans = %v", r.admin.getItems("/plans?group=web"))
		}
		if st := str(r.plan(t, pid2), "state"); st == "needs-approval" {
			r.admin.want("POST", "/plans/"+pid2+"/approve", nil, http.StatusOK)
		}
		r.hosts[0].eng.state = patch.StateDone
		for _, h := range r.hosts {
			h.poll(t)
		}
		if st := str(r.plan(t, pid2), "state"); st != "done" {
			t.Fatalf("new plan %s final state = %s, want done", pid2, st)
		}
	})
}
