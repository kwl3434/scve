package server_test

// Regression tests for the real 3-host lab run findings
// (review-input/m3b-lab-findings.md) and every bullet of
// "Rules added after the real 3-host run" in review-input/m3-patch.md.
//
// Expected API / payload contract additions for auto_updates display:
//
//   - agent.Payload gains:
//       AutoUpdates []string `json:"auto_updates,omitempty"`
//   - GET /hosts and GET /hosts/{id} include:
//       "auto_updates": []string (sorted detected updaters, [] when none)
//   - GET /plans and GET /plans/{id} include:
//       * per visible host in plan.hosts[]: "auto_updates": []string
//       * on the plan object: "notes": []string (non-empty when at least one
//         visible host in the plan has auto_updates, [] otherwise; remediators
//         never see notes derived from another team's hosts)

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/server"
	"github.com/kwl3434/scve/internal/vulndb"
)

func buildLabVulnSrc(t *testing.T, extraDebian map[string]string, extraKEV []string, extraEPSS map[string]float64) string {
	t.Helper()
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
	if err := os.WriteFile(filepath.Join(srcDir, "kev.json"), kevWith(t, extraKEV...), 0o644); err != nil {
		t.Fatal(err)
	}

	var epssBuf bytes.Buffer
	epssBuf.Write(readFixture(t, "feeds", "epss.csv"))
	if epssBuf.Len() > 0 && epssBuf.Bytes()[epssBuf.Len()-1] != '\n' {
		epssBuf.WriteByte('\n')
	}
	for cve, score := range extraEPSS {
		fmt.Fprintf(&epssBuf, "%s,%.5f,0.95000\n", cve, score)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "epss.csv"), epssBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return srcDir
}

func newLabEnv(t *testing.T, extraDebian map[string]string, extraKEV []string, extraEPSS map[string]float64) *env {
	t.Helper()
	dataDir := t.TempDir()
	srcDir := buildLabVulnSrc(t, extraDebian, extraKEV, extraEPSS)
	if err := (vulndb.Store{Dir: filepath.Join(dataDir, "vulndb")}).Import(srcDir, testEcosystems); err != nil {
		t.Fatalf("import lab vulndb: %v", err)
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

func reimportLabVulnDB(t *testing.T, e *env, extraDebian map[string]string, extraKEV []string, extraEPSS map[string]float64) {
	t.Helper()
	srcDir := buildLabVulnSrc(t, extraDebian, extraKEV, extraEPSS)
	if err := (vulndb.Store{Dir: filepath.Join(e.dataDir, "vulndb")}).Import(srcDir, testEcosystems); err != nil {
		t.Fatalf("reimport lab vulndb: %v", err)
	}
	if err := e.srv.RematchAll(context.Background()); err != nil {
		t.Fatalf("RematchAll: %v", err)
	}
}

func installedVersions(t *testing.T, admin *apiClient, hostID string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, pk := range toItems(t, admin.getMap("/hosts/" + hostID)["packages"]) {
		out[str(pk, "name")] = str(pk, "version")
	}
	return out
}

// Finding 1 & bullet "One plan per package":
// The plan key is (group, ecosystem, package — source package when there is one).
// There is at most one unfinished plan per key. Each host in it has its own target
// computed from its reported offers and non-off open findings. Hosts whose findings
// for the package all have mode "off" are not in the plan.
func TestM3bLab_01_OnePlanPerPackageWithPerHostTargets(t *testing.T) {
	t.Run("many fixed versions on nginx create one plan instead of one per fixed version", func(t *testing.T) {
		fixedVers := []string{
			"1.24.0-2+deb12u1",
			"1.24.0-2+deb12u3",
			"1.24.0-2+deb12u7",
			"1.24.0-2+deb12u12",
			"1.24.0-2+deb12u18",
			"1.24.0-2+deb12u23",
		}
		extraOSV := map[string]string{}
		var extraKEV []string
		for i, fv := range fixedVers {
			cve := fmt.Sprintf("CVE-2026-8800%d", i+1)
			adv := "DEBIAN-" + cve
			extraOSV[adv+".json"] = makeDebianOSV(adv, cve, "nginx", "0", fv)
			extraKEV = append(extraKEV, cve)
		}

		e := newLabEnv(t, extraOSV, extraKEV, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		nginxPkgs := []agent.Package{
			{Name: "nginx", Version: "1.24.0-2+deb12u0", Arch: "amd64", Source: "nginx", SourceVersion: "1.24.0-2+deb12u0", Manager: "dpkg"},
			{Name: "nginx-common", Version: "1.24.0-2+deb12u0", Arch: "all", Source: "nginx", SourceVersion: "1.24.0-2+deb12u0", Manager: "dpkg"},
		}
		nginxOffers := []agent.Offer{
			{Repo: 0, Name: "nginx", Versions: []string{"1.24.0-2+deb12u23"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u23"},
			{Repo: 0, Name: "nginx-common", Versions: []string{"1.24.0-2+deb12u23"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u23"},
		}

		m1, m2 := fmt.Sprintf("%032x", 0x1a01), fmt.Sprintf("%032x", 0x1a02)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "ubuntu-a", nginxPkgs, nginxOffers)); err != nil {
			t.Fatalf("send ubuntu-a: %v", err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "ubuntu-b", nginxPkgs, nginxOffers)); err != nil {
			t.Fatalf("send ubuntu-b: %v", err)
		}
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 {
			t.Fatalf("plans = %d (%v), want exactly 1 plan for nginx (not 6)", len(plans), plans)
		}
		pid := str(plans[0], "id")
		if str(plans[0], "package") != "nginx" || str(plans[0], "ecosystem") != "Debian:12" {
			t.Fatalf("plan = %v, want Debian:12 nginx", plans[0])
		}

		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh1 := e.fakeHost(t, cfg1, m1, "ubuntu-a")
		fh1.id = h1
		fh2 := e.fakeHost(t, cfg2, m2, "ubuntu-b")
		fh2.id = h2

		for _, fh := range []*fakeHost{fh1, fh2} {
			items := e.withToken(fh.cfg.Token).getItems("/agent/jobs")
			if len(items) != 1 {
				t.Fatalf("%s jobs = %v, want 1", fh.name, items)
			}
			job := decodeSignedJob(t, items[0])
			got := map[string]string{}
			for _, tg := range job.Targets {
				got[tg.Name] = tg.Version
			}
			if len(got) != 2 || got["nginx"] != "1.24.0-2+deb12u23" || got["nginx-common"] != "1.24.0-2+deb12u23" {
				t.Fatalf("%s signed targets = %v, want both nginx and nginx-common at 1.24.0-2+deb12u23", fh.name, got)
			}
			fh.poll(t)
		}
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}
	})

	t.Run("per-host targets from each host's own offers and non-off findings in one plan", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88011.json": makeDebianOSV("DEBIAN-CVE-2026-88011", "CVE-2026-88011", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88012.json": makeDebianOSV("DEBIAN-CVE-2026-88012", "CVE-2026-88012", "demo", "0", "3.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88011"}, map[string]float64{"CVE-2026-88012": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "off", "normal": "off"},
		}, http.StatusOK)

		m1, m2 := fmt.Sprintf("%032x", 0x1a11), fmt.Sprintf("%032x", 0x1a12)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		// Host A offers 2.0-1 and 3.0-1; Host B offers 3.2-1 and 4.0-1 (lowest >= 3.0-1 is 3.2-1).
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-a",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			[]agent.Offer{
				{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
				{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
			})); err != nil {
			t.Fatalf("send web-a: %v", err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-b",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			[]agent.Offer{
				{Repo: 0, Name: "demo", Versions: []string{"4.0-1"}, Source: "demo", SourceVersion: "4.0-1"},
				{Repo: 0, Name: "demo", Versions: []string{"3.2-1"}, Source: "demo", SourceVersion: "3.2-1"},
			})); err != nil {
			t.Fatalf("send web-b: %v", err)
		}
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)

		// Exempt Host A from CVE-2026-88012 (3.0-1), so Host A's highest open fixed version is 2.0-1.
		admin.want("POST", "/exceptions", map[string]any{
			"host_id": jsonID(h1),
			"cve_id":  "CVE-2026-88012",
			"reason":  "accepted on host A",
			"until":   T0.Add(7 * day).Format(time.RFC3339),
		}, http.StatusCreated)

		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "approval", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 {
			t.Fatalf("plans = %d (%v), want 1 single demo plan for both hosts", len(plans), plans)
		}
		pid := str(plans[0], "id")
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		fh1 := e.fakeHost(t, cfg1, m1, "web-a")
		fh1.id = h1
		fh2 := e.fakeHost(t, cfg2, m2, "web-b")
		fh2.id = h2

		seen := map[string]string{}
		for step := 0; step < 6 && str(admin.getMap("/plans/"+pid), "state") != "done"; step++ {
			for _, fh := range []*fakeHost{fh1, fh2} {
				if items := e.withToken(fh.cfg.Token).getItems("/agent/jobs"); len(items) > 0 {
					job := decodeSignedJob(t, items[0])
					if len(job.Targets) != 1 || job.Targets[0].Name != "demo" {
						t.Fatalf("%s targets = %+v", fh.name, job.Targets)
					}
					seen[fh.id] = job.Targets[0].Version
					fh.poll(t)
				}
			}
		}
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}
		if seen[h1] != "2.0-1" || seen[h2] != "3.2-1" {
			t.Fatalf("per-host targets = %v, want h1=2.0-1 h2=3.2-1", seen)
		}
	})

	t.Run("mode off findings are excluded from plan membership and target calculation", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88021.json": makeDebianOSV("DEBIAN-CVE-2026-88021", "CVE-2026-88021", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88022.json": makeDebianOSV("DEBIAN-CVE-2026-88022", "CVE-2026-88022", "demo", "0", "3.0-1"),
		}
		// CVE-88021 is urgent (KEV); CVE-88022 is normal (no KEV, no EPSS).
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88021"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		m1, m2 := fmt.Sprintf("%032x", 0x1a21), fmt.Sprintf("%032x", 0x1a22)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		// H1 has both urgent (2.0-1) and normal (3.0-1).
		// H2 has ONLY normal (3.0-1).
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-a",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatalf("send web-a: %v", err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-b",
			[]agent.Package{{Name: "demo", Version: "2.0-1", Arch: "amd64", Source: "demo", SourceVersion: "2.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatalf("send web-b: %v", err)
		}
		h1 := admin.hostIDByMachine(m1)

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 {
			t.Fatalf("plans = %v, want 1", plans)
		}
		if got := idList(plans[0]["hosts"]); strings.Join(got, ",") != h1 {
			t.Fatalf("plan hosts = %v, want only H1 (%s); H2 has only mode=off findings", got, h1)
		}
		if jobs2 := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(jobs2) != 0 {
			t.Fatalf("H2 received jobs despite all findings being off: %v", jobs2)
		}
		jobs1 := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs1) != 1 {
			t.Fatalf("H1 jobs = %v, want 1", jobs1)
		}
		j1 := decodeSignedJob(t, jobs1[0])
		if len(j1.Targets) != 1 || j1.Targets[0].Version != "2.0-1" {
			t.Fatalf("H1 signed target = %+v, want 2.0-1 (normal 3.0-1 is mode=off and must not raise target)", j1.Targets)
		}
	})

	t.Run("distinct groups keep separate plans for the same package", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88031.json": makeDebianOSV("DEBIAN-CVE-2026-88031", "CVE-2026-88031", "demo", "0", "2.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88031"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		pkgs := []agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}}
		offers := []agent.Offer{{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"}}
		cfgA := e.enroll(admin, "g1")
		cfgB := e.enroll(admin, "g2")
		if err := e.trySend(cfgA, customDebianPayload(fmt.Sprintf("%032x", 0x1a31), "g1-01", pkgs, offers)); err != nil {
			t.Fatal(err)
		}
		if err := e.trySend(cfgB, customDebianPayload(fmt.Sprintf("%032x", 0x1a32), "g2-01", pkgs, offers)); err != nil {
			t.Fatal(err)
		}
		if len(admin.getItems("/plans?group=g1")) != 1 || len(admin.getItems("/plans?group=g2")) != 1 {
			t.Fatalf("expected 1 plan per group, got %v", admin.getItems("/plans"))
		}
	})
}

// Bullet "Plan priority":
// Plan priority is the highest priority among the included findings and decides
// auto/approval. If any host's own highest priority maps to a stricter mode than
// the plan's (approval while the plan is auto), the plan is needs-approval.
func TestM3bLab_02_PlanPriorityAndStricterHostMode(t *testing.T) {
	t.Run("host with only high (approval) forces urgent (auto) plan to needs-approval", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88101.json": makeDebianOSV("DEBIAN-CVE-2026-88101", "CVE-2026-88101", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88102.json": makeDebianOSV("DEBIAN-CVE-2026-88102", "CVE-2026-88102", "demo", "2.0-1", "3.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88101"}, map[string]float64{"CVE-2026-88102": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "off", "high": "off", "normal": "off"},
		}, http.StatusOK)

		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		m1, m2 := fmt.Sprintf("%032x", 0x1b01), fmt.Sprintf("%032x", 0x1b02)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		// H1 has only urgent (2.0-1); H2 has only high (3.0-1).
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-urgent",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-high",
			[]agent.Package{{Name: "demo", Version: "2.0-1", Arch: "amd64", Source: "demo", SourceVersion: "2.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)

		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "approval", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 {
			t.Fatalf("plans = %v, want 1", plans)
		}
		p := plans[0]
		pid := str(p, "id")
		if str(p, "priority") != "urgent" {
			t.Errorf("plan priority = %q, want urgent", str(p, "priority"))
		}
		if str(p, "state") != "needs-approval" {
			t.Fatalf("plan state = %q, want needs-approval (H2's highest priority is high -> approval)", str(p, "state"))
		}
		if len(e.withToken(cfg1.Token).getItems("/agent/jobs")) != 0 || len(e.withToken(cfg2.Token).getItems("/agent/jobs")) != 0 {
			t.Fatal("jobs were sent while plan requires approval")
		}

		// After human approval, both hosts run with their own targets.
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh1 := e.fakeHost(t, cfg1, m1, "web-urgent")
		fh1.id = h1
		fh2 := e.fakeHost(t, cfg2, m2, "web-high")
		fh2.id = h2
		seen := map[string]string{}
		for step := 0; step < 6 && str(admin.getMap("/plans/"+pid), "state") != "done"; step++ {
			for _, fh := range []*fakeHost{fh1, fh2} {
				if items := e.withToken(fh.cfg.Token).getItems("/agent/jobs"); len(items) > 0 {
					seen[fh.id] = decodeSignedJob(t, items[0]).Targets[0].Version
					fh.poll(t)
				}
			}
		}
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("final state = %s, want done", st)
		}
		if seen[h1] != "2.0-1" || seen[h2] != "3.0-1" {
			t.Fatalf("targets = %v, want h1=2.0-1 h2=3.0-1", seen)
		}
	})

	t.Run("host with both urgent and high stays auto under urgent=auto high=approval", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88111.json": makeDebianOSV("DEBIAN-CVE-2026-88111", "CVE-2026-88111", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88112.json": makeDebianOSV("DEBIAN-CVE-2026-88112", "CVE-2026-88112", "demo", "0", "3.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88111"}, map[string]float64{"CVE-2026-88112": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "approval", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x1b11)
		cfg1 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-both",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			[]agent.Offer{
				{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
				{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
			})); err != nil {
			t.Fatal(err)
		}

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 || str(plans[0], "priority") != "urgent" || str(plans[0], "state") != "running" {
			t.Fatalf("plan = %v, want urgent running (host's own highest priority is urgent -> auto)", plans)
		}
		jobs := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs) != 1 {
			t.Fatalf("jobs = %v, want 1", jobs)
		}
		if got := decodeSignedJob(t, jobs[0]).Targets[0].Version; got != "3.0-1" {
			t.Fatalf("target = %s, want 3.0-1 (highest fixed version among non-off findings)", got)
		}
	})

	t.Run("high-only host joining running auto plan demotes it to needs-approval", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88121.json": makeDebianOSV("DEBIAN-CVE-2026-88121", "CVE-2026-88121", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88122.json": makeDebianOSV("DEBIAN-CVE-2026-88122", "CVE-2026-88122", "demo", "2.0-1", "3.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88121"}, map[string]float64{"CVE-2026-88122": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "approval", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		m1, m2 := fmt.Sprintf("%032x", 0x1b21), fmt.Sprintf("%032x", 0x1b22)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "demo"), "id")
		job1 := str(hostEntry(t, admin.getMap("/plans/"+pid), h1), "job_id")
		ag1 := e.withToken(cfg1.Token)
		if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("H1 claim = %s, want running", st)
		}

		// H2 (only high finding -> approval) joins while H1 is running.
		e.clock.Set(T0.Add(time.Minute))
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-2",
			[]agent.Package{{Name: "demo", Version: "2.0-1", Arch: "amd64", Source: "demo", SourceVersion: "2.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		h2 := admin.hostIDByMachine(m2)

		// H1 finishes its running job; plan must require approval before sending to H2.
		ag1.want("POST", "/agent/jobs/"+job1+"/events", map[string]any{
			"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000100Z-00000002",
		}, http.StatusOK)

		p := admin.getMap("/plans/" + pid)
		if str(p, "state") != "needs-approval" {
			t.Fatalf("plan state after high-only host joined = %s, want needs-approval", str(p, "state"))
		}
		if st := hostStates(t, p); st[h1] != "done" || st[h2] != "pending" {
			t.Fatalf("host states = %v, want h1=done h2=pending", st)
		}
		if jobs2 := e.withToken(cfg2.Token).getItems("/agent/jobs"); len(jobs2) != 0 {
			t.Fatalf("H2 received job without approval: %v", jobs2)
		}
	})
}

// Bullet "New fixes for a planned package":
// While the plan has not sent any job, targets are recomputed on every re-match;
// once it has sent jobs, hosts not yet sent get the recomputed target and hosts
// already done are re-evaluated by their next inventory (a host still needing a
// newer target waits for the next plan after this one finishes).
func TestM3bLab_03_RecomputedTargetsBeforeAndAfterFirstSend(t *testing.T) {
	t.Run("recomputed before first send on new advisory", func(t *testing.T) {
		extra1 := map[string]string{
			"DEBIAN-CVE-2026-88201.json": makeDebianOSV("DEBIAN-CVE-2026-88201", "CVE-2026-88201", "demo", "0", "2.0-1"),
		}
		e := newLabEnv(t, extra1, []string{"CVE-2026-88201"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		pkgs := []agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}}
		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		m1, m2 := fmt.Sprintf("%032x", 0x1c01), fmt.Sprintf("%032x", 0x1c02)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1", pkgs, offers)); err != nil {
			t.Fatal(err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-2", pkgs, offers)); err != nil {
			t.Fatal(err)
		}

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "demo"), "id")
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "needs-approval" {
			t.Fatalf("initial state = %s, want needs-approval", st)
		}

		// New urgent fix (3.0-1) arrives before anything is sent -> same plan recomputes targets.
		extra2 := map[string]string{
			"DEBIAN-CVE-2026-88201.json": makeDebianOSV("DEBIAN-CVE-2026-88201", "CVE-2026-88201", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88202.json": makeDebianOSV("DEBIAN-CVE-2026-88202", "CVE-2026-88202", "demo", "0", "3.0-1"),
		}
		reimportLabVulnDB(t, e, extra2, []string{"CVE-2026-88201", "CVE-2026-88202"}, nil)

		plans := admin.getItems("/plans?group=web")
		if len(plans) != 1 || str(plans[0], "id") != pid {
			t.Fatalf("plans after rematch = %v, want single existing plan id=%s", plans, pid)
		}

		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		fh1 := e.fakeHost(t, cfg1, m1, "web-1")
		fh1.id = admin.hostIDByMachine(m1)
		fh2 := e.fakeHost(t, cfg2, m2, "web-2")
		fh2.id = admin.hostIDByMachine(m2)

		for _, fh := range []*fakeHost{fh1, fh2} {
			items := e.withToken(fh.cfg.Token).getItems("/agent/jobs")
			if len(items) != 1 {
				t.Fatalf("%s jobs = %v, want 1", fh.name, items)
			}
			if v := decodeSignedJob(t, items[0]).Targets[0].Version; v != "3.0-1" {
				t.Fatalf("%s target = %s, want recomputed 3.0-1", fh.name, v)
			}
			fh.poll(t)
		}
		if st := str(admin.getMap("/plans/"+pid), "state"); st != "done" {
			t.Fatalf("plan state = %s, want done", st)
		}
	})

	t.Run("recomputed before first send when host offers change", func(t *testing.T) {
		extra := map[string]string{
			"DEBIAN-CVE-2026-88211.json": makeDebianOSV("DEBIAN-CVE-2026-88211", "CVE-2026-88211", "demo", "0", "2.0-1"),
		}
		e := newLabEnv(t, extra, []string{"CVE-2026-88211"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x1c11)
		cfg1 := e.enroll(admin, "web")
		pkgs := []agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}}
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1", pkgs, []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.5-1"}, Source: "demo", SourceVersion: "2.5-1"},
		})); err != nil {
			t.Fatal(err)
		}
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "demo"), "id")

		// Before send, a lower fixing version 2.1-1 becomes available in offers.
		e.clock.Set(T0.Add(time.Minute))
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1", pkgs, []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.1-1"}, Source: "demo", SourceVersion: "2.1-1"},
			{Repo: 0, Name: "demo", Versions: []string{"2.5-1"}, Source: "demo", SourceVersion: "2.5-1"},
		})); err != nil {
			t.Fatal(err)
		}
		if plans := admin.getItems("/plans?group=web"); len(plans) != 1 || str(plans[0], "id") != pid {
			t.Fatalf("plans after updated offers = %v, want single plan %s", plans, pid)
		}

		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		items := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(items) != 1 {
			t.Fatalf("jobs = %v, want 1", items)
		}
		if v := decodeSignedJob(t, items[0]).Targets[0].Version; v != "2.1-1" {
			t.Fatalf("signed target = %s, want recomputed 2.1-1", v)
		}
	})

	t.Run("after first send unsent hosts get recomputed target and done hosts wait for next plan", func(t *testing.T) {
		extra1 := map[string]string{
			"DEBIAN-CVE-2026-88221.json": makeDebianOSV("DEBIAN-CVE-2026-88221", "CVE-2026-88221", "demo", "0", "2.0-1"),
		}
		e := newLabEnv(t, extra1, []string{"CVE-2026-88221"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
			"groups": map[string]any{
				"web": map[string]any{"canary_hosts": []any{"web-1"}},
			},
		}, http.StatusOK)

		pkgs1 := []agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}}
		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		m1, m2 := fmt.Sprintf("%032x", 0x1c21), fmt.Sprintf("%032x", 0x1c22)
		cfg1 := e.enroll(admin, "web")
		cfg2 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1", pkgs1, offers)); err != nil {
			t.Fatal(err)
		}
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-2", pkgs1, offers)); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		h2 := admin.hostIDByMachine(m2)
		pid1 := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "demo"), "id")

		admin.want("POST", "/plans/"+pid1+"/approve", nil, http.StatusOK)
		ag1 := e.withToken(cfg1.Token)
		items1 := ag1.getItems("/agent/jobs")
		if len(items1) != 1 || decodeSignedJob(t, items1[0]).Targets[0].Version != "2.0-1" {
			t.Fatalf("H1 initial job = %v, want 2.0-1", items1)
		}
		job1 := str(items1[0], "id")
		if st := str(asMap(t, ag1.want("GET", "/agent/jobs/"+job1, nil, http.StatusOK).body), "state"); st != "running" {
			t.Fatalf("H1 claim = %s, want running", st)
		}

		// While H1 is running, a newer fix 3.0-1 arrives.
		extra2 := map[string]string{
			"DEBIAN-CVE-2026-88221.json": makeDebianOSV("DEBIAN-CVE-2026-88221", "CVE-2026-88221", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88222.json": makeDebianOSV("DEBIAN-CVE-2026-88222", "CVE-2026-88222", "demo", "0", "3.0-1"),
		}
		reimportLabVulnDB(t, e, extra2, []string{"CVE-2026-88221", "CVE-2026-88222"}, nil)

		// H1 finishes 2.0-1. Still one active plan: H1 stays done, unsent H2 gets 3.0-1!
		e.clock.Set(T0.Add(time.Minute))
		ag1.want("POST", "/agent/jobs/"+job1+"/events", map[string]any{
			"events": []any{map[string]any{"time": e.clock.Now().Format(time.RFC3339), "step": "done", "status": "passed"}},
			"state":  "done",
			"tx":     "20261218T000100Z-00000003",
		}, http.StatusOK)

		if plans := admin.getItems("/plans?group=web"); len(plans) != 1 {
			t.Fatalf("plans while plan 1 still running = %v, want 1", plans)
		}
		if got := ag1.getItems("/agent/jobs"); len(got) != 0 {
			t.Fatalf("done host H1 received another job in plan 1: %v", got)
		}

		items2 := e.withToken(cfg2.Token).getItems("/agent/jobs")
		if len(items2) != 1 {
			t.Fatalf("H2 jobs = %v, want 1", items2)
		}
		if v := decodeSignedJob(t, items2[0]).Targets[0].Version; v != "3.0-1" {
			t.Fatalf("H2 target = %s, want recomputed 3.0-1", v)
		}
		fh2 := e.fakeHost(t, cfg2, m2, "web-2")
		fh2.id = h2
		fh2.poll(t)
		if st := str(admin.getMap("/plans/"+pid1), "state"); st != "done" {
			t.Fatalf("plan 1 state = %s, want done", st)
		}

		// Next inventory: H1 is at 2.0-1 (needs 3.0-1), H2 is at 3.0-1 (clean).
		// Now a new plan is created containing only H1 for 3.0-1.
		e.clock.Set(T0.Add(2 * time.Minute))
		if err := e.trySend(cfg2, customDebianPayload(m2, "web-2",
			[]agent.Package{{Name: "demo", Version: "3.0-1", Arch: "amd64", Source: "demo", SourceVersion: "3.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		if err := e.trySend(cfg1, customDebianPayload(m1, "web-1",
			[]agent.Package{{Name: "demo", Version: "2.0-1", Arch: "amd64", Source: "demo", SourceVersion: "2.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}

		openPlans := admin.getItems("/plans?group=web&state=needs-approval")
		if len(openPlans) != 1 {
			t.Fatalf("new plans after plan 1 done = %v, want 1 needs-approval plan for H1", openPlans)
		}
		pid2 := str(openPlans[0], "id")
		if pid2 == pid1 {
			t.Fatalf("expected a new plan id distinct from %s", pid1)
		}
		if got := idList(openPlans[0]["hosts"]); strings.Join(got, ",") != h1 {
			t.Fatalf("new plan hosts = %v, want only H1 (%s)", got, h1)
		}
		admin.want("POST", "/plans/"+pid2+"/approve", nil, http.StatusOK)
		items1b := ag1.getItems("/agent/jobs")
		if len(items1b) != 1 || decodeSignedJob(t, items1b[0]).Targets[0].Version != "3.0-1" {
			t.Fatalf("H1 job in plan 2 = %v, want demo=3.0-1", items1b)
		}
	})
}

// Finding 2 & bullet "Rings are re-split":
// Rings are re-split whenever hosts join or leave a plan that has not sent any
// job yet (canary hosts first, then the ring percentages). After the first job,
// joining hosts go to the last ring that has not started.
func TestM3bLab_04_RingsResplitWhileNothingSent(t *testing.T) {
	t.Run("second host joining 4s later before any send is placed in ring 1", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{10, 50, 100},
			"soak":        "1m",
			"groups": map[string]any{
				"web": map[string]any{"canary_hosts": []any{"ubuntu-a"}},
			},
		}, http.StatusOK)

		mA, mB := fmt.Sprintf("%032x", 0x1d01), fmt.Sprintf("%032x", 0x1d02)
		cfgA := e.enroll(admin, "web")
		cfgB := e.enroll(admin, "web")

		e.patchInventory(cfgA, fix, mA, "ubuntu-a", true, false)
		hA := admin.hostIDByMachine(mA)
		p := findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc")
		pid := str(p, "id")
		if got := ringsOf(p); got != hA {
			t.Fatalf("initial rings = %s, want %s", got, hA)
		}

		// 4 seconds later, before anything was sent, ubuntu-b joins.
		e.clock.Set(T0.Add(4 * time.Second))
		e.patchInventory(cfgB, fix, mB, "ubuntu-b", true, false)
		hB := admin.hostIDByMachine(mB)

		p = admin.getMap("/plans/" + pid)
		want := hA + "|" + hB
		if got := ringsOf(p); got != want {
			t.Fatalf("rings after ubuntu-b joined before send = %s, want %s (canary ring 0, ubuntu-b ring 1)", got, want)
		}
	})

	t.Run("canary arriving second before any send moves to ring 0", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{10, 50, 100},
			"soak":        "1m",
			"groups": map[string]any{
				"web": map[string]any{"canary_hosts": []any{"ubuntu-a"}},
			},
		}, http.StatusOK)

		mA, mB := fmt.Sprintf("%032x", 0x1d11), fmt.Sprintf("%032x", 0x1d12)
		cfgA := e.enroll(admin, "web")
		cfgB := e.enroll(admin, "web")

		// Non-canary ubuntu-b arrives first.
		e.patchInventory(cfgB, fix, mB, "ubuntu-b", true, false)
		hB := admin.hostIDByMachine(mB)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")

		// 4 seconds later, canary ubuntu-a joins before anything was sent.
		e.clock.Set(T0.Add(4 * time.Second))
		e.patchInventory(cfgA, fix, mA, "ubuntu-a", true, false)
		hA := admin.hostIDByMachine(mA)

		want := hA + "|" + hB
		if got := ringsOf(admin.getMap("/plans/" + pid)); got != want {
			t.Fatalf("rings after canary joined second = %s, want %s (canary must move to ring 0)", got, want)
		}
	})

	t.Run("host leaving before any send re-splits rings without empty ring 0", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{10, 50, 100},
			"soak":        "1m",
			"groups": map[string]any{
				"web": map[string]any{"canary_hosts": []any{"ubuntu-a"}},
			},
		}, http.StatusOK)

		mA, mB, mC := fmt.Sprintf("%032x", 0x1d21), fmt.Sprintf("%032x", 0x1d22), fmt.Sprintf("%032x", 0x1d23)
		cfgA := e.enroll(admin, "web")
		cfgB := e.enroll(admin, "web")
		cfgC := e.enroll(admin, "web")
		e.patchInventory(cfgA, fix, mA, "ubuntu-a", true, false)
		e.patchInventory(cfgB, fix, mB, "ubuntu-b", true, false)
		e.patchInventory(cfgC, fix, mC, "ubuntu-c", true, false)
		hA := admin.hostIDByMachine(mA)
		hB := admin.hostIDByMachine(mB)
		hC := admin.hostIDByMachine(mC)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")

		if got := ringsOf(admin.getMap("/plans/" + pid)); got != hA+"|"+hB+"|"+hC {
			t.Fatalf("initial 3-host rings = %s, want %s|%s|%s", got, hA, hB, hC)
		}

		// Canary ubuntu-a leaves group web before anything is sent.
		admin.want("PATCH", "/hosts/"+hA, map[string]any{"group": "other"}, http.StatusOK)

		p := admin.getMap("/plans/" + pid)
		// Remaining active hosts hB and hC must be re-split into ring 0 and ring 1.
		if gotB, gotC := str(hostEntry(t, p, hB), "ring"), str(hostEntry(t, p, hC), "ring"); gotB != "0" || gotC != "1" {
			t.Fatalf("rings after ubuntu-a left = hB:%s hC:%s (rings=%s), want hB:0 hC:1", gotB, gotC, ringsOf(p))
		}
	})

	t.Run("after first job is sent joining host goes to last unstarted ring without re-split", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
			"groups": map[string]any{
				"web": map[string]any{"canary_hosts": []any{"ubuntu-c"}},
			},
		}, http.StatusOK)

		mA, mB, mC := fmt.Sprintf("%032x", 0x1d31), fmt.Sprintf("%032x", 0x1d32), fmt.Sprintf("%032x", 0x1d33)
		cfgA := e.enroll(admin, "web")
		cfgB := e.enroll(admin, "web")
		cfgC := e.enroll(admin, "web")
		e.patchInventory(cfgA, fix, mA, "ubuntu-a", true, false)
		e.patchInventory(cfgB, fix, mB, "ubuntu-b", true, false)
		hA := admin.hostIDByMachine(mA)
		hB := admin.hostIDByMachine(mB)
		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")

		// Approve -> hA gets a sent job in ring 0.
		admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
		if st := hostStates(t, admin.getMap("/plans/"+pid))[hA]; st != "sent" {
			t.Fatalf("hA state = %s, want sent", st)
		}

		// Now ubuntu-c (even though listed in canary_hosts) joins after first send.
		e.clock.Set(T0.Add(time.Minute))
		e.patchInventory(cfgC, fix, mC, "ubuntu-c", true, false)
		hC := admin.hostIDByMachine(mC)

		p := admin.getMap("/plans/" + pid)
		if gotA, gotB, gotC := str(hostEntry(t, p, hA), "ring"), str(hostEntry(t, p, hB), "ring"), str(hostEntry(t, p, hC), "ring"); gotA != "0" || gotB != "1" || gotC != "1" {
			t.Fatalf("rings after post-send join = hA:%s hB:%s hC:%s, want hA:0 hB:1 hC:1", gotA, gotB, gotC)
		}
	})
}

// Finding 3 & bullet "Fresh state after a job" (server side):
// When a job reports done, the server records the job's targets as the host's
// installed versions for those packages until the next inventory. No plan sends
// a job to a host whose recorded versions already satisfy its target.
func TestM3bLab_05_FreshStateAfterDonePreventsDuplicateJob(t *testing.T) {
	t.Run("done records installed version so no duplicate job is sent before next inventory", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88301.json": makeDebianOSV("DEBIAN-CVE-2026-88301", "CVE-2026-88301", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88302.json": makeDebianOSV("DEBIAN-CVE-2026-88302", "CVE-2026-88302", "demo", "0", "1.5-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88301"}, map[string]float64{"CVE-2026-88302": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x1e01)
		cfg1 := e.enroll(admin, "web")
		offers := []agent.Offer{
			{Repo: 0, Name: "demo", Versions: []string{"1.5-1"}, Source: "demo", SourceVersion: "1.5-1"},
			{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"},
			{Repo: 0, Name: "demo", Versions: []string{"3.0-1"}, Source: "demo", SourceVersion: "3.0-1"},
		}
		if err := e.trySend(cfg1, customDebianPayload(m1, "ubuntu-a",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			offers)); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)

		// Plan 1 installs demo=2.0-1 and finishes done (NO new inventory sent yet).
		fh1 := e.fakeHost(t, cfg1, m1, "ubuntu-a")
		fh1.id = h1
		fh1.poll(t)
		if plans := admin.getItems("/plans?group=web"); len(plans) != 1 || str(plans[0], "state") != "done" {
			t.Fatalf("plans after done = %v, want 1 done plan", plans)
		}

		// Server recorded demo=2.0-1 as the host's installed version until the next inventory.
		if vers := installedVersions(t, admin, h1); vers["demo"] != "2.0-1" {
			t.Fatalf("recorded installed demo version after done = %q, want 2.0-1", vers["demo"])
		}

		// Enable high=auto (CVE-88302 fixed 1.5-1) and rematch/tick WITHOUT a new inventory:
		// 2.0-1 already satisfies 1.5-1, so NO new plan or job may be sent.
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "auto", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)
		if err := e.srv.RematchAll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := e.srv.RolloutTick(context.Background()); err != nil {
			t.Fatal(err)
		}
		if plans := admin.getItems("/plans?group=web"); len(plans) != 1 {
			t.Fatalf("plans after enabling satisfied 1.5-1 finding = %v, want still 1 (no duplicate job)", plans)
		}
		if jobs := e.withToken(cfg1.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("host whose recorded version 2.0-1 satisfies 1.5-1 received jobs: %v", jobs)
		}

		// A genuinely newer finding (3.0-1 > recorded 2.0-1) IS still planned and sent.
		extra3 := map[string]string{
			"DEBIAN-CVE-2026-88301.json": makeDebianOSV("DEBIAN-CVE-2026-88301", "CVE-2026-88301", "demo", "0", "2.0-1"),
			"DEBIAN-CVE-2026-88302.json": makeDebianOSV("DEBIAN-CVE-2026-88302", "CVE-2026-88302", "demo", "0", "1.5-1"),
			"DEBIAN-CVE-2026-88303.json": makeDebianOSV("DEBIAN-CVE-2026-88303", "CVE-2026-88303", "demo", "0", "3.0-1"),
		}
		reimportLabVulnDB(t, e, extra3, []string{"CVE-2026-88301", "CVE-2026-88303"}, map[string]float64{"CVE-2026-88302": 0.50})
		jobs := e.withToken(cfg1.Token).getItems("/agent/jobs")
		if len(jobs) != 1 || decodeSignedJob(t, jobs[0]).Targets[0].Version != "3.0-1" {
			t.Fatalf("jobs for newer 3.0-1 finding = %v, want 1 job targeting 3.0-1", jobs)
		}
	})

	t.Run("multi-binary Debian source package records all installed target versions on done", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88311.json": makeDebianOSV("DEBIAN-CVE-2026-88311", "CVE-2026-88311", "nginx", "0", "1.24.0-2+deb12u23"),
			"DEBIAN-CVE-2026-88312.json": makeDebianOSV("DEBIAN-CVE-2026-88312", "CVE-2026-88312", "nginx", "0", "1.24.0-2+deb12u7"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88311"}, map[string]float64{"CVE-2026-88312": 0.50})
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x1e11)
		cfg1 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "ubuntu-a",
			[]agent.Package{
				{Name: "nginx", Version: "1.24.0-2+deb12u0", Arch: "amd64", Source: "nginx", SourceVersion: "1.24.0-2+deb12u0", Manager: "dpkg"},
				{Name: "nginx-common", Version: "1.24.0-2+deb12u0", Arch: "all", Source: "nginx", SourceVersion: "1.24.0-2+deb12u0", Manager: "dpkg"},
			},
			[]agent.Offer{
				{Repo: 0, Name: "nginx", Versions: []string{"1.24.0-2+deb12u7"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u7"},
				{Repo: 0, Name: "nginx-common", Versions: []string{"1.24.0-2+deb12u7"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u7"},
				{Repo: 0, Name: "nginx", Versions: []string{"1.24.0-2+deb12u23"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u23"},
				{Repo: 0, Name: "nginx-common", Versions: []string{"1.24.0-2+deb12u23"}, Source: "nginx", SourceVersion: "1.24.0-2+deb12u23"},
			})); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		fh1 := e.fakeHost(t, cfg1, m1, "ubuntu-a")
		fh1.id = h1
		fh1.poll(t)

		vers := installedVersions(t, admin, h1)
		if vers["nginx"] != "1.24.0-2+deb12u23" || vers["nginx-common"] != "1.24.0-2+deb12u23" {
			t.Fatalf("recorded nginx versions after done = %v, want both at 1.24.0-2+deb12u23", vers)
		}

		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "auto", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)
		if err := e.srv.RematchAll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if plans := admin.getItems("/plans?group=web"); len(plans) != 1 {
			t.Fatalf("plans after rematch = %v, want still 1 (both binaries recorded at u23)", plans)
		}
		if jobs := e.withToken(cfg1.Token).getItems("/agent/jobs"); len(jobs) != 0 {
			t.Fatalf("unexpected jobs after nginx done: %v", jobs)
		}
	})

	t.Run("rolled-back job does not overwrite recorded installed versions", func(t *testing.T) {
		extraOSV := map[string]string{
			"DEBIAN-CVE-2026-88321.json": makeDebianOSV("DEBIAN-CVE-2026-88321", "CVE-2026-88321", "demo", "0", "2.0-1"),
		}
		e := newLabEnv(t, extraOSV, []string{"CVE-2026-88321"}, nil)
		admin := e.admin()
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "auto", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		m1 := fmt.Sprintf("%032x", 0x1e21)
		cfg1 := e.enroll(admin, "web")
		if err := e.trySend(cfg1, customDebianPayload(m1, "ubuntu-a",
			[]agent.Package{{Name: "demo", Version: "1.0-1", Arch: "amd64", Source: "demo", SourceVersion: "1.0-1", Manager: "dpkg"}},
			[]agent.Offer{{Repo: 0, Name: "demo", Versions: []string{"2.0-1"}, Source: "demo", SourceVersion: "2.0-1"}})); err != nil {
			t.Fatal(err)
		}
		h1 := admin.hostIDByMachine(m1)
		fh1 := e.fakeHost(t, cfg1, m1, "ubuntu-a")
		fh1.id = h1
		fh1.eng.state = patch.StateRolledBack
		fh1.poll(t)

		if vers := installedVersions(t, admin, h1); vers["demo"] != "1.0-1" {
			t.Fatalf("recorded demo version after rolled-back = %q, want original 1.0-1", vers["demo"])
		}
	})
}

// Finding 4 & bullet "Other updaters" (server display):
// Inventory reports auto_updates; GET /hosts/{id} shows it, and a plan
// containing such a host notes it (without leaking other teams' hosts).
func TestM3bLab_06_AutoUpdatesReportedAndDisplayed(t *testing.T) {
	t.Run("GET /hosts/{id} shows auto_updates and plan notes it", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		mAuto := fmt.Sprintf("%032x", 0x1f01)
		mClean := fmt.Sprintf("%032x", 0x1f02)
		mOther := fmt.Sprintf("%032x", 0x1f03)
		cfgAuto := e.enroll(admin, "web")
		cfgClean := e.enroll(admin, "web")
		cfgOther := e.enroll(admin, "clean")

		pAuto := toPayload(t, payloadMap(t, fix, mAuto, "ubuntu-b"))
		pAuto.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"}
		pAuto.AutoUpdates = []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if err := e.trySend(cfgAuto, pAuto); err != nil {
			t.Fatalf("send ubuntu-b: %v", err)
		}
		e.patchInventory(cfgClean, fix, mClean, "ubuntu-a", true, false)
		e.patchInventory(cfgOther, fix, mOther, "clean-a", true, false)

		hAuto := admin.hostIDByMachine(mAuto)
		hClean := admin.hostIDByMachine(mClean)

		// GET /hosts/{id} shows auto_updates.
		gotAuto := strs(admin.getMap("/hosts/" + hAuto)["auto_updates"])
		wantAuto := []string{"apt-daily-upgrade.timer", "unattended-upgrades"}
		if !slices.Equal(gotAuto, wantAuto) {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want %v", hAuto, gotAuto, wantAuto)
		}
		if gotClean := strs(admin.getMap("/hosts/" + hClean)["auto_updates"]); len(gotClean) != 0 {
			t.Fatalf("GET /hosts/%s auto_updates = %v, want empty", hClean, gotClean)
		}

		// Plan in group "web" contains ubuntu-b -> notes auto_updates and shows it on host row.
		webPlanID := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		webPlan := admin.getMap("/plans/" + webPlanID)
		if got := strs(hostEntry(t, webPlan, hAuto)["auto_updates"]); !slices.Equal(got, wantAuto) {
			t.Errorf("plan host %s auto_updates = %v, want %v", hAuto, got, wantAuto)
		}
		if got := strs(hostEntry(t, webPlan, hClean)["auto_updates"]); len(got) != 0 {
			t.Errorf("plan host %s auto_updates = %v, want empty", hClean, got)
		}
		webNotes := strs(webPlan["notes"])
		if len(webNotes) == 0 {
			t.Fatalf("plan %s notes = %v, want non-empty note about auto_updates", webPlanID, webPlan["notes"])
		}
		joined := strings.ToLower(strings.Join(webNotes, " "))
		if !strings.Contains(joined, "auto") && !strings.Contains(joined, "unattended") && !strings.Contains(joined, "updater") {
			t.Errorf("plan %s notes = %v, want note mentioning auto-updaters", webPlanID, webNotes)
		}

		// Plan in group "clean" has no host with auto_updates -> empty notes.
		cleanPlanID := str(findPlanByPackage(t, admin.getItems("/plans"), "clean", "glibc"), "id")
		cleanPlan := admin.getMap("/plans/" + cleanPlanID)
		if notes := strs(cleanPlan["notes"]); len(notes) != 0 {
			t.Errorf("clean plan notes = %v, want empty", notes)
		}

		// When ubuntu-b disables auto-updates and sends a new inventory, both host and plan clear it.
		e.clock.Set(T0.Add(time.Minute))
		pAuto.AutoUpdates = []string{}
		if err := e.trySend(cfgAuto, pAuto); err != nil {
			t.Fatal(err)
		}
		if got := strs(admin.getMap("/hosts/" + hAuto)["auto_updates"]); len(got) != 0 {
			t.Errorf("GET /hosts/%s auto_updates after disabling = %v, want empty", hAuto, got)
		}
		if notes := strs(admin.getMap("/plans/" + webPlanID)["notes"]); len(notes) != 0 {
			t.Errorf("plan %s notes after disabling = %v, want empty", webPlanID, notes)
		}
	})

	t.Run("remediator does not see another team's auto_updates host in plan notes", func(t *testing.T) {
		e := newEnv(t)
		admin := e.admin()
		fix := cleanDebian12(t)
		admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"soak":        "1m",
		}, http.StatusOK)

		teamA := admin.createTeam("team-a")
		teamB := admin.createTeam("team-b")
		alice := e.login("alice", admin.createUser("alice", "remediator", teamA))

		mA, mB := fmt.Sprintf("%032x", 0x1f11), fmt.Sprintf("%032x", 0x1f12)
		cfgA := e.enroll(admin, "web")
		cfgB := e.enroll(admin, "web")
		e.patchInventory(cfgA, fix, mA, "team-a-clean.example.test", true, false)

		pB := toPayload(t, payloadMap(t, fix, mB, "team-b-secret-auto.example.test"))
		pB.Patch = &agent.PatchInfo{AllowPatch: true, Stateful: false, Engine: "apt"}
		pB.AutoUpdates = []string{"unattended-upgrades"}
		if err := e.trySend(cfgB, pB); err != nil {
			t.Fatal(err)
		}
		hA := admin.hostIDByMachine(mA)
		hB := admin.hostIDByMachine(mB)
		admin.want("PATCH", "/hosts/"+hA, map[string]any{"owner_team_id": jsonID(teamA)}, http.StatusOK)
		admin.want("PATCH", "/hosts/"+hB, map[string]any{"owner_team_id": jsonID(teamB)}, http.StatusOK)

		pid := str(findPlanByPackage(t, admin.getItems("/plans"), "web", "glibc"), "id")
		resp := alice.want("GET", "/plans/"+pid, nil, http.StatusOK)
		if strings.Contains(string(resp.body), "team-b-secret-auto.example.test") || strings.Contains(string(resp.body), mB) {
			t.Fatalf("alice plan response leaked team B host: %s", resp.body)
		}
		alicePlan := asMap(t, resp.body)
		if notes := strs(alicePlan["notes"]); len(notes) != 0 {
			t.Errorf("alice saw auto_updates note from team B's hidden host: %v", notes)
		}
	})
}

// Bullet "Parallel hosts":
// max_parallel per group (0 or absent = no limit) stays the only limit on how
// many hosts patch at the same time; the canary ring still finishes before the
// next ring starts.
func TestM3bLab_07_ParallelHostsAndCanaryOrder(t *testing.T) {
	t.Run("absent max_parallel sends whole ring 1 at once after canary finishes", func(t *testing.T) {
		r := newRolloutEnv(t, 4, "web")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "off", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
		}, http.StatusOK)

		pid := str(findPlanByPackage(t, r.admin.getItems("/plans"), "web", "glibc"), "id")
		r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)

		// Canary ring 0 runs alone first.
		st := r.states(t, pid)
		if st[r.hosts[0].id] != "sent" || st[r.hosts[1].id] != "pending" || st[r.hosts[2].id] != "pending" || st[r.hosts[3].id] != "pending" {
			t.Fatalf("states before canary finishes = %v, want only h0 sent", st)
		}

		// Once canary finishes, all 3 remaining hosts in ring 1 receive jobs simultaneously.
		r.hosts[0].poll(t)
		st = r.states(t, pid)
		if st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "sent" || st[r.hosts[2].id] != "sent" || st[r.hosts[3].id] != "sent" {
			t.Fatalf("states after canary done with unlimited max_parallel = %v, want h1/h2/h3 all sent", st)
		}
	})

	t.Run("raising max_parallel from 1 to 5 dispatches waiting plan immediately", func(t *testing.T) {
		r := newRolloutEnv(t, 2, "pay")
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "approval", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
			"groups": map[string]any{
				"pay": map[string]any{"max_parallel": 1},
			},
		}, http.StatusOK)

		plans := r.admin.getItems("/plans?group=pay")
		glibcID := str(findPlanByPackage(t, plans, "pay", "glibc"), "id")
		opensslID := str(findPlanByPackage(t, plans, "pay", "openssl"), "id")

		r.admin.want("POST", "/plans/"+glibcID+"/approve", nil, http.StatusOK)
		r.admin.want("POST", "/plans/"+opensslID+"/approve", nil, http.StatusOK)

		// With max_parallel=1, glibc sent to h0 and openssl waits.
		if st := r.states(t, glibcID)[r.hosts[0].id]; st != "sent" {
			t.Fatalf("glibc h0 = %s, want sent", st)
		}
		if st := r.states(t, opensslID); st[r.hosts[0].id] != "pending" || st[r.hosts[1].id] != "pending" {
			t.Fatalf("openssl states with max_parallel=1 = %v, want all pending", st)
		}

		// Raising max_parallel to 5 lets openssl dispatch its canary immediately (to h1 if h0 is busy, or h0/h1).
		r.admin.want("PUT", "/policy", map[string]any{
			"by_priority": map[string]any{"urgent": "approval", "high": "approval", "normal": "off"},
			"canary":      1,
			"rings":       []int{100},
			"soak":        "1m",
			"groups": map[string]any{
				"pay": map[string]any{"max_parallel": 5},
			},
		}, http.StatusOK)

		// Complete glibc h0; then both plans can run concurrently on h0 and h1.
		r.hosts[0].poll(t)
		stG := r.states(t, glibcID)
		stO := r.states(t, opensslID)
		var openIDs []string
		for _, h := range r.hosts {
			if stG[h.id] == "sent" || stO[h.id] == "sent" {
				openIDs = append(openIDs, h.id)
			}
		}
		sort.Strings(openIDs)
		if len(openIDs) != 2 {
			t.Fatalf("open hosts after raising max_parallel to 5 = %v (glibc=%v openssl=%v), want 2 concurrent hosts", openIDs, stG, stO)
		}
	})
}
