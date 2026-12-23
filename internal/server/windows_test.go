package server_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/repo"
	"github.com/kwl3434/scve/internal/vulndb"
)

const windows2022 = "Windows:Server 2022"

// addWindows adds fixes in the builds 200 (KB5000200) and 300 (KB5000300).
func addWindows(t *testing.T, e *env) {
	t.Helper()
	dir := vulnLayout(t, kevWith(t, "CVE-2026-8001"))
	record := func(cve, kb, build string) string {
		return fmt.Sprintf(`{"id":"MSRC-%[1]s","aliases":[%[1]q],"modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":%[2]q,"name":"Windows"},"update":%[3]q,"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"10.0.20348.%[4]s"}]}]}]}`, cve, windows2022, kb, build)
	}
	writeZipFile(t, filepath.Join(dir, "osv", "Windows.zip"), map[string]string{
		"1.json": record("CVE-2026-8001", "KB5000200", "200"), "2.json": record("CVE-2026-8002", "KB5000300", "300"),
	})
	if err := (vulndb.Store{Dir: filepath.Join(e.dataDir, "vulndb")}).Import(dir, append([]string{windows2022}, testEcosystems...)); err != nil {
		t.Fatal(err)
	}
}

func windowsHost(build, location string, allow bool, offers ...string) agent.Payload {
	reboot := true
	p := agent.Payload{Schema: "scve.inventory/v1", Host: agent.Host{Hostname: "win-1", MachineID: "guid-1", ID: "windows", Version: "Server 2022", Pretty: "Windows Server 2022 Standard 21H2"},
		Packages: []agent.Package{{Name: "Windows", Version: "10.0.20348." + build, Arch: "amd64", Source: "Windows", SourceVersion: "10.0.20348." + build, Manager: "windows"}},
		Repos:    []repo.Repo{{Kind: "windows-update", URL: "https://windowsupdate.microsoft.com", Enabled: true, Location: location}},
		Offers:   []agent.Offer{}, AutoUpdates: []string{}, RebootRequired: &reboot,
		Patch: &agent.PatchInfo{AllowPatch: allow, Engine: "windows"}}
	for _, kb := range offers {
		p.Offers = append(p.Offers, agent.Offer{Name: kb, Versions: []string{""}})
	}
	return p
}

func TestWindowsRollout(t *testing.T) {
	for name, c := range map[string]struct {
		build, location string
		external        bool
		offers          []string
		target          string // "" = no job
		fixes           [2]string
	}{
		"newest offered":        {"100", "internal", false, []string{"KB890830", "KB5000300"}, "KB5000300 10.0.20348.300", [2]string{"fixable-internal", "fixable-internal"}},
		"only the older":        {"100", "internal", false, []string{"KB5000200"}, "KB5000200 10.0.20348.200", [2]string{"fixable-internal", "needs-import"}},
		"smallest that is full": {"100", "internal", false, []string{"KB5000200", "KB5000300"}, "KB5000300 10.0.20348.300", [2]string{"fixable-internal", "fixable-internal"}},
		"Microsoft allowed":     {"200", "external", true, []string{"KB5000300"}, "KB5000300 10.0.20348.300", [2]string{"", "fixable-external"}},
		"Microsoft not allowed": {"200", "external", false, []string{"KB5000300"}, "", [2]string{"", "fixable-external"}},
		"nothing offered":       {"100", "internal", false, nil, "", [2]string{"needs-import", "needs-import"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			admin := e.admin()
			addWindows(t, e)
			// Even a policy that patches by itself waits for a person here.
			admin.want("PUT", "/policy", map[string]any{"by_priority": map[string]string{"urgent": "auto", "high": "auto", "normal": "auto"}, "external": c.external}, 200)
			cfg := e.enroll(admin, "win")
			if err := e.trySend(cfg, windowsHost(c.build, c.location, true, c.offers...)); err != nil {
				t.Fatal(err)
			}
			got := [2]string{}
			for _, f := range admin.getItems("/findings.json") {
				got[map[string]int{"CVE-2026-8001": 0, "CVE-2026-8002": 1}[str(f, "cve_id")]] = str(f, "fix")
			}
			if got != c.fixes {
				t.Errorf("fixes %v, want %v", got, c.fixes)
			}
			host := admin.getItems("/hosts")[0]
			if str(host, "ecosystem") != windows2022 || !boolean(host, "reboot_required") {
				t.Errorf("host %v", host)
			}
			jobs := func() []map[string]any { return e.withToken(cfg.Token).getItems("/agent/jobs") }
			if n := len(jobs()); n != 0 {
				t.Fatalf("%d jobs without an approval", n)
			}
			plans := admin.getItems("/plans")
			for _, p := range plans {
				if str(p, "state") != "needs-approval" {
					t.Errorf("plan %v", p)
				}
				admin.want("POST", "/plans/"+str(p, "id")+"/approve", nil, 200)
			}
			list := jobs()
			if c.target == "" {
				if len(list) != 0 {
					t.Errorf("jobs %v", list)
				}
				return
			}
			if len(list) != 1 {
				t.Fatalf("%d jobs, plans %v", len(list), plans)
			}
			doc, err := base64.StdEncoding.DecodeString(str(list[0], "job"))
			var job jobsig.Job
			if err != nil || json.Unmarshal(doc, &job) != nil {
				t.Fatal(err)
			}
			if len(job.Targets) != 1 || job.Targets[0].Name+" "+job.Targets[0].Version != c.target || job.Sources.AllowExternal != c.external {
				t.Errorf("job %+v", job)
			}
			if d := job.NotAfter.Sub(job.IssuedAt).Hours(); d < 6 || d > 24 {
				t.Errorf("the job lives %v hours", d)
			}
			// The update is in: no second job before or after the next report.
			a := e.withToken(cfg.Token)
			a.want("GET", "/agent/jobs/"+job.ID, nil, 200)
			a.want("POST", "/agent/jobs/"+job.ID+"/events", map[string]any{"events": []any{}, "state": "done", "tx": "t1"}, 200)
			if n := len(jobs()); n != 0 {
				t.Errorf("%d jobs after the update", n)
			}
			after := windowsHost("300", c.location, true)
			if job.Targets[0].Name == "KB5000200" {
				after = windowsHost("200", c.location, true)
			}
			if err := e.trySend(cfg, after); err != nil {
				t.Fatal(err)
			}
			if n := len(jobs()); n != 0 {
				t.Errorf("%d jobs after the report", n)
			}
		})
	}
}

// Without both local switches the host is listed, never sent a job.
func TestWindowsNotAllowed(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	addWindows(t, e)
	cfg := e.enroll(admin, "")
	if err := e.trySend(cfg, windowsHost("100", "internal", false, "KB5000300")); err != nil {
		t.Fatal(err)
	}
	for _, p := range admin.getItems("/plans") {
		admin.doRaw("POST", "/api/v1/plans/"+str(p, "id")+"/approve", nil, nil)
	}
	if n := len(e.withToken(cfg.Token).getItems("/agent/jobs")); n != 0 {
		t.Errorf("%d jobs", n)
	}
	if _, err := os.Stat(e.dataDir); err != nil {
		t.Fatal(err)
	}
}
