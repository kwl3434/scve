package server_test

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/container"
	"github.com/kwl3434/scve/internal/vulndb"
)

// addNpm adds npm data next to the data of the test environment.
func addNpm(t *testing.T, e *env) {
	t.Helper()
	dir := vulnLayout(t, kevWith(t, "CVE-2026-7001"))
	record := func(id, cve, name, fixed string) string {
		return fmt.Sprintf(`{"id":%q,"aliases":[%q],"modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, cve, name, fixed)
	}
	writeZipFile(t, filepath.Join(dir, "osv", "npm.zip"), map[string]string{
		"1.json": record("GHSA-1", "CVE-2026-7001", "lodash", "4.17.21"),
		"2.json": record("GHSA-2", "CVE-2026-7002", "minimist", "1.2.6"),
	})
	if err := (vulndb.Store{Dir: filepath.Join(e.dataDir, "vulndb")}).Import(dir, append([]string{"npm"}, testEcosystems...)); err != nil {
		t.Fatal(err)
	}
}

func library(name, version, location string) agent.Library {
	return agent.Library{Ecosystem: "npm", Name: name, Version: version, Location: location}
}

func TestLibrariesAndContainers(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	addNpm(t, e)
	cfg := e.enroll(admin, "web")
	p := toPayload(t, payloadMap(t, debian12, midDeb, "deb-1.example.test"))
	image := agent.Image{
		Containers: []container.Container{{ID: strings.Repeat("a", 64), Name: "shop", Image: "shop:1"}, {ID: strings.Repeat("b", 64), Name: "shop-2", Image: "shop:1"}},
		ID:         "debian", Version: "12", Pretty: "Debian 12", Packages: p.Packages,
		Libraries: []agent.Library{library("lodash", "4.17.15", "/app")},
	}
	report := func(libraries []agent.Library, containers []agent.Image) {
		t.Helper()
		p := p
		p.Libraries, p.Containers = libraries, containers
		if err := e.trySend(cfg, p); err != nil {
			t.Fatal(err)
		}
	}
	list := func(query string) []string {
		t.Helper()
		var out []string
		m := asMap(t, admin.want("GET", "/findings?limit=1000&"+query, nil, 200).body)
		for _, f := range toItems(t, m["items"]) {
			out = append(out, strings.TrimSpace(strings.Join([]string{str(f, "container"), str(f, "location"), str(f, "package"), str(f, "installed_version"), str(f, "cve_id"), str(f, "fix"), str(f, "priority"), str(f, "status")}, " ")))
		}
		return out
	}
	libs := []agent.Library{library("lodash", "4.17.15", "/srv/web"), library("lodash", "4.17.20", "/srv/web"), library("minimist", "1.2.0", "/srv/b")}

	// Off by default: agents are not asked, and what they send is not used.
	plain := list("status=open")
	report(libs, []agent.Image{image})
	os := list("status=open")
	if len(plain) != 0 || len(os) == 0 || slices.ContainsFunc(os, func(s string) bool { return strings.Contains(s, "lodash") }) {
		t.Fatalf("before: %v, off: %v", plain, os)
	}
	plans := len(admin.getItems("/plans"))

	admin.want("PATCH", "/settings", map[string]any{"discovery": map[string]any{"libraries": true, "containers": true}}, 200)
	eventually(t, "the switch re-matches the hosts", func() bool { return len(list("place=library")) == 2 })
	report(libs, []agent.Image{image})
	want := []string{
		"/srv/b minimist 1.2.0 CVE-2026-7002 needs-rebuild normal open",
		"/srv/web lodash 4.17.15, 4.17.20 CVE-2026-7001 needs-rebuild urgent open",
	}
	if got := list("place=library"); !slices.Equal(got, want) {
		t.Errorf("libraries:\n%s", strings.Join(got, "\n"))
	}
	inside := list("place=container")
	if !slices.Contains(inside, "shop:1 /app lodash 4.17.15 CVE-2026-7001 needs-rebuild urgent open") || len(inside) != len(os)+1 {
		t.Errorf("containers (%d, host %d):\n%s", len(inside), len(os), strings.Join(inside, "\n"))
	}
	if got := list("place=os"); !slices.Equal(got, os) {
		t.Errorf("the packages of the host changed:\n%s", strings.Join(got, "\n"))
	}
	if got := len(admin.getItems("/plans")); got != plans {
		t.Errorf("libraries or containers were planned: %d plans, had %d", got, plans)
	}
	var places []string
	for _, u := range admin.getItems("/upgrades") {
		if str(u, "package") == "lodash" {
			places = append(places, str(u, "place")+" "+fmt.Sprint(u["where"]))
		}
	}
	slices.Sort(places)
	if !slices.Equal(places, []string{"container [shop:1]", "library [/srv/web]"}) {
		t.Errorf("upgrades: %v", places)
	}
	id := admin.hostIDByMachine(midDeb)
	host := admin.getMap("/hosts/" + id)
	if str(host, "libraries") != "3" || len(toItems(t, host["containers"])) != 1 {
		t.Errorf("host: %v libraries, containers %v", host["libraries"], host["containers"])
	}

	// A list that the agent could not read changes nothing; an empty one does.
	report(nil, []agent.Image{image})
	if got := list("place=library&status=open"); len(got) != 2 {
		t.Errorf("not known now: %v", got)
	}
	report([]agent.Library{}, []agent.Image{})
	if got := list("place=library&status=open"); len(got) != 0 {
		t.Errorf("libraries are gone: %v", got)
	}
	if got := list("place=container&status=open"); len(got) != 0 {
		t.Errorf("containers are gone: %v", got)
	}

	report(libs, []agent.Image{image})
	admin.want("PATCH", "/settings", map[string]any{"discovery": map[string]any{"libraries": false, "containers": false}}, 200)
	eventually(t, "the switch removes the findings", func() bool { return len(list("place=library"))+len(list("place=container")) == 0 })
	if got := list("status=open"); !slices.Equal(got, os) {
		t.Errorf("after turning it off:\n%s", strings.Join(got, "\n"))
	}
	trend := admin.getMap("/trends?days=1")
	day := toItems(t, trend["daily"])[0]
	if n := num(t, day, "urgent") + num(t, day, "high") + num(t, day, "normal"); int(n) != len(os) {
		t.Errorf("trend counts %v open findings, want %d", n, len(os))
	}
}

// Only an agent reads the switches this way, and only reads them.
func TestAgentAsksWhatToLookFor(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	a := e.withToken(cfg.Token)
	ask := func() string { return fmt.Sprint(a.getMap("/agent/settings")["discovery"]) }
	if got := ask(); got != "map[containers:false libraries:false]" {
		t.Errorf("at first: %s", got)
	}
	admin.want("PATCH", "/settings", map[string]any{"discovery": map[string]any{"containers": true}}, 200)
	if got := ask(); got != "map[containers:true libraries:false]" {
		t.Errorf("after the switch: %s", got)
	}
	a.want("PATCH", "/agent/settings", map[string]any{}, 403)
	a.want("GET", "/settings", nil, 403)
	admin.want("GET", "/agent/settings", nil, 403)
}

func TestExtraDataMissing(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	admin.want("PATCH", "/settings", map[string]any{"discovery": map[string]any{"libraries": true, "containers": true}}, 200)
	cfg := e.enroll(admin, "")
	p := toPayload(t, payloadMap(t, debian12, midDeb, "deb-1.example.test"))
	p.Libraries = []agent.Library{library("lodash", "4.17.15", "/srv/web")}
	p.Containers = []agent.Image{{Containers: []container.Container{{ID: strings.Repeat("a", 64)}}, ID: "alpine", Version: "3.22.1", Packages: []agent.Package{{Name: "musl", Version: "1.2.5-r0"}}}}
	if err := e.trySend(cfg, p); err != nil {
		t.Fatal(err) // the host itself is not refused
	}
	if got := strs(admin.getMap("/vulndb")["missing"]); !slices.Equal(got, []string{"Alpine:v3.22", "npm"}) {
		t.Errorf("missing data: %v", got)
	}
	addNpm(t, e)
	if err := e.trySend(cfg, p); err != nil {
		t.Fatal(err)
	}
	if got := strs(admin.getMap("/vulndb")["missing"]); !slices.Equal(got, []string{"Alpine:v3.22"}) {
		t.Errorf("missing data after the import: %v", got)
	}
}

// One file holds all releases of a distribution. Loading one of them must not
// drop the others that hosts use.
func TestImportKeepsOtherReleases(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	p := toPayload(t, payloadMap(t, debian12, midDeb, "deb-1.example.test"))
	if err := e.trySend(cfg, p); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	record := func(id, release string) string {
		return fmt.Sprintf(`{"id":%q,"modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":%q,"name":"zlib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`, id, release)
	}
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0755); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "all.zip")
	writeZipFile(t, name, map[string]string{"1.json": record("A", "Debian:12"), "2.json": record("B", "Debian:13")})
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	admin.want("POST", "/vulndb/import?ecosystem=Debian:13", b, 202)
	files := admin.getMap("/vulndb")["files"].(map[string]any)
	if got := strs(files["osv/Debian.zip"].(map[string]any)["releases"]); !slices.Contains(got, "Debian:12") || !slices.Contains(got, "Debian:13") {
		t.Errorf("releases after loading Debian:13: %v", got)
	}
}

func TestExtrasAreChecked(t *testing.T) {
	e := newEnv(t)
	cfg := e.enroll(e.admin(), "")
	base := toPayload(t, payloadMap(t, debian12, midDeb, "deb-1.example.test"))
	for what, change := range map[string]func(p *agent.Payload){
		"unknown ecosystem":       func(p *agent.Payload) { p.Libraries = []agent.Library{{Ecosystem: "x", Name: "a", Version: "1"}} },
		"no version":              func(p *agent.Payload) { p.Libraries = []agent.Library{{Ecosystem: "npm", Name: "a"}} },
		"image without container": func(p *agent.Payload) { p.Containers = []agent.Image{{}} },
	} {
		p := base
		change(&p)
		if e.trySend(cfg, p) == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

// The mail names the place and asks to build again, not to patch.
func TestExtraMails(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	addNpm(t, e)
	admin.want("PATCH", "/settings", map[string]any{"discovery": map[string]any{"libraries": true},
		"notification_targets": []any{map[string]any{"kind": "email", "smtp": "mail.example.test:25", "from": "a@example.test", "to": "b@example.test", "lang": "en"}}}, 200)
	cfg := e.enroll(admin, "")
	p := toPayload(t, payloadMap(t, debian12, midDeb, "deb-1.example.test"))
	p.Libraries = []agent.Library{library("lodash", "4.17.15", "/srv/web")}
	if err := e.trySend(cfg, p); err != nil {
		t.Fatal(err)
	}
	e.clock.Set(e.clock.Now().Add(2 * time.Minute))
	eventually(t, "the mail about the library", func() bool {
		return slices.ContainsFunc(e.rec.ofKind("new_urgent"), func(s sentEvent) bool {
			return strings.Contains(s.Payload, "/srv/web")
		})
	})
}

func writeZipFile(t *testing.T, name string, files map[string]string) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z := zip.NewWriter(f)
	for n, text := range files {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
}
