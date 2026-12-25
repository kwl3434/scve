package main_test

// Black-box tests: the scve binary is built once and run like a user would run it.
// No network access: only "scan", "db import", "db status", "doctor --offline" and "version" are run.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
)

var (
	scveBin, testdata, hostsRoot string
)

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "cannot locate main_test.go")
		return 1
	}
	pkgDir := filepath.Dir(file)
	testdata = filepath.Join(pkgDir, "..", "..", "testdata")
	hostsRoot = filepath.Join(testdata, "hosts")
	dir, err := os.MkdirTemp("", "scve-cmd-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	scveBin = filepath.Join(dir, "scve")
	if runtime.GOOS == "windows" {
		scveBin += ".exe"
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		goTool = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	build := exec.Command(goTool, "build", "-o", scveBin, pkgDir)
	build.Dir = pkgDir
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building scve:", err)
		return 1
	}
	return m.Run()
}

type result struct {
	stdout, stderr string
	code           int
}

// cleanEnv removes language and scve settings so results do not depend on the test machine.
func cleanEnv(t *testing.T, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if k == "LANG" || k == "LANGUAGE" || strings.HasPrefix(k, "LC_") || strings.HasPrefix(k, "SCVE_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "SCVE_DATA="+filepath.Join(t.TempDir(), "default-data"))
	return append(env, extra...)
}

func scve(t *testing.T, env []string, args ...string) result {
	t.Helper()
	cmd := exec.Command(scveBin, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("running scve %v: %v", args, err)
		}
		code = ee.ExitCode()
	}
	return result{out.String(), errb.String(), code}
}

// importSource lays out testdata as the documented data layout (osv/<bucket>.zip, kev.json, epss.csv).
func importSource(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bucket := range []string{"Debian", "Ubuntu", "Rocky Linux"} {
		files, err := filepath.Glob(filepath.Join(testdata, "osv", bucket, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no OSV fixtures for %s", bucket)
		}
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			w, err := zw.Create(filepath.Base(f))
			if err != nil {
				t.Fatal(err)
			}
			w.Write(b)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "osv", bucket+".zip"), buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"kev.json", "epss.csv"} {
		b, err := os.ReadFile(filepath.Join(testdata, "feeds", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// dataDir imports the fixtures into a fresh data directory through the CLI.
func dataDir(t *testing.T) string {
	t.Helper()
	data := filepath.Join(t.TempDir(), "data")
	r := scve(t, cleanEnv(t), "db", "import", importSource(t), "--data", data, "--ecosystem", "Debian:12", "--ecosystem", "Ubuntu:22.04:LTS", "--ecosystem", "Rocky Linux:9")
	if r.code != 0 {
		t.Fatalf("db import: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	return data
}

func TestVersion(t *testing.T) {
	r := scve(t, cleanEnv(t), "version")
	if r.code != 0 || strings.TrimSpace(r.stdout) == "" {
		t.Errorf("version: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestUsageErrorsExit2(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"no-such-command"},
		{"scan", "--no-such-flag"},
		{"db"},
		{"db", "no-such-subcommand"},
		{"db", "import"},
		{"db", "import", "all.zip", "--ecosystem"},
	} {
		if r := scve(t, cleanEnv(t), args...); r.code != 2 {
			t.Errorf("scve %v: exit %d, want 2 (stderr %q)", args, r.code, r.stderr)
		}
	}
}

func TestRuntimeErrorExit3(t *testing.T) {
	data := dataDir(t)
	r := scve(t, cleanEnv(t), "scan", "--root", filepath.Join(t.TempDir(), "does-not-exist"), "--data", data, "--json")
	if r.code != 3 {
		t.Errorf("scan of a missing root: exit %d, want 3 (stderr %q)", r.code, r.stderr)
	}
	r = scve(t, cleanEnv(t), "db", "import", filepath.Join(t.TempDir(), "nope.zip"), "--data", data)
	if r.code != 3 {
		t.Errorf("import of a missing file: exit %d, want 3", r.code)
	}
}

func TestDBStatus(t *testing.T) {
	data := dataDir(t)
	r := scve(t, cleanEnv(t), "db", "status", "--data", data)
	if r.code != 0 || strings.TrimSpace(r.stdout) == "" {
		t.Errorf("db status: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

// ---------- scan --json ----------

type report struct {
	Schema      string `json:"schema"`
	GeneratedAt string `json:"generated_at"`
	Host        struct {
		OS        string `json:"os"`
		Ecosystem string `json:"ecosystem"`
	} `json:"host"`
	DB    map[string]string `json:"db"`
	Repos []struct {
		Kind     string `json:"kind"`
		URL      string `json:"url"`
		Location string `json:"location"`
		Enabled  bool   `json:"enabled"`
	} `json:"repos"`
	Findings []finding `json:"findings"`
	Notes    []string  `json:"notes"`
}

type finding struct {
	Package          string    `json:"package"`
	Source           string    `json:"source"`
	InstalledVersion string    `json:"installed_version"`
	ID               string    `json:"id"`
	Advisories       []string  `json:"advisories"`
	FixedVersion     string    `json:"fixed_version"`
	KEV              bool      `json:"kev"`
	EPSS             float64   `json:"epss"`
	Priority         string    `json:"priority"`
	Due              time.Time `json:"due"`
	Fix              string    `json:"fix"`
}

type want struct {
	pkg, src, installed, id, fixed, advisories string
	kev                                        bool
	epss                                       float64
	prio, fix                                  string
}

type hostCase struct {
	name      string
	ecosystem string
	rpmList   bool
	repos     map[string]string // URL substring -> location (enabled repos)
	findings  []want            // sorted by package
}

var hostCases = []hostCase{
	{"debian12", "Debian:12", false,
		map[string]string{"deb.debian.org": "external", "apt.example.internal": "internal"},
		[]want{
			{"curl", "", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", "DEBIAN-CVE-2026-90020", false, 0.01, "normal", "fixable-external"},
			{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", "DSA-9101-1", false, 0.02, "normal", "fixable-internal"},
			{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", "DSA-9101-1", true, 0.5, "urgent", "fixable-internal"},
			{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", "DSA-9101-1", false, 0.02, "normal", "fixable-internal"},
			{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", "DSA-9101-1", true, 0.5, "urgent", "fixable-internal"},
			{"libcurl4", "curl", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", "DEBIAN-CVE-2026-90020", false, 0.01, "normal", "fixable-external"},
			{"libfoo1", "foo", "1.2-3+b1", "CVE-2026-90030", "", "DEBIAN-CVE-2026-90030", false, 0, "normal", "no-fix"},
			{"libssl3", "openssl", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", "DEBIAN-CVE-2026-90010", false, 0.15, "high", "fixable-internal"},
			{"openssl", "", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", "DEBIAN-CVE-2026-90010", false, 0.15, "high", "fixable-internal"},
			{"tar", "", "1.34+dfsg-1.2+deb12u1", "CVE-2026-90050", "1.34+dfsg-1.2+deb12u2", "DEBIAN-CVE-2026-90050", false, 0.003, "high", "needs-import"},
		}},
	{"ubuntu2204", "Ubuntu:22.04:LTS", false,
		map[string]string{"archive.ubuntu.com": "external", "10.20.30.40": "internal"},
		[]want{
			{"libc6", "glibc", "2.35-0ubuntu3.9", "CVE-2026-91001", "2.35-0ubuntu3.10", "USN-9201-1", false, 0.2, "high", "fixable-external"},
			{"libssl3", "openssl", "3.0.2-0ubuntu1.15", "CVE-2026-91002", "3.0.2-0ubuntu1.16", "USN-9202-1", true, 0.03, "urgent", "fixable-internal"},
			{"openssl", "", "3.0.2-0ubuntu1.15", "CVE-2026-91002", "3.0.2-0ubuntu1.16", "USN-9202-1", true, 0.03, "urgent", "fixable-internal"},
			{"sudo", "", "1.9.9-1ubuntu2.4", "CVE-2026-91003", "1.9.9-1ubuntu2.5", "USN-9204-1", false, 0.05, "normal", "needs-import"},
		}},
	{"rocky9", "Rocky Linux:9", true,
		map[string]string{"mirrors.rockylinux.org/mirrorlist?arch=": "external", "yum.corp": "internal"},
		[]want{
			{"glibc", "", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", "RLSA-2026:9102", true, 0.001, "urgent", "fixable-external"},
			{"glibc-common", "glibc", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", "RLSA-2026:9102", true, 0.001, "urgent", "fixable-external"},
			{"openssl", "", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", "RLSA-2026:9101", false, 0.12, "high", "fixable-internal"},
			{"openssl-libs", "openssl", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", "RLSA-2026:9101", false, 0.12, "high", "fixable-internal"},
			{"python3.9", "", "0:3.9.18-3.el9", "CVE-2026-92003", "3.9.18-3.el9_4.1", "RLSA-2026:9103", false, 0.002, "normal", "needs-import"},
		}},
}

func scanArgs(h hostCase, data string, extra ...string) []string {
	root := filepath.Join(hostsRoot, h.name)
	args := []string{"scan", "--root", root, "--data", data}
	if h.rpmList {
		args = append(args, "--rpm-list", filepath.Join(root, "rpm-qa.txt"))
	}
	return append(args, extra...)
}

var dueFor = map[string]time.Duration{"urgent": 24 * time.Hour, "high": 7 * 24 * time.Hour, "normal": 30 * 24 * time.Hour}

func checkReport(t *testing.T, h hostCase, raw []byte) {
	t.Helper()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, raw)
	}
	for _, k := range []string{"schema", "generated_at", "host", "db", "repos", "findings", "notes"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("report key %q missing", k)
		}
	}
	var dbKeys map[string]json.RawMessage
	json.Unmarshal(keys["db"], &dbKeys)
	for _, k := range []string{"osv_updated_at", "kev_updated_at", "epss_updated_at"} {
		if _, ok := dbKeys[k]; !ok {
			t.Errorf("db key %q missing", k)
		}
	}

	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("decoding report: %v", err)
	}
	if r.Schema != "scve.report/v1" {
		t.Errorf("schema = %q", r.Schema)
	}
	if r.Host.Ecosystem != h.ecosystem {
		t.Errorf("host.ecosystem = %q, want %q", r.Host.Ecosystem, h.ecosystem)
	}
	if r.Host.OS == "" {
		t.Errorf("host.os is empty")
	}
	gen, err := time.Parse(time.RFC3339Nano, r.GeneratedAt)
	if err != nil {
		t.Errorf("generated_at %q: %v", r.GeneratedAt, err)
	}

	for sub, loc := range h.repos {
		found := false
		for _, rp := range r.Repos {
			if strings.Contains(rp.URL, sub) && rp.Enabled {
				found = true
				if rp.Location != loc {
					t.Errorf("repo %s: location %q, want %q", rp.URL, rp.Location, loc)
				}
			}
		}
		if !found {
			t.Errorf("no enabled repo with URL containing %q in %+v", sub, r.Repos)
		}
	}

	fs := r.Findings
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Package == fs[j].Package {
			return fs[i].ID < fs[j].ID
		}
		return fs[i].Package < fs[j].Package
	})
	if len(fs) != len(h.findings) {
		var got []string
		for _, f := range fs {
			got = append(got, f.Package+"/"+f.ID)
		}
		t.Fatalf("findings = %v, want %d", got, len(h.findings))
	}
	for i, w := range h.findings {
		f := fs[i]
		got := want{f.Package, f.Source, f.InstalledVersion, f.ID, f.FixedVersion, strings.Join(f.Advisories, ","), f.KEV, f.EPSS, f.Priority, f.Fix}
		if got != w {
			t.Errorf("\n got  %+v\n want %+v", got, w)
		}
		if err == nil {
			exp := gen.Add(dueFor[w.prio])
			if d := f.Due.Sub(exp); d < -5*time.Minute || d > 5*time.Minute {
				t.Errorf("%s: due %v, want about %v", f.Package, f.Due, exp)
			}
		}
	}
}

func TestScanJSONFixtureHosts(t *testing.T) {
	data := dataDir(t)
	for _, h := range hostCases {
		t.Run(h.name, func(t *testing.T) {
			r := scve(t, cleanEnv(t), scanArgs(h, data, "--json", "--lang", "en")...)
			if r.code != 0 {
				t.Fatalf("exit %d (findings alone must not change it)\nstderr: %s", r.code, r.stderr)
			}
			checkReport(t, h, []byte(r.stdout))
		})
	}
}

func TestScanJSONOutFileAndLanguageIndependentKeys(t *testing.T) {
	data := dataDir(t)
	h := hostCases[0]
	out := filepath.Join(t.TempDir(), "report.json")
	r := scve(t, cleanEnv(t), scanArgs(h, data, "--json", "--out", out, "--lang", "ko")...)
	if r.code != 0 {
		t.Fatalf("exit %d stderr %s", r.code, r.stderr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	checkReport(t, h, raw)
}

// ---------- scan table ----------

func hasScript(s string, tables ...*unicode.RangeTable) bool {
	for _, r := range s {
		for _, tb := range tables {
			if unicode.Is(tb, r) {
				return true
			}
		}
	}
	return false
}

// rowOf returns the index of the first output line that has pkg as a whole field.
func rowOf(lines []string, pkg string) int {
	for i, l := range lines {
		for _, f := range strings.Fields(l) {
			if strings.Trim(f, "|│") == pkg {
				return i
			}
		}
	}
	return -1
}

func TestScanTableSortedAndLocalized(t *testing.T) {
	data := dataDir(t)
	h := hostCases[0]
	outputs := map[string]string{}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		r := scve(t, cleanEnv(t), scanArgs(h, data, "--lang", lang)...)
		if r.code != 0 {
			t.Fatalf("%s: exit %d stderr %s", lang, r.code, r.stderr)
		}
		outputs[lang] = r.stdout
		wantSummary := map[string]string{
			"en":    "Upgrades needed: 7 for 5 CVEs",
			"ko":    "업그레이드 7건으로 CVE 5개 해결",
			"ja":    "7 件のアップグレードで 5 件の CVE を修正",
			"zh-TW": "需要升級 7 項，可修正 5 個 CVE",
		}
		if !strings.Contains(r.stdout, wantSummary[lang]) {
			t.Errorf("%s: missing %q in %s", lang, wantSummary[lang], r.stdout)
		}
		lines := strings.Split(r.stdout, "\n")
		groups := [][]string{
			{"libc6", "libc-bin"},           // urgent
			{"openssl", "libssl3", "tar"},   // high
			{"curl", "libcurl4", "libfoo1"}, // normal
		}
		last := -1
		for gi, g := range groups {
			minRow, maxRow := 1<<30, -1
			for _, p := range g {
				i := rowOf(lines, p)
				if i < 0 {
					t.Errorf("%s: no table row for %s\n%s", lang, p, r.stdout)
					continue
				}
				minRow = min(minRow, i)
				maxRow = max(maxRow, i)
			}
			if minRow <= last {
				t.Errorf("%s: priority group %d starts at line %d, before the previous group ended (%d)\n%s", lang, gi, minRow, last, r.stdout)
			}
			last = maxRow
		}
	}
	if outputs["en"] == outputs["ko"] || outputs["en"] == outputs["ja"] {
		t.Error("table output is the same in different languages")
	}
	if !hasScript(outputs["ko"], unicode.Hangul) {
		t.Errorf("ko output has no Korean text:\n%s", outputs["ko"])
	}
	if !hasScript(outputs["ja"], unicode.Hiragana, unicode.Katakana) {
		t.Errorf("ja output has no Japanese kana:\n%s", outputs["ja"])
	}
}

// SCVE_LANG selects the language when --lang is not given.
func TestScanLanguageFromEnvironment(t *testing.T) {
	data := dataDir(t)
	h := hostCases[0]
	r := scve(t, cleanEnv(t, "SCVE_LANG=ko"), scanArgs(h, data)...)
	if r.code != 0 {
		t.Fatalf("exit %d stderr %s", r.code, r.stderr)
	}
	if !hasScript(r.stdout, unicode.Hangul) {
		t.Errorf("SCVE_LANG=ko output has no Korean text:\n%s", r.stdout)
	}
}

// ---------- doctor ----------

var statusRE = regexp.MustCompile(`\b(OK|WARN|FAIL)\b`)

func TestDoctorOfflineAllLanguages(t *testing.T) {
	data := dataDir(t)
	root := filepath.Join(hostsRoot, "debian12")
	counts := map[string]int{}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		r := scve(t, cleanEnv(t), "doctor", "--offline", "--root", root, "--data", data, "--lang", lang)
		if r.code == 2 {
			t.Fatalf("%s: usage error: %s", lang, r.stderr)
		}
		out := r.stdout + r.stderr
		n := 0
		for _, l := range strings.Split(out, "\n") {
			if statusRE.MatchString(l) {
				n++
			}
		}
		// supported OS, inventory, data dir writable, database present/age,
		// repositories, local caches: at least six checks without the network ones.
		if n < 6 {
			t.Errorf("%s: %d check lines, want at least 6:\n%s", lang, n, out)
		}
		counts[lang] = n
		switch lang {
		case "ko":
			if !hasScript(out, unicode.Hangul) {
				t.Errorf("ko doctor output has no Korean text:\n%s", out)
			}
		case "ja":
			if !hasScript(out, unicode.Hiragana, unicode.Katakana) {
				t.Errorf("ja doctor output has no Japanese kana:\n%s", out)
			}
		}
		// The fixture host is supported, its inventory and repositories are readable,
		// the data dir is writable and freshly imported: none of these may FAIL.
		if strings.Count(out, "FAIL") > 0 {
			t.Errorf("%s: unexpected FAIL on the debian12 fixture:\n%s", lang, out)
		}
	}
	if counts["en"] != counts["ko"] || counts["en"] != counts["ja"] || counts["en"] != counts["zh-TW"] {
		t.Errorf("check counts differ by language: %v", counts)
	}
}

func TestImportReleaseHint(t *testing.T) {
	data := t.TempDir()
	r := scve(t, cleanEnv(t), "db", "import", importSource(t), "--data", data, "--ecosystem", "Debian:11")
	if r.code != 0 {
		t.Fatal(r.stderr)
	}
	r = scve(t, cleanEnv(t), "scan", "--root", filepath.Join(hostsRoot, "debian12"), "--data", data, "--lang", "ko")
	if r.code != 3 || !strings.Contains(r.stderr, "scve db update") || !strings.Contains(r.stderr, "scve db import") {
		t.Fatalf("missing release hint: %+v", r)
	}
}
