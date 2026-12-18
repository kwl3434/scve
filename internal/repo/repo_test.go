package repo_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
)

var hostsDir = filepath.Join("..", "..", "testdata", "hosts")

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func byKey(rs []repo.Repo) map[string]repo.Repo {
	m := map[string]repo.Repo{}
	for _, r := range rs {
		m[r.URL+" "+r.Suite] = r
	}
	return m
}

func repoKeys(rs []repo.Repo) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.URL+" "+r.Suite)
	}
	sort.Strings(out)
	return out
}

// ---------- Classify (risk 14) ----------

func TestClassify(t *testing.T) {
	cases := []struct {
		url      string
		suffixes []string
		want     string
	}{
		{"http://10.1.2.3/debian", nil, "internal"},
		{"https://10.0.0.1:8443/repo", nil, "internal"},
		{"http://192.168.1.10/", nil, "internal"},
		{"http://172.16.0.1/", nil, "internal"},
		{"http://172.31.255.254/", nil, "internal"},
		{"http://172.32.0.1/", nil, "external"},
		{"http://[fd00::1]/repo", nil, "internal"},
		{"http://repo/debian", nil, "internal"},
		{"http://localhost/", nil, "internal"},
		{"http://REPO.CORP./x", nil, "internal"},
		{"http://mirror.local/debian", nil, "internal"},
		{"http://apt.example.internal/debian", nil, "internal"},
		{"http://yum.corp/rocky/9/BaseOS/x86_64/os/", nil, "internal"},
		{"http://pkgs.lan/", nil, "internal"},
		{"http://mirror.notlocal/", nil, "external"},
		{"http://pkg.example.com/", []string{"example.com"}, "internal"},
		{"http://badexample.com/", []string{"example.com"}, "external"},
		{"http://deb.debian.org/debian", nil, "external"},
		{"http://security.debian.org/debian-security", nil, "external"},
		{"http://archive.ubuntu.com/ubuntu", nil, "external"},
		{"https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9", nil, "external"},
		{"https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/", nil, "external"},
		{"https://cdn.redhat.com/content/dist/rhel9/9/x86_64/baseos/os", nil, "external"},
		{"http://8.8.8.8/repo", nil, "external"},
		{"http://[::1", nil, "unknown"},
		{"", nil, "unknown"},
	}
	for _, c := range cases {
		if got := repo.Classify(c.url, c.suffixes); got != c.want {
			t.Errorf("Classify(%q, %v) = %q, want %q", c.url, c.suffixes, got, c.want)
		}
	}
}

// ---------- ParseApt ----------

func TestParseAptFormats(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list"),
		"# deb http://commented.example.com/debian bookworm main\n"+
			"deb http://deb.debian.org/debian bookworm main contrib\n"+
			"\n")
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list.d", "a.list"),
		"deb [arch=amd64 signed-by=/usr/share/keyrings/corp.gpg] http://10.0.0.5/debian bookworm-security main\n")
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list.d", "b.sources"),
		"Types: deb\n"+
			"URIs: http://apt.corp/debian\n"+
			"Suites: bookworm bookworm-updates\n"+
			"Components: main non-free\n"+
			"Enabled: no\n"+
			"Signed-By: /usr/share/keyrings/corp.gpg\n")
	// Not *.list or *.sources: ignored by apt.
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list.d", "old.list.save"),
		"deb http://ignored.example.com/debian bookworm main\n")

	rs, err := repo.ParseApt(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"http://10.0.0.5/debian bookworm-security",
		"http://apt.corp/debian bookworm",
		"http://apt.corp/debian bookworm-updates",
		"http://deb.debian.org/debian bookworm",
	}
	if got := repoKeys(rs); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("repos = %v\n want %v", got, want)
	}
	m := byKey(rs)

	r := m["http://deb.debian.org/debian bookworm"]
	if r.Kind != "apt" || !r.Enabled || r.Location != "external" || strings.Join(r.Components, ",") != "main,contrib" ||
		filepath.ToSlash(r.File) != "etc/apt/sources.list" {
		t.Errorf("sources.list repo = %+v", r)
	}
	r = m["http://10.0.0.5/debian bookworm-security"]
	if r.Kind != "apt" || !r.Enabled || r.Location != "internal" || strings.Join(r.Components, ",") != "main" ||
		filepath.ToSlash(r.File) != "etc/apt/sources.list.d/a.list" {
		t.Errorf("a.list repo = %+v", r)
	}
	for _, suite := range []string{"bookworm", "bookworm-updates"} {
		r = m["http://apt.corp/debian "+suite]
		if r.Kind != "apt" || r.Enabled || r.Location != "internal" || strings.Join(r.Components, ",") != "main,non-free" ||
			filepath.ToSlash(r.File) != "etc/apt/sources.list.d/b.sources" {
			t.Errorf("b.sources %s repo = %+v", suite, r)
		}
	}
}

func TestParseAptNoFiles(t *testing.T) {
	rs, err := repo.ParseApt(t.TempDir())
	if err == nil && len(rs) != 0 {
		t.Errorf("got %v from an empty root", repoKeys(rs))
	}
}

func TestParseAptSymlinkOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	writeFile(t, filepath.Join(base, "outside", "evil.list"), "deb http://evil.example.com/debian bookworm main\n")
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list"), "deb http://deb.debian.org/debian bookworm main\n")
	link := filepath.Join(root, "etc", "apt", "sources.list.d", "evil.list")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "..", "..", "outside", "evil.list"), link); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	rs, err := repo.ParseApt(root)
	if err != nil {
		return
	}
	for _, r := range rs {
		if strings.Contains(r.URL, "evil.example.com") {
			t.Fatal("followed a symlink outside root")
		}
	}
}

func TestParseAptHosts(t *testing.T) {
	cases := []struct {
		host string
		want map[string]string // "url suite" -> location
	}{
		{"debian12", map[string]string{
			"http://deb.debian.org/debian bookworm":       "external",
			"http://apt.example.internal/debian bookworm": "internal",
		}},
		{"ubuntu2204", map[string]string{
			"http://archive.ubuntu.com/ubuntu jammy-updates": "external",
			"http://10.20.30.40/ubuntu jammy-updates":        "internal",
		}},
	}
	for _, c := range cases {
		rs, err := repo.ParseApt(filepath.Join(hostsDir, c.host))
		if err != nil {
			t.Fatalf("%s: %v", c.host, err)
		}
		if len(rs) != len(c.want) {
			t.Errorf("%s: repos = %v", c.host, repoKeys(rs))
		}
		for _, r := range rs {
			loc, ok := c.want[r.URL+" "+r.Suite]
			if !ok {
				t.Errorf("%s: unexpected repo %+v", c.host, r)
				continue
			}
			if r.Location != loc || !r.Enabled || r.Kind != "apt" || strings.Join(r.Components, ",") != "main" {
				t.Errorf("%s: repo %+v, want location %s, enabled, component main", c.host, r, loc)
			}
		}
	}
}

// ---------- ParseYum ----------

var yumVars = map[string]string{"releasever": "9", "basearch": "x86_64"}

func TestParseYum(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "yum.repos.d", "rocky.repo"), `[baseos]
name=Rocky Linux $releasever - BaseOS
mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever
#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/
gpgcheck=1
enabled=1

[devel]
name=Rocky Linux $releasever - Devel
baseurl=http://dl.rockylinux.org/pub/rocky/$releasever/devel/$basearch/os/
enabled=0
`)
	writeFile(t, filepath.Join(root, "etc", "yum.repos.d", "corp.repo"), `[corp-baseos]
name=Corp BaseOS
baseurl=http://yum.corp/rocky/$releasever/BaseOS/$basearch/os/
gpgcheck=1
`)
	writeFile(t, filepath.Join(root, "etc", "yum.repos.d", "epel.repo"), `[epel]
name=Extra Packages for Enterprise Linux $releasever - $basearch
metalink=https://mirrors.fedoraproject.org/metalink?repo=epel-$releasever&arch=$basearch
enabled=1
`)
	writeFile(t, filepath.Join(root, "etc", "yum.repos.d", "notes.txt"), "[ignored]\nbaseurl=http://ignored.example.com/\n")

	rs, err := repo.ParseYum(root, yumVars)
	if err != nil {
		t.Fatal(err)
	}
	type w struct {
		enabled  bool
		location string
		file     string
	}
	want := map[string]w{
		"https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9": {true, "external", "etc/yum.repos.d/rocky.repo"},
		"http://dl.rockylinux.org/pub/rocky/9/devel/x86_64/os/":               {false, "external", "etc/yum.repos.d/rocky.repo"},
		"http://yum.corp/rocky/9/BaseOS/x86_64/os/":                           {true, "internal", "etc/yum.repos.d/corp.repo"},
		"https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=x86_64":  {true, "external", "etc/yum.repos.d/epel.repo"},
	}
	if len(rs) != len(want) {
		t.Errorf("repos = %v", repoKeys(rs))
	}
	for _, r := range rs {
		ww, ok := want[r.URL]
		if !ok {
			t.Errorf("unexpected repo %+v", r)
			continue
		}
		if r.Kind != "yum" || r.Enabled != ww.enabled || r.Location != ww.location || filepath.ToSlash(r.File) != ww.file {
			t.Errorf("repo %+v, want %+v", r, ww)
		}
		if r.Suite != "" || len(r.Components) != 0 {
			t.Errorf("yum repo with apt-only fields: %+v", r)
		}
	}
}

func TestParseYumHost(t *testing.T) {
	rs, err := repo.ParseYum(filepath.Join(hostsDir, "rocky9"), yumVars)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]repo.Repo{}
	for _, r := range rs {
		got[r.URL] = r
	}
	if len(rs) != 3 {
		t.Errorf("repos = %v", repoKeys(rs))
	}
	if r, ok := got["https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9"]; !ok || !r.Enabled || r.Location != "external" {
		t.Errorf("baseos = %+v, %v", r, ok)
	}
	if r, ok := got["https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=extras-9"]; !ok || r.Enabled {
		t.Errorf("extras = %+v, %v (enabled=0)", r, ok)
	}
	// enabled is omitted in corp.repo: the default is enabled=1.
	if r, ok := got["http://yum.corp/rocky/9/BaseOS/x86_64/os/"]; !ok || !r.Enabled || r.Location != "internal" {
		t.Errorf("corp-baseos = %+v, %v", r, ok)
	}
}

// ---------- Indexes and Availability ----------

func aptIndex(t *testing.T, packages string, location string, enabled bool) *repo.Index {
	t.Helper()
	r := repo.Repo{Kind: "apt", URL: "http://" + location + ".example/debian", Suite: "bookworm",
		Components: []string{"main"}, Enabled: enabled, Location: location}
	idx, err := repo.LoadAptPackages(strings.NewReader(packages), r)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func pkgEntry(name, source, version string) string {
	s := "Package: " + name + "\n"
	if source != "" {
		s += "Source: " + source + "\n"
	}
	return s + "Version: " + version + "\nArchitecture: amd64\nFilename: pool/main/x/" + name + ".deb\n\n"
}

// Risk 15(a): a binary of the same source counts, versions compare by dpkg rules,
// disabled repositories do not count.
func TestAvailabilityApt(t *testing.T) {
	f := match.Finding{Package: "libc6", Source: "glibc", InstalledVersion: "2.36-9+deb12u7", ID: "DSA-9101-1", FixedVersion: "2.36-9+deb12u8"}

	sameSourceInternal := aptIndex(t, pkgEntry("libc-bin", "glibc", "2.36-9+deb12u10"), "internal", true)
	oldInternal := aptIndex(t, pkgEntry("libc6", "glibc", "2.36-9+deb12u7"), "internal", true)
	newExternal := aptIndex(t, pkgEntry("libc6", "glibc", "2.36-9+deb12u8"), "external", true)
	disabledInternal := aptIndex(t, pkgEntry("libc6", "glibc", "2.36-9+deb12u9"), "internal", false)
	oldExternal := aptIndex(t, pkgEntry("libc6", "glibc", "2.36-9+deb12u7"), "external", true)
	otherSource := aptIndex(t, pkgEntry("libc6-other", "eglibc", "9.9-9"), "internal", true)

	cases := []struct {
		name    string
		f       match.Finding
		indexes []*repo.Index
		want    string
	}{
		{"binary of same source in internal (u10 > u8)", f, []*repo.Index{sameSourceInternal}, "fixable-internal"},
		{"internal old, external new", f, []*repo.Index{oldInternal, newExternal}, "fixable-external"},
		{"disabled internal ignored", f, []*repo.Index{disabledInternal, oldInternal, newExternal}, "fixable-external"},
		{"internal wins over external", f, []*repo.Index{newExternal, sameSourceInternal}, "fixable-internal"},
		{"nobody offers the fix", f, []*repo.Index{oldInternal, oldExternal}, "needs-import"},
		{"only disabled offers the fix", f, []*repo.Index{disabledInternal}, "needs-import"},
		{"other source does not count", f, []*repo.Index{otherSource}, "needs-import"},
		{"no indexes at all", f, nil, "needs-import"},
		{"no fixed version (risk 8 last_affected)", match.Finding{Package: "libfoo1", Source: "foo", InstalledVersion: "1.2-3+b1", ID: "DEBIAN-CVE-2026-90030"},
			[]*repo.Index{sameSourceInternal, newExternal}, "no-fix"},
	}
	for _, c := range cases {
		if got := repo.Availability(c.f, "Debian:12", c.indexes); got != c.want {
			t.Errorf("%s: Availability = %q, want %q", c.name, got, c.want)
		}
	}
}

// A finding whose package is its own source (Source empty) still matches other binaries of that source.
func TestAvailabilityAptSourceEqualsPackage(t *testing.T) {
	f := match.Finding{Package: "openssl", InstalledVersion: "3.0.2-0ubuntu1.15", ID: "USN-9202-1", FixedVersion: "3.0.2-0ubuntu1.16"}
	idx := aptIndex(t, pkgEntry("libssl3", "openssl", "3.0.2-0ubuntu1.16"), "internal", true)
	if got := repo.Availability(f, "Ubuntu:22.04:LTS", []*repo.Index{idx}); got != "fixable-internal" {
		t.Errorf("Availability = %q, want fixable-internal", got)
	}
}

// "Source: name (version)" in a Packages file must not break parsing; the binary version is offered.
func TestAvailabilityAptSourceWithVersion(t *testing.T) {
	f := match.Finding{Package: "libfoo1", Source: "foo", InstalledVersion: "1.2-3", ID: "X", FixedVersion: "1.2-4"}
	idx := aptIndex(t, pkgEntry("libfoo1", "foo (1.2-4)", "1.2-4+b1"), "external", true)
	if got := repo.Availability(f, "Debian:12", []*repo.Index{idx}); got != "fixable-external" {
		t.Errorf("Availability = %q, want fixable-external", got)
	}
}

const primaryXML = `<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="2">
<package type="rpm">
  <name>openssl-libs</name>
  <arch>x86_64</arch>
  <version epoch="1" ver="3.2.2" rel="6.el9_5"/>
  <format><rpm:sourcerpm>openssl-3.2.2-6.el9_5.src.rpm</rpm:sourcerpm></format>
</package>
<package type="rpm">
  <name>glibc</name>
  <arch>x86_64</arch>
  <version epoch="0" ver="3.2.2" rel="6.el9_5"/>
  <format><rpm:sourcerpm>glibc-3.2.2-6.el9_5.src.rpm</rpm:sourcerpm></format>
</package>
</metadata>
`

func TestAvailabilityYumEpoch(t *testing.T) {
	r := repo.Repo{Kind: "yum", URL: "http://yum.corp/rocky/9/BaseOS/x86_64/os/", Enabled: true, Location: "internal"}
	idx, err := repo.LoadYumPrimary(strings.NewReader(primaryXML), r)
	if err != nil {
		t.Fatal(err)
	}
	ok := match.Finding{Package: "openssl-libs", Source: "openssl", ID: "RLSA-2026:9101", FixedVersion: "1:3.2.2-6.el9_5"}
	if got := repo.Availability(ok, "Rocky Linux:9", []*repo.Index{idx}); got != "fixable-internal" {
		t.Errorf("openssl-libs: %q, want fixable-internal", got)
	}
	// Same version-release but epoch 0 < 1: not a fix.
	low := match.Finding{Package: "glibc", ID: "X", FixedVersion: "1:3.2.2-6.el9_5"}
	if got := repo.Availability(low, "Rocky Linux:9", []*repo.Index{idx}); got != "needs-import" {
		t.Errorf("glibc: %q, want needs-import (epoch 0 < 1)", got)
	}
}

func TestLoadYumPrimaryInvalid(t *testing.T) {
	r := repo.Repo{Kind: "yum", URL: "http://yum.corp/", Enabled: true, Location: "internal"}
	if _, err := repo.LoadYumPrimary(strings.NewReader("<metadata><package>"), r); err == nil {
		t.Error("want error for truncated XML")
	}
}

// Host caches: LocalIndexes must tie each cache file to its repository so the location is known.
func TestLocalIndexesHosts(t *testing.T) {
	type c struct {
		pkg, src, fixed, want string
	}
	cases := []struct {
		host  string
		eco   string
		repos func(root string) ([]repo.Repo, error)
		fs    []c
	}{
		{"debian12", "Debian:12", repo.ParseApt, []c{
			{"libc6", "glibc", "2.36-9+deb12u8", "fixable-internal"},
			{"libc-bin", "glibc", "2.36-9+deb12u8", "fixable-internal"},
			{"openssl", "", "3.0.13-1~deb12u1", "fixable-internal"},
			{"libssl3", "openssl", "3.0.13-1~deb12u1", "fixable-internal"},
			{"curl", "", "7.88.1-10+deb12u6", "fixable-external"},
			{"libcurl4", "curl", "7.88.1-10+deb12u6", "fixable-external"},
			{"tar", "", "1.34+dfsg-1.2+deb12u2", "needs-import"},
			{"libfoo1", "foo", "", "no-fix"},
		}},
		{"ubuntu2204", "Ubuntu:22.04:LTS", repo.ParseApt, []c{
			{"libc6", "glibc", "2.35-0ubuntu3.10", "fixable-external"},
			{"openssl", "", "3.0.2-0ubuntu1.16", "fixable-internal"},
			{"libssl3", "openssl", "3.0.2-0ubuntu1.16", "fixable-internal"},
			{"sudo", "", "1.9.9-1ubuntu2.5", "needs-import"},
		}},
		{"rocky9", "Rocky Linux:9", func(root string) ([]repo.Repo, error) { return repo.ParseYum(root, yumVars) }, []c{
			{"openssl", "", "1:3.2.2-6.el9_5", "fixable-internal"},
			{"openssl-libs", "openssl", "1:3.2.2-6.el9_5", "fixable-internal"},
			{"glibc", "", "2.34-100.el9_4.2", "fixable-external"},
			{"glibc-common", "glibc", "2.34-100.el9_4.2", "fixable-external"},
			{"python3.9", "", "3.9.18-3.el9_4.1", "needs-import"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			root := filepath.Join(hostsDir, tc.host)
			rs, err := tc.repos(root)
			if err != nil {
				t.Fatal(err)
			}
			idx, notes, err := repo.LocalIndexes(root, rs)
			if err != nil {
				t.Fatal(err)
			}
			if len(idx) != 2 {
				t.Errorf("got %d indexes, want 2 (notes: %v)", len(idx), notes)
			}
			for _, f := range tc.fs {
				fd := match.Finding{Package: f.pkg, Source: f.src, ID: "X", FixedVersion: f.fixed}
				if got := repo.Availability(fd, tc.eco, idx); got != f.want {
					t.Errorf("%s: Availability = %q, want %q", f.pkg, got, f.want)
				}
			}
		})
	}
}

func TestLocalIndexesZstSkippedWithNote(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "yum.repos.d", "rocky.repo"),
		"[baseos]\nbaseurl=http://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\nenabled=1\n")
	writeFile(t, filepath.Join(root, "var", "cache", "dnf", "baseos-0123456789abcdef", "repodata",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-primary.xml.zst"), "(zstd placeholder, not real data)")
	rs, err := repo.ParseYum(root, yumVars)
	if err != nil {
		t.Fatal(err)
	}
	idx, notes, err := repo.LocalIndexes(root, rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 0 {
		t.Errorf("got %d indexes from a .zst-only cache", len(idx))
	}
	if len(notes) == 0 {
		t.Error("want a note about the skipped .zst cache file")
	}
}

func TestLocalIndexesNoCache(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc", "apt", "sources.list"), "deb http://deb.debian.org/debian bookworm main\n")
	rs, err := repo.ParseApt(root)
	if err != nil {
		t.Fatal(err)
	}
	idx, _, err := repo.LocalIndexes(root, rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 0 {
		t.Errorf("got %d indexes without caches", len(idx))
	}
	f := match.Finding{Package: "libc6", Source: "glibc", ID: "X", FixedVersion: "2.36-9+deb12u8"}
	if got := repo.Availability(f, "Debian:12", idx); got != "needs-import" {
		t.Errorf("Availability = %q, want needs-import", got)
	}
}
