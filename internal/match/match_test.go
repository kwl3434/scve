package match_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

// ---------- CompareVersions ----------

func TestCompareVersionsDpkg(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{"Debian:12", "1:1.0-1", "2.0-1", 1},                      // epoch wins
		{"Debian:12", "0:2.36-9", "2.36-9", 0},                    // epoch 0 is the default
		{"Debian:12", "1.0~rc1-1", "1.0-1", -1},                   // ~ sorts before everything
		{"Debian:12", "1.0-1~bpo12+1", "1.0-1", -1},               // ~ inside the revision
		{"Debian:12", "2.36-9+deb12u10", "2.36-9+deb12u8", 1},     // numeric, not string, order
		{"Debian:12", "2.36-9+deb12u7", "2.36-9+deb12u7", 0},      //
		{"Debian:12", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1", -1}, //
		{"Debian:12", "1.2-3+b1", "1.2-3", 1},                     // binNMU is newer
		{"Ubuntu:22.04:LTS", "2.35-0ubuntu3.10", "2.35-0ubuntu3.9", 1},
		{"Ubuntu:22.04:LTS", "3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.16", -1},
	}
	for _, c := range cases {
		got, err := match.CompareVersions(c.eco, c.a, c.b)
		if err != nil {
			t.Errorf("CompareVersions(%q, %q, %q) error: %v", c.eco, c.a, c.b, err)
			continue
		}
		if got != c.want {
			t.Errorf("CompareVersions(%q, %q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		rev, err := match.CompareVersions(c.eco, c.b, c.a)
		if err == nil && rev != -c.want {
			t.Errorf("CompareVersions(%q, %q, %q) = %d, want %d", c.eco, c.b, c.a, rev, -c.want)
		}
	}
}

func TestCompareVersionsRPM(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{"Rocky Linux:9", "1:3.0.7-27.el9", "3.2.2-6.el9_5", 1}, // epoch wins
		{"Rocky Linux:9", "0:1.0-1.el9", "1.0-1.el9", 0},        // missing epoch is 0
		{"Rocky Linux:9", "1.0-1.el9", "1.0-1.el9_5", -1},
		{"Rocky Linux:9", "3.0~beta-1.el9", "3.0-1.el9", -1}, // rpm tilde
		{"Rocky Linux:9", "0:2.34-100.el9", "2.34-100.el9_4.2", -1},
		{"Rocky Linux:9", "2.34-100.el9_4.1", "2.34-100.el9_4.2", -1},
		{"Rocky Linux:9", "1:3.2.2-6.el9_5", "1:3.2.2-6.el9_5", 0},
		{"Rocky Linux:9", "3.9.18-3.el9", "3.9.18-3.el9_4.1", -1},
		{"AlmaLinux:9", "1:3.0.7-27.el9", "1:3.2.2-6.el9_5", -1},
		{"AlmaLinux:9", "1.10-1.el9", "1.9-1.el9", 1}, // numeric segments
		{"Red Hat:enterprise_linux:9::baseos", "0:5.14.0-427.13.1.el9_4", "5.14.0-427.20.1.el9_4", -1},
	}
	for _, c := range cases {
		got, err := match.CompareVersions(c.eco, c.a, c.b)
		if err != nil {
			t.Errorf("CompareVersions(%q, %q, %q) error: %v", c.eco, c.a, c.b, err)
			continue
		}
		if got != c.want {
			t.Errorf("CompareVersions(%q, %q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
	}
}

func TestCompareVersionsUnknownEcosystem(t *testing.T) {
	if _, err := match.CompareVersions("NoSuchEcosystem:1", "1.0", "2.0"); err == nil {
		t.Error("want error for an unsupported ecosystem")
	}
}

// ---------- helpers ----------

type event = map[string]string

func rangeAffected(eco, name string, events ...event) map[string]any {
	return map[string]any{
		"package": map[string]string{"ecosystem": eco, "name": name},
		"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": events}},
	}
}

type recOpt func(map[string]any)

func withAliases(a ...string) recOpt { return func(m map[string]any) { m["aliases"] = a } }
func withdrawn() recOpt              { return func(m map[string]any) { m["withdrawn"] = "2026-12-11T00:00:00Z" } }
func withCVSS(vector string) recOpt {
	return func(m map[string]any) {
		m["severity"] = []map[string]string{{"type": "CVSS_V3", "score": vector}}
	}
}

func record(id string, affected []map[string]any, opts ...recOpt) string {
	m := map[string]any{
		"schema_version": "1.6.0",
		"id":             id,
		"modified":       "2026-12-10T00:00:00Z",
		"published":      "2026-12-09T00:00:00Z",
		"affected":       affected,
	}
	for _, o := range opts {
		o(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func newDB(t *testing.T, recs ...string) *vulndb.DB {
	t.Helper()
	db := vulndb.New()
	for _, r := range recs {
		if err := db.AddOSV(strings.NewReader(r)); err != nil {
			t.Fatalf("AddOSV: %v", err)
		}
	}
	return db
}

var (
	debian12 = inventory.OS{ID: "debian", VersionID: "12", VersionCodename: "bookworm"}
	ubuntu   = inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "22.04", VersionCodename: "jammy"}
	rocky9   = inventory.OS{ID: "rocky", IDLike: "rhel centos fedora", VersionID: "9.4"}
	alma9    = inventory.OS{ID: "almalinux", IDLike: "rhel centos fedora", VersionID: "9.4"}
)

func deb(name, version, src, srcVersion string) inventory.Package {
	if src == "" {
		src = name
	}
	if srcVersion == "" {
		srcVersion = version
	}
	return inventory.Package{Name: name, Version: version, Arch: "amd64", SourceName: src, SourceVersion: srcVersion, Manager: "dpkg"}
}

func run(t *testing.T, o inventory.OS, pkgs []inventory.Package, db *vulndb.DB, kev map[string]vulndb.KEV, epss map[string]float64) []match.Finding {
	t.Helper()
	fs, err := match.Match(o, pkgs, db, kev, epss)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return fs
}

func keys(fs []match.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Package+"/"+f.ID)
	}
	sort.Strings(out)
	return out
}

func only(t *testing.T, fs []match.Finding) match.Finding {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("got %d findings %v, want 1", len(fs), keys(fs))
	}
	return fs[0]
}

// ---------- Match ----------

// Risk 4: Debian advisories name the source package and compare the source version.
func TestMatchDebianSourceNameAndSourceVersion(t *testing.T) {
	db := newDB(t, record("DEBIAN-CVE-2026-0030",
		[]map[string]any{rangeAffected("Debian:12", "foo", event{"introduced": "0"}, event{"last_affected": "1.2-3"})},
		withAliases("CVE-2026-0030")))
	f := only(t, run(t, debian12, []inventory.Package{deb("libfoo1", "1.2-3+b1", "foo", "1.2-3")}, db, nil, nil))
	if f.Package != "libfoo1" || f.Source != "foo" || f.InstalledVersion != "1.2-3+b1" || f.ID != "CVE-2026-0030" {
		t.Errorf("finding = %+v", f)
	}
	if f.FixedVersion != "" {
		t.Errorf("FixedVersion = %q, want empty (last_affected only)", f.FixedVersion)
	}
	if strings.Join(f.Advisories, ",") != "DEBIAN-CVE-2026-0030" {
		t.Errorf("Advisories = %v", f.Advisories)
	}
}

// Risk 8: "fixed" excludes the version, "last_affected" includes it.
func TestMatchFixedVersusLastAffected(t *testing.T) {
	fixedDB := newDB(t, record("DSA-1-1",
		[]map[string]any{rangeAffected("Debian:12", "glibc", event{"introduced": "0"}, event{"fixed": "2.36-9+deb12u7"})}))
	lastDB := newDB(t, record("DSA-2-1",
		[]map[string]any{rangeAffected("Debian:12", "glibc", event{"introduced": "0"}, event{"last_affected": "2.36-9+deb12u4"})}))
	cases := []struct {
		name      string
		db        *vulndb.DB
		installed string
		affected  bool
		fixed     string
	}{
		{"equal to fixed", fixedDB, "2.36-9+deb12u7", false, ""},
		{"below fixed", fixedDB, "2.36-9+deb12u6", true, "2.36-9+deb12u7"},
		{"equal to last_affected", lastDB, "2.36-9+deb12u4", true, ""},
		{"above last_affected", lastDB, "2.36-9+deb12u5", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := run(t, debian12, []inventory.Package{deb("libc6", c.installed, "glibc", "")}, c.db, nil, nil)
			if !c.affected {
				if len(fs) != 0 {
					t.Errorf("got %v, want none", keys(fs))
				}
				return
			}
			f := only(t, fs)
			if f.FixedVersion != c.fixed {
				t.Errorf("FixedVersion = %q, want %q", f.FixedVersion, c.fixed)
			}
		})
	}
}

// Risk 9: several introduced/fixed pairs; FixedVersion is the lowest fixed above the installed version.
func TestMatchMultipleIntroducedFixedPairs(t *testing.T) {
	db := newDB(t, record("DEBIAN-CVE-2026-0040", []map[string]any{rangeAffected("Debian:12", "glibc",
		event{"introduced": "0"}, event{"fixed": "2.36-9+deb12u3"},
		event{"introduced": "2.36-9+deb12u5"}, event{"fixed": "2.36-9+deb12u8"})}))
	cases := []struct {
		installed string
		fixed     string // "" = not affected
	}{
		{"2.36-9+deb12u2", "2.36-9+deb12u3"},
		{"2.36-9+deb12u3", ""},
		{"2.36-9+deb12u4", ""},
		{"2.36-9+deb12u5", "2.36-9+deb12u8"},
		{"2.36-9+deb12u6", "2.36-9+deb12u8"},
		{"2.36-9+deb12u10", ""},
	}
	for _, c := range cases {
		fs := run(t, debian12, []inventory.Package{deb("libc6", c.installed, "glibc", "")}, db, nil, nil)
		if c.fixed == "" {
			if len(fs) != 0 {
				t.Errorf("installed %s: got %v, want none", c.installed, keys(fs))
			}
			continue
		}
		if len(fs) != 1 || fs[0].FixedVersion != c.fixed {
			t.Errorf("installed %s: got %+v, want one finding fixed in %s", c.installed, fs, c.fixed)
		}
	}
}

// Two separate ranges in one affected entry: same rule as above.
func TestMatchTwoRanges(t *testing.T) {
	aff := map[string]any{
		"package": map[string]string{"ecosystem": "Debian:12", "name": "curl"},
		"ranges": []map[string]any{
			{"type": "ECOSYSTEM", "events": []event{{"introduced": "8.0.0-1"}, {"fixed": "8.5.0-2"}}},
			{"type": "ECOSYSTEM", "events": []event{{"introduced": "0"}, {"fixed": "7.88.1-10+deb12u6"}}},
		},
	}
	db := newDB(t, record("DEBIAN-CVE-2026-0041", []map[string]any{aff}))
	f := only(t, run(t, debian12, []inventory.Package{deb("curl", "7.88.1-10+deb12u5", "", "")}, db, nil, nil))
	if f.FixedVersion != "7.88.1-10+deb12u6" {
		t.Errorf("FixedVersion = %q, want 7.88.1-10+deb12u6", f.FixedVersion)
	}
	f = only(t, run(t, debian12, []inventory.Package{deb("curl", "8.1.0-1", "", "")}, db, nil, nil))
	if f.FixedVersion != "8.5.0-2" {
		t.Errorf("FixedVersion = %q, want 8.5.0-2", f.FixedVersion)
	}
	if fs := run(t, debian12, []inventory.Package{deb("curl", "7.99.0-1", "", "")}, db, nil, nil); len(fs) != 0 {
		t.Errorf("7.99.0-1 is between the ranges, got %v", keys(fs))
	}
}

func TestMatchIntroducedNonZero(t *testing.T) {
	db := newDB(t, record("DSA-3-1",
		[]map[string]any{rangeAffected("Debian:12", "tar", event{"introduced": "1.34+dfsg-1.2"}, event{"fixed": "1.34+dfsg-1.2+deb12u2"})}))
	if fs := run(t, debian12, []inventory.Package{deb("tar", "1.34+dfsg-1.1", "", "")}, db, nil, nil); len(fs) != 0 {
		t.Errorf("below introduced: got %v", keys(fs))
	}
	if fs := run(t, debian12, []inventory.Package{deb("tar", "1.34+dfsg-1.2", "", "")}, db, nil, nil); len(fs) != 1 {
		t.Errorf("equal to introduced: got %v, want 1", keys(fs))
	}
}

func TestMatchVersionsList(t *testing.T) {
	aff := map[string]any{
		"package":  map[string]string{"ecosystem": "Debian:12", "name": "foo"},
		"versions": []string{"1.0-1", "1.0-3"},
	}
	db := newDB(t, record("DEBIAN-CVE-2026-0050", []map[string]any{aff}))
	if f := only(t, run(t, debian12, []inventory.Package{deb("foo", "1.0-3", "", "")}, db, nil, nil)); f.FixedVersion != "" {
		t.Errorf("FixedVersion = %q, want empty", f.FixedVersion)
	}
	if fs := run(t, debian12, []inventory.Package{deb("foo", "1.0-2", "", "")}, db, nil, nil); len(fs) != 0 {
		t.Errorf("1.0-2 is not listed: got %v", keys(fs))
	}
}

func TestMatchGitRangeIgnored(t *testing.T) {
	aff := map[string]any{
		"package": map[string]string{"ecosystem": "Debian:12", "name": "foo"},
		"ranges": []map[string]any{{"type": "GIT", "repo": "https://example.org/foo.git",
			"events": []event{{"introduced": "0"}, {"fixed": "0123456789abcdef0123456789abcdef01234567"}}}},
	}
	db := newDB(t, record("DEBIAN-CVE-2026-0051", []map[string]any{aff}))
	if fs := run(t, debian12, []inventory.Package{deb("foo", "1.0-1", "", "")}, db, nil, nil); len(fs) != 0 {
		t.Errorf("GIT range must not match a package version: got %v", keys(fs))
	}
}

// Risk 7: the ecosystem release must match exactly.
func TestMatchEcosystemReleaseExact(t *testing.T) {
	db := newDB(t,
		record("DSA-11-1", []map[string]any{rangeAffected("Debian:11", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
		record("DSA-12-1", []map[string]any{rangeAffected("Debian", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
		record("DSA-13-1", []map[string]any{rangeAffected("Debian:12", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
		record("USN-1-1", []map[string]any{rangeAffected("Ubuntu:22.04", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
		record("USN-2-1", []map[string]any{rangeAffected("Ubuntu:20.04:LTS", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
		record("USN-3-1", []map[string]any{rangeAffected("Ubuntu:22.04:LTS", "glibc", event{"introduced": "0"}, event{"fixed": "9:9-9"})}),
	)
	pk := []inventory.Package{deb("libc6", "2.36-9+deb12u7", "glibc", "")}
	if got := strings.Join(keys(run(t, debian12, pk, db, nil, nil)), ","); got != "libc6/DSA-13-1" {
		t.Errorf("Debian 12: %s", got)
	}
	pk = []inventory.Package{deb("libc6", "2.35-0ubuntu3.9", "glibc", "")}
	if got := strings.Join(keys(run(t, ubuntu, pk, db, nil, nil)), ","); got != "libc6/USN-3-1" {
		t.Errorf("Ubuntu 22.04: %s", got)
	}
}

func TestMatchUbuntuNumericRevision(t *testing.T) {
	db := newDB(t, record("USN-9201-1",
		[]map[string]any{rangeAffected("Ubuntu:22.04:LTS", "glibc", event{"introduced": "0"}, event{"fixed": "2.35-0ubuntu3.10"})}))
	for installed, want := range map[string]int{"2.35-0ubuntu3.9": 1, "2.35-0ubuntu3.10": 0, "2.35-0ubuntu3.11": 0} {
		if fs := run(t, ubuntu, []inventory.Package{deb("libc6", installed, "glibc", "")}, db, nil, nil); len(fs) != want {
			t.Errorf("installed %s: %d findings, want %d", installed, len(fs), want)
		}
	}
}

// Risk 3: SOURCERPM has no epoch. The installed source must keep the binary epoch.
func TestMatchRPMSourceEpochNoFalsePositive(t *testing.T) {
	db := newDB(t, record("RLSA-2024:6783",
		[]map[string]any{rangeAffected("Rocky Linux:9", "openssl", event{"introduced": "0"}, event{"fixed": "1:3.2.2-6.el9_5"})}))
	pkgs, err := inventory.ParseRPMList(strings.NewReader("openssl-libs\t1:3.2.2-6.el9_5\tx86_64\topenssl-3.2.2-6.el9_5.src.rpm\n"))
	if err != nil {
		t.Fatal(err)
	}
	if fs := run(t, rocky9, pkgs, db, nil, nil); len(fs) != 0 {
		t.Errorf("fixed version installed, got %+v", fs)
	}
	pkgs, err = inventory.ParseRPMList(strings.NewReader("openssl-libs\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := only(t, run(t, rocky9, pkgs, db, nil, nil))
	if f.Package != "openssl-libs" || f.Source != "openssl" || f.InstalledVersion != "1:3.0.7-27.el9" || f.FixedVersion != "1:3.2.2-6.el9_5" {
		t.Errorf("finding = %+v", f)
	}
}

// Risk 5: AlmaLinux OSV data names binary packages (ALSA-2024:9333 lists openssl-libs).
func TestMatchAlmaLinuxBinaryName(t *testing.T) {
	db := newDB(t, record("ALSA-2024:9333",
		[]map[string]any{rangeAffected("AlmaLinux:9", "openssl-libs", event{"introduced": "0"}, event{"fixed": "1:3.2.2-6.el9_5"})}))
	pkgs, err := inventory.ParseRPMList(strings.NewReader("openssl-libs\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := only(t, run(t, alma9, pkgs, db, nil, nil))
	if f.Package != "openssl-libs" || f.ID != "ALSA-2024:9333" || f.FixedVersion != "1:3.2.2-6.el9_5" {
		t.Errorf("finding = %+v", f)
	}
}

// Risk 6: a record listing both the source and a binary name must not produce duplicates.
func TestMatchOneFindingPerPackageAndCVE(t *testing.T) {
	events := []event{{"introduced": "0"}, {"fixed": "1:3.2.2-6.el9_5"}}
	db := newDB(t, record("RLSA-2026:0006", []map[string]any{
		rangeAffected("Rocky Linux:9", "openssl", events...),
		rangeAffected("Rocky Linux:9", "openssl-libs", events...),
	}, withAliases("CVE-2026-0006")))
	pkgs, err := inventory.ParseRPMList(strings.NewReader(
		"openssl\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
			"openssl-libs\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n"))
	if err != nil {
		t.Fatal(err)
	}
	fs := run(t, rocky9, pkgs, db, nil, nil)
	if got := strings.Join(keys(fs), ","); got != "openssl-libs/CVE-2026-0006,openssl/CVE-2026-0006" {
		t.Errorf("findings = %s", got)
	}
}

func TestMatchSameRecordTwoAffectedEntriesForOnePackage(t *testing.T) {
	db := newDB(t, record("DSA-7-1", []map[string]any{
		rangeAffected("Debian:12", "glibc", event{"introduced": "0"}, event{"fixed": "2.36-9+deb12u8"}),
		rangeAffected("Debian:12", "glibc", event{"introduced": "2.36-9+deb12u1"}, event{"fixed": "2.36-9+deb12u9"}),
	}))
	fs := run(t, debian12, []inventory.Package{deb("libc6", "2.36-9+deb12u7", "glibc", "")}, db, nil, nil)
	if len(fs) != 1 {
		t.Errorf("got %v, want one finding per (package, ID)", keys(fs))
	}
}

func TestMatchWithdrawnIgnored(t *testing.T) {
	db := newDB(t, record("DEBIAN-CVE-2026-0060",
		[]map[string]any{rangeAffected("Debian:12", "zlib", event{"introduced": "0"}, event{"fixed": "1:1.3-1"})}, withdrawn()))
	if fs := run(t, debian12, []inventory.Package{deb("zlib1g", "1:1.2.13.dfsg-1", "zlib", "")}, db, nil, nil); len(fs) != 0 {
		t.Errorf("withdrawn record matched: %v", keys(fs))
	}
}

func TestMatchMergeAdvisories(t *testing.T) {
	affected := func(fix string) []map[string]any {
		return []map[string]any{rangeAffected("Debian:12", "foo", event{"introduced": "0"}, event{"fixed": fix})}
	}
	db := newDB(t,
		record("DSA-10-1", affected("1.9"), withAliases("CVE-2026-0010")),
		record("DEBIAN-CVE-2026-0010", affected("1.10"), withCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
		record("DSA-11-1", affected("1.0"), withAliases("CVE-2026-0010")))
	p := deb("foo", "1.0", "", "")
	f := only(t, run(t, debian12, []inventory.Package{p, p}, db, nil, nil))
	if f.ID != "CVE-2026-0010" || strings.Join(f.Advisories, ",") != "DEBIAN-CVE-2026-0010,DSA-10-1" || f.FixedVersion != "1.10" || f.Priority != "high" {
		t.Fatalf("merged finding = %+v", f)
	}
}

func TestMatchNoCVE(t *testing.T) {
	db := newDB(t, record("DSA-9-1", []map[string]any{rangeAffected("Debian:12", "foo", event{"introduced": "0"})}, withAliases("GHSA-xxxx-yyyy-zzzz")))
	f := only(t, run(t, debian12, []inventory.Package{deb("foo", "1.0", "", "")}, db, nil, nil))
	if f.ID != "DSA-9-1" || strings.Join(f.Advisories, ",") != f.ID || f.FixedVersion != "" {
		t.Fatalf("fallback finding = %+v", f)
	}
}

func TestMatchSeparateCVEsAndRisk(t *testing.T) {
	db := newDB(t, record("DSA-9101-1",
		[]map[string]any{rangeAffected("Debian:12", "glibc", event{"introduced": "0"}, event{"fixed": "2.36-9+deb12u8"})},
		withAliases("CVE-2026-90002", "GHSA-xxxx-yyyy-zzzz", "CVE-2026-90001", "CVE-2026-90002")))
	kev := map[string]vulndb.KEV{"CVE-2026-90002": {DateAdded: "2026-12-15", DueDate: "2027-01-05", Ransomware: "Unknown"}}
	epss := map[string]float64{"CVE-2026-90001": 0.02, "CVE-2026-90002": 0.5}
	before := time.Now()
	fs := run(t, debian12, []inventory.Package{deb("libc6", "2.36-9+deb12u7", "glibc", "")}, db, kev, epss)
	after := time.Now()
	if len(fs) != 2 {
		t.Fatalf("expected two CVEs, got %v", keys(fs))
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
	if fs[0].ID != "CVE-2026-90001" || fs[0].KEV || fs[0].EPSS != 0.02 || fs[0].Priority != "normal" {
		t.Errorf("first CVE = %+v", fs[0])
	}
	f := fs[1]
	if f.ID != "CVE-2026-90002" || strings.Join(f.Advisories, ",") != "DSA-9101-1" {
		t.Errorf("second CVE = %+v", f)
	}
	if !f.KEV || f.EPSS != 0.5 {
		t.Errorf("KEV=%v EPSS=%v, want true 0.5", f.KEV, f.EPSS)
	}
	if f.Priority != "urgent" {
		t.Errorf("Priority = %q, want urgent", f.Priority)
	}
	if f.Due.Before(before.Add(24*time.Hour)) || f.Due.After(after.Add(24*time.Hour)) {
		t.Errorf("Due = %v, want now+24h", f.Due)
	}
	if f.Package != "libc6" || f.Source != "glibc" || f.InstalledVersion != "2.36-9+deb12u7" || f.FixedVersion != "2.36-9+deb12u8" {
		t.Errorf("finding = %+v", f)
	}
}

func TestMatchCVEIDRecord(t *testing.T) {
	db := newDB(t, record("CVE-2026-0070",
		[]map[string]any{rangeAffected("Debian:12", "foo", event{"introduced": "0"}, event{"fixed": "2.0-1"})}))
	f := only(t, run(t, debian12, []inventory.Package{deb("foo", "1.0-1", "", "")}, db,
		map[string]vulndb.KEV{"CVE-2026-0070": {}}, nil))
	if strings.Join(f.Advisories, ",") != "CVE-2026-0070" || !f.KEV {
		t.Errorf("Advisories = %v KEV = %v", f.Advisories, f.KEV)
	}
	if f.Source != "" {
		t.Errorf("Source = %q, want empty when equal to the package", f.Source)
	}
}

func TestMatchPriorityFromEPSSAndCVSS(t *testing.T) {
	db := newDB(t,
		record("DEBIAN-CVE-2026-0080", []map[string]any{rangeAffected("Debian:12", "a", event{"introduced": "0"}, event{"fixed": "2.0-1"})},
			withAliases("CVE-2026-0080")),
		record("DEBIAN-CVE-2026-0081", []map[string]any{rangeAffected("Debian:12", "b", event{"introduced": "0"}, event{"fixed": "2.0-1"})},
			withAliases("CVE-2026-0081"), withCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")), // base 9.8
		record("DEBIAN-CVE-2026-0082", []map[string]any{rangeAffected("Debian:12", "c", event{"introduced": "0"}, event{"fixed": "2.0-1"})},
			withAliases("CVE-2026-0082"), withCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")), // base 6.5
	)
	epss := map[string]float64{"CVE-2026-0080": 0.1, "CVE-2026-0081": 0.001, "CVE-2026-0082": 0.0999}
	pkgs := []inventory.Package{deb("a", "1.0-1", "", ""), deb("b", "1.0-1", "", ""), deb("c", "1.0-1", "", "")}
	before := time.Now()
	fs := run(t, debian12, pkgs, db, nil, epss)
	after := time.Now()
	want := map[string]struct {
		prio string
		due  time.Duration
	}{
		"a": {"high", 7 * 24 * time.Hour},
		"b": {"high", 7 * 24 * time.Hour},
		"c": {"normal", 30 * 24 * time.Hour},
	}
	if len(fs) != 3 {
		t.Fatalf("got %v", keys(fs))
	}
	for _, f := range fs {
		w := want[f.Package]
		if f.Priority != w.prio {
			t.Errorf("%s: Priority = %q, want %q", f.Package, f.Priority, w.prio)
		}
		if f.Due.Before(before.Add(w.due)) || f.Due.After(after.Add(w.due)) {
			t.Errorf("%s: Due = %v, want now+%v", f.Package, f.Due, w.due)
		}
	}
}

func TestMatchUnsupportedOS(t *testing.T) {
	// Either an error or no findings is acceptable; a guess at an ecosystem is not.
	db := newDB(t, record("X-1", []map[string]any{rangeAffected("Debian:41", "x", event{"introduced": "0"})}))
	fs, err := match.Match(inventory.OS{ID: "fedora", VersionID: "41"}, []inventory.Package{deb("x", "1", "", "")}, db, nil, nil)
	if err == nil && len(fs) != 0 {
		t.Errorf("unsupported OS produced findings: %v", keys(fs))
	}
}

func TestFindingJSONKeys(t *testing.T) {
	f := match.Finding{
		Package: "libc6", Source: "glibc", InstalledVersion: "2.36-9+deb12u7", ID: "CVE-2026-90001",
		Advisories: []string{"DSA-9101-1"}, FixedVersion: "2.36-9+deb12u8", KEV: true, EPSS: 0.5,
		Priority: "urgent", Due: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), Fix: "fixable-internal",
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"package", "source", "installed_version", "id", "advisories", "fixed_version", "kev", "epss", "priority", "due", "fix"} {
		if _, ok := m[k]; !ok {
			t.Errorf("key %q missing in %s", k, b)
		}
	}
	if len(m) != 11 {
		t.Errorf("unexpected keys in %s", b)
	}
	b, _ = json.Marshal(match.Finding{Package: "foo", ID: "X"})
	m = nil
	json.Unmarshal(b, &m)
	for _, k := range []string{"source", "fixed_version"} {
		if _, ok := m[k]; ok {
			t.Errorf("%q must be omitted when empty: %s", k, b)
		}
	}
}

// The three fixture hosts, matched against the shared OSV/KEV/EPSS fixtures.
// Fix is not checked here; it is set from repository data (see cmd/scve tests).
type wantFinding struct {
	pkg, src, installed, id, fixed, advisories string
	kev                                        bool
	epss                                       float64
	prio                                       string
}

func TestMatchFixtureHosts(t *testing.T) {
	kev, epss := loadFeeds(t)
	cases := []struct {
		host   string
		bucket string
		want   []wantFinding
	}{
		{"debian12", "Debian", []wantFinding{
			{"curl", "", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", "DEBIAN-CVE-2026-90020", false, 0.01, "normal"},
			{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", "DSA-9101-1", false, 0.02, "normal"},
			{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", "DSA-9101-1", true, 0.5, "urgent"},
			{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", "DSA-9101-1", false, 0.02, "normal"},
			{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", "DSA-9101-1", true, 0.5, "urgent"},
			{"libcurl4", "curl", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", "DEBIAN-CVE-2026-90020", false, 0.01, "normal"},
			{"libfoo1", "foo", "1.2-3+b1", "CVE-2026-90030", "", "DEBIAN-CVE-2026-90030", false, 0, "normal"},
			{"libssl3", "openssl", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", "DEBIAN-CVE-2026-90010", false, 0.15, "high"},
			{"openssl", "", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", "DEBIAN-CVE-2026-90010", false, 0.15, "high"},
			{"tar", "", "1.34+dfsg-1.2+deb12u1", "CVE-2026-90050", "1.34+dfsg-1.2+deb12u2", "DEBIAN-CVE-2026-90050", false, 0.003, "high"},
		}},
		{"ubuntu2204", "Ubuntu", []wantFinding{
			{"libc6", "glibc", "2.35-0ubuntu3.9", "CVE-2026-91001", "2.35-0ubuntu3.10", "USN-9201-1", false, 0.2, "high"},
			{"libssl3", "openssl", "3.0.2-0ubuntu1.15", "CVE-2026-91002", "3.0.2-0ubuntu1.16", "USN-9202-1", true, 0.03, "urgent"},
			{"openssl", "", "3.0.2-0ubuntu1.15", "CVE-2026-91002", "3.0.2-0ubuntu1.16", "USN-9202-1", true, 0.03, "urgent"},
			{"sudo", "", "1.9.9-1ubuntu2.4", "CVE-2026-91003", "1.9.9-1ubuntu2.5", "USN-9204-1", false, 0.05, "normal"},
		}},
		{"rocky9", "Rocky Linux", []wantFinding{
			{"glibc", "", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", "RLSA-2026:9102", true, 0.001, "urgent"},
			{"glibc-common", "glibc", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", "RLSA-2026:9102", true, 0.001, "urgent"},
			{"openssl", "", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", "RLSA-2026:9101", false, 0.12, "high"},
			{"openssl-libs", "openssl", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", "RLSA-2026:9101", false, 0.12, "high"},
			{"python3.9", "", "0:3.9.18-3.el9", "CVE-2026-92003", "3.9.18-3.el9_4.1", "RLSA-2026:9103", false, 0.002, "normal"},
		}},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			o, pkgs := collectHost(t, c.host)
			db := loadBucket(t, c.bucket)
			fs := run(t, o, pkgs, db, kev, epss)
			sort.Slice(fs, func(i, j int) bool {
				if fs[i].Package == fs[j].Package {
					return fs[i].ID < fs[j].ID
				}
				return fs[i].Package < fs[j].Package
			})
			if len(fs) != len(c.want) {
				t.Fatalf("findings = %v, want %d", keys(fs), len(c.want))
			}
			for i, w := range c.want {
				f := fs[i]
				got := wantFinding{f.Package, f.Source, f.InstalledVersion, f.ID, f.FixedVersion, strings.Join(f.Advisories, ","), f.KEV, f.EPSS, f.Priority}
				if got != w {
					t.Errorf("\n got  %+v\n want %+v", got, w)
				}
			}
		})
	}
}

// A hotpatch gives a lower build than the cumulative update with the same
// fixes: only the hotpatch line decides for a host on it.
func TestMatchWindows(t *testing.T) {
	db := vulndb.New()
	for _, r := range []string{
		`{"id":"MSRC-2026-Dec-CVE-2026-0001","aliases":["CVE-2026-0001"],"affected":[
		 {"package":{"ecosystem":"Windows:Server 2025","name":"Windows"},"update":"KB5000200","ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"10.0.26100.200"}]}]},
		 {"package":{"ecosystem":"Windows:Server 2025","name":"Windows (hotpatch)"},"update":"KB5000150","ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"10.0.26100.150"}]}]}]}`,
		`{"id":"HOTPATCH-2026-Dec","affected":[{"package":{"ecosystem":"Windows:Server 2025","name":"hotpatch builds"},"versions":["10.0.26100.120","10.0.26100.150"]}]}`,
	} {
		if err := db.AddOSV(strings.NewReader(r)); err != nil {
			t.Fatal(err)
		}
	}
	for build, want := range map[string]string{
		"100": "10.0.26100.200 KB5000200", "120": "10.0.26100.150 KB5000150", "150": "", "160": "10.0.26100.200 KB5000200", "200": "", "1000": "",
	} {
		pkgs := []inventory.Package{{Name: "Windows", Version: "10.0.26100." + build, Manager: "windows"}}
		got, err := match.Match(inventory.OS{ID: "windows", VersionID: "Server 2025"}, pkgs, db, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, f := range got {
			text += f.FixedVersion + " " + f.Update
			if f.ID != "CVE-2026-0001" {
				t.Errorf("ID %s", f.ID)
			}
		}
		if text != want {
			t.Errorf("build %s: %q, want %q", build, text, want)
		}
	}
}
