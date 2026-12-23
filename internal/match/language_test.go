package match_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

// Each list is in ascending order; "=" joins equal versions.
func TestLanguageVersionOrder(t *testing.T) {
	for eco, lists := range map[string][]string{
		"npm": {
			"1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta 1.0.0-beta.2 1.0.0-beta.11 1.0.0-rc.1 1.0.0=1.0.0+build=v1.0.0 1.0.1 1.2.0 1.10.0 2.0.0",
			"0.0.0-0 0.0.0 99999999999999999999.0.0 100000000000000000000.0.0",
		},
		"Go": {
			"0.0.0-20180101000000-abcdefabcdef 0.0.0-20200101000000-abcdefabcdef 0.1.0-rc.1 0.1.0 1.20.1 1.21.0-rc.2 1.21.0 1.21.10 2.0.0+incompatible=2.0.0",
		},
		"PyPI": {
			"1.dev0 1.0.dev456 1.0a1 1.0a2.dev456 1.0a12.dev456 1.0a12 1.0b1.dev456 1.0b2 1.0b2.post345.dev456 1.0b2.post345 1.0rc1.dev456 1.0rc1 1.0=1=1.0.0=v1.0 1.0+abc.5 1.0+abc.7 1.0+5 1.0.post456.dev34 1.0.post456=1.0-456 1.0.15 1.1.dev1 1!0.1",
			"1.0alpha1=1.0a1=1.0-A.1 1.0beta=1.0b0 1.0c1=1.0rc1=1.0-preview_1 1.0.r4=1.0.post4 2.0",
		},
		"Maven": {
			// From the POM reference and the tests of ComparableVersion.
			"1-alpha2snapshot 1-alpha2=1-alpha-2=1a2 1-alpha-123 1-beta-2 1-beta123 1-m2 1-m11 1-rc=1-cr 1-cr2=1-rc2 1-rc123 1-SNAPSHOT 1=1.0=1.0.0=1.ga=1-final=1.0-release 1-sp 1-sp2 1-abc 1-def 1-1-snapshot 1-1 1-2 1.1",
			"2.0 2.0.a 2-1 2.0.2 2.0.123 2.1.0 2.1.1 2.1.2 2.10 11",
			"31.1-jre 32.0.0-android 32.0.0-jre 32.0.1-jre",
			"2.14.1 2.15.0 2.17.0 2.17.1",
		},
	} {
		for _, list := range lists {
			var order [][]string
			for _, group := range strings.Fields(list) {
				order = append(order, strings.Split(group, "="))
			}
			for i, as := range order {
				for j, bs := range order {
					want := 0
					if i < j {
						want = -1
					} else if i > j {
						want = 1
					}
					for _, a := range as {
						for _, b := range bs {
							if got, err := match.CompareVersions(eco, a, b); err != nil || got != want {
								t.Errorf("%s: %s and %s = %d (%v), want %d", eco, a, b, got, err, want)
							}
						}
					}
				}
			}
		}
	}
	for eco, bad := range map[string]string{"npm": "latest", "Go": "(devel)", "PyPI": "unknown"} {
		if _, err := match.CompareVersions(eco, bad, "1.0.0"); err == nil {
			t.Errorf("%s: %q was accepted", eco, bad)
		}
	}
}

func libraryDB(t *testing.T, records ...string) *vulndb.DB {
	t.Helper()
	db := vulndb.New()
	for _, r := range records {
		if err := db.AddOSV(strings.NewReader(r)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func libraryRecord(id, aliases, eco, name, fixed string) string {
	event := ""
	if fixed != "" {
		event = `,{"fixed":"` + fixed + `"}`
	}
	return fmt.Sprintf(`{"id":%q,"aliases":[%s],"affected":[{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}%s]}]}]}`, id, aliases, eco, name, event)
}

func TestLibraries(t *testing.T) {
	db := libraryDB(t,
		libraryRecord("GHSA-aaaa", `"CVE-2026-1111"`, "PyPI", "jinja2", "3.1.3"),
		libraryRecord("PYSEC-1", `"CVE-2026-1111","GHSA-aaaa"`, "PyPI", "jinja2", "3.1.4"),
		libraryRecord("PYSEC-2", `"GHSA-bbbb"`, "PyPI", "jinja2", ""),
		libraryRecord("GHSA-bbbb", `"PYSEC-2"`, "PyPI", "jinja2", ""),
		libraryRecord("GHSA-cccc", `"CVE-2026-2222"`, "npm", "jinja2", "9.0.0"),
		libraryRecord("MAL-2026-1", ``, "npm", "evil", ""),
		libraryRecord("GHSA-dddd", `"CVE-2026-3333"`, "Go", "stdlib", "1.20.0"),
	)
	got, err := match.Libraries([]match.Library{
		{Ecosystem: "PyPI", Name: "jinja2", Version: "3.0.3", Location: "/opt/a"},
		{Ecosystem: "PyPI", Name: "jinja2", Version: "3.0.3", Location: "/opt/b"},
		{Ecosystem: "PyPI", Name: "jinja2", Version: "local build", Location: "/opt/c"},
		{Ecosystem: "npm", Name: "evil", Version: "1.0.0", Location: "/srv"},
		{Ecosystem: "Go", Name: "stdlib", Version: "1.20.1", Location: "/usr/local/bin/x"},
	}, db, map[string]vulndb.KEV{"CVE-2026-1111": {}}, map[string]float64{"CVE-2026-1111": 0.5})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, f := range got {
		lines = append(lines, fmt.Sprint(f.Ecosystem, " ", f.Package, " ", f.ID, " ", f.Location, " ", f.FixedVersion, " ", f.Fix, " ", f.Priority, " ", len(f.Advisories)))
	}
	want := []string{
		"PyPI jinja2 CVE-2026-1111 /opt/a 3.1.4 needs-rebuild urgent 2",
		"PyPI jinja2 GHSA-bbbb /opt/a  no-fix normal 2",
		"PyPI jinja2 CVE-2026-1111 /opt/b 3.1.4 needs-rebuild urgent 2",
		"PyPI jinja2 GHSA-bbbb /opt/b  no-fix normal 2",
		"PyPI jinja2 GHSA-bbbb /opt/c  no-fix normal 2", // every version is affected
		"npm evil MAL-2026-1 /srv  no-fix urgent 1",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// Version lists of old Python packages contain names that no rule covers.
func TestLibraryListedVersion(t *testing.T) {
	db := libraryDB(t, `{"id":"GHSA-old","affected":[{"package":{"ecosystem":"PyPI","name":"old"},"versions":["2004d","1.0"]}]}`)
	for version, want := range map[string]int{"1.0": 1, "1.0.0": 1, "2004d": 1, "1.1": 0} {
		got, err := match.Libraries([]match.Library{{Ecosystem: "PyPI", Name: "old", Version: version}}, db, nil, nil)
		if err != nil || len(got) != want {
			t.Errorf("%s: %d findings (%v), want %d", version, len(got), err, want)
		}
	}
}
