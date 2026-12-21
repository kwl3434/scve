package match_test

import (
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

// Found on a real AlmaLinux 9 host: the default-stream nginx 1.20.1 matched
// advisories for the nginx:1.26 module stream, so every fix looked missing.
func TestModuleStreamAdvisoriesApplyOnlyToModuleBuilds(t *testing.T) {
	db := vulndb.New()
	for _, rec := range []string{
		`{"id":"ALSA-MOD","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:1.26.3-10.module_el9.9.0+364+649eade1.4"}]}]}]}`,
		`{"id":"ALSA-BASE","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:1.20.1-32.el9_9.2.alma.2"}]}]}]}`,
	} {
		if err := db.AddOSV(strings.NewReader(rec)); err != nil {
			t.Fatal(err)
		}
	}
	alma := inventory.OS{ID: "almalinux", VersionID: "9.9"}
	ids := func(v string) []string {
		got, err := match.Match(alma, []inventory.Package{{Name: "nginx", Version: v, Arch: "x86_64", Manager: "rpm"}}, db, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range got {
			out = append(out, f.ID)
		}
		return out
	}
	if got := ids("2:1.20.1-32.el9_9.1.alma.2"); len(got) != 1 || got[0] != "ALSA-BASE" {
		t.Fatalf("default stream: %v, want only ALSA-BASE", got)
	}
	if got := ids("2:1.26.3-9.module_el9.8.0+247+aa936373"); len(got) != 1 || got[0] != "ALSA-MOD" {
		t.Fatalf("module stream: %v, want only ALSA-MOD", got)
	}
}

// Found in the AlmaLinux 8 container: the nginx:1.14 module stream matched an
// advisory fixed only in the nginx:1.22 stream.
func TestModuleAdvisoriesApplyOnlyToTheirStream(t *testing.T) {
	db := vulndb.New()
	for _, rec := range []string{
		`{"id":"ALSA-122","affected":[{"package":{"ecosystem":"AlmaLinux:8","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.22.1-1.module_el8.8.0+3623+f96e6422.1.alma.1"}]}]}]}`,
		`{"id":"ALSA-114","affected":[{"package":{"ecosystem":"AlmaLinux:8","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.14.1-9.module_el8.4.0+2221+af250afe.alma"}]}]}]}`,
	} {
		if err := db.AddOSV(strings.NewReader(rec)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := match.Match(inventory.OS{ID: "almalinux", VersionID: "8.10"},
		[]inventory.Package{{Name: "nginx", Version: "1:1.14.1-9.module_el8.3.0+2165+af250afe.alma", Arch: "x86_64", Manager: "rpm"}}, db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "ALSA-114" {
		t.Fatalf("stream 1.14 findings: %+v, want only ALSA-114", got)
	}
}

// Found in the AlmaLinux 9 and Rocky Linux 8/9 containers: nodejs streams are
// named by the major version only (nodejs:26), so nodejs 26.8.2 and the fix
// 26.13.1 have different major.minor but are the same stream. The advisory
// summary names the stream ("nodejs:26 security ... update").
func TestModuleStreamFromAdvisorySummary(t *testing.T) {
	db := vulndb.New()
	for _, rec := range []string{
		`{"id":"ALSA-26","summary":"Important: nodejs:26 security, bug fix, and enhancement update","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"nodejs"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:26.13.1-1.module_el9.9.0+376+d00310a3"}]}]}]}`,
		`{"id":"ALSA-24","summary":"Important: nodejs:24 security update","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"nodejs"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:24.11.1-1.module_el9.9.0+300+aaaaaaaa"}]}]}]}`,
		`{"id":"ALSA-NGINX","summary":"Moderate: nginx:1.22 security update","affected":[{"package":{"ecosystem":"AlmaLinux:9","name":"nginx"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:1.22.1-8.module_el9.9.0+100+bbbbbbbb"}]}]}]}`,
	} {
		if err := db.AddOSV(strings.NewReader(rec)); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(name, v string) []string {
		got, err := match.Match(inventory.OS{ID: "almalinux", VersionID: "9.9"},
			[]inventory.Package{{Name: name, Version: v, Arch: "x86_64", Manager: "rpm"}}, db, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range got {
			out = append(out, f.ID+" "+f.FixedVersion)
		}
		return out
	}
	if got := ids("nodejs", "1:26.8.2-1.module_el9.9.0+341+2184cc7b"); len(got) != 1 || got[0] != "ALSA-26 1:26.13.1-1.module_el9.9.0+376+d00310a3" {
		t.Fatalf("nodejs:26 findings %v, want only ALSA-26", got)
	}
	if got := ids("nodejs", "1:24.1.0-1.module_el9.9.0+200+cccccccc"); len(got) != 1 || got[0] != "ALSA-24 1:24.11.1-1.module_el9.9.0+300+aaaaaaaa" {
		t.Fatalf("nodejs:24 findings %v, want only ALSA-24", got)
	}
	// The stream in the summary also keeps other streams out: nginx:1.20
	// (installed) is not nginx:1.22.
	if got := ids("nginx", "2:1.20.1-1.module_el9.9.0+50+dddddddd"); len(got) != 0 {
		t.Fatalf("nginx:1.20 findings %v, want none", got)
	}
	if got := ids("nginx", "2:1.22.1-4.module_el9.9.0+90+eeeeeeee"); len(got) != 1 {
		t.Fatalf("nginx:1.22 findings %v, want ALSA-NGINX", got)
	}
}

// Packages of a module keep their own versions: mod_http2 1.15 is part of
// httpd:2.4. The stream in the summary must not drop such entries.
func TestSummaryStreamDoesNotDropModulePackagesWithOwnVersions(t *testing.T) {
	db := vulndb.New()
	rec := `{"id":"ALSA-HTTPD","summary":"Moderate: httpd:2.4 security update","affected":[{"package":{"ecosystem":"AlmaLinux:8","name":"mod_http2"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:1.15.7-10.module_el8.10.0+3900+aaaaaaaa"}]}]}]}`
	if err := db.AddOSV(strings.NewReader(rec)); err != nil {
		t.Fatal(err)
	}
	got, err := match.Match(inventory.OS{ID: "almalinux", VersionID: "8.10"},
		[]inventory.Package{{Name: "mod_http2", Version: "0:1.15.7-8.module_el8.9.0+3700+bbbbbbbb", Arch: "x86_64", Manager: "rpm"}}, db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "ALSA-HTTPD" {
		t.Fatalf("mod_http2 findings %+v, want ALSA-HTTPD", got)
	}
}

// Only lowercase module names with a version-like stream count.
func TestStreamsInSummary(t *testing.T) {
	for _, c := range []struct {
		summary string
		want    []string
	}{
		{"Important: nodejs:26 security, bug fix, and enhancement update", []string{"26"}},
		{"Moderate: nginx:1.22 security update", []string{"1.22"}},
		{"Important: postgresql:15 and postgresql:16 security update", []string{"15", "16"}},
		{"Important: container-tools:rhel8 security update", nil},
		{"ALSA-2026:104733: openssl security update", nil},
		{"Important: openssl security update", nil},
	} {
		got := match.StreamsInSummary(c.summary)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%q: %v, want %v", c.summary, got, c.want)
		}
	}
}
