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
