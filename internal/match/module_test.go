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
