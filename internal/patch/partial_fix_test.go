package patch

import (
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
)

// Fix what can be fixed: on Rocky Linux Plus 9.8 the repository offered nginx
// up to el9_8.2 while most advisories were fixed in el9_9; every finding was
// skipped and nothing was patched. Now the highest fix the offers reach is
// used and only the findings above it stay "needs-import".
func TestSelectTargetsFixesWhatTheOffersCanFix(t *testing.T) {
	const eco = "Rocky Linux:9"
	installed := []inventory.Package{
		{Name: "nginx", Version: "2:1.20.1-28.el9.rocky.0.1", Arch: "x86_64", SourceName: "nginx", SourceVersion: "2:1.20.1-28.el9.rocky.0.1"},
		{Name: "nginx-core", Version: "2:1.20.1-28.el9.rocky.0.1", Arch: "x86_64", SourceName: "nginx", SourceVersion: "2:1.20.1-28.el9.rocky.0.1"},
	}
	findings := []match.Finding{
		{Package: "nginx", Source: "nginx", ID: "CVE-A", FixedVersion: "2:1.20.1-28.el9_8.1.rocky.0.1"},
		{Package: "nginx-core", Source: "nginx", ID: "CVE-A", FixedVersion: "2:1.20.1-28.el9_8.1.rocky.0.1"},
		{Package: "nginx", Source: "nginx", ID: "CVE-B", FixedVersion: "2:1.20.1-28.el9_8.2.rocky.0.1"},
		{Package: "nginx", Source: "nginx", ID: "CVE-C", FixedVersion: "2:1.20.1-32.el9_9.rocky.0.1"},
	}
	offers := []Offer{
		{Name: "nginx", Arch: "x86_64", Version: "2:1.20.1-28.el9_8.1.rocky.0.1"},
		{Name: "nginx", Arch: "x86_64", Version: "2:1.20.1-28.el9_8.2.rocky.0.1"},
		{Name: "nginx-core", Arch: "x86_64", Version: "2:1.20.1-28.el9_8.1.rocky.0.1"},
		{Name: "nginx-core", Arch: "x86_64", Version: "2:1.20.1-28.el9_8.2.rocky.0.1"},
	}
	targets, skipped := SelectTargets(eco, findings, installed, offers)
	var got []string
	for _, tg := range targets {
		got = append(got, tg.Pkg.Name+"="+tg.Pkg.Version)
		if len(tg.Findings) != 2 {
			t.Errorf("%s fixes %v, want CVE-A and CVE-B", tg.Pkg.Name, tg.Findings)
		}
	}
	// Both binaries move together to el9_8.2: it fixes CVE-A and CVE-B.
	sortedEq(t, "targets", got, []string{"nginx=2:1.20.1-28.el9_8.2.rocky.0.1", "nginx-core=2:1.20.1-28.el9_8.2.rocky.0.1"})
	var sk []string
	for _, s := range skipped {
		sk = append(sk, s.ID+" "+s.Reason)
	}
	sortedEq(t, "skipped", sk, []string{"CVE-C needs-import"})

	// Nothing reachable at all: everything stays needs-import, no target.
	targets, skipped = SelectTargets(eco, findings[3:], installed, offers[:0])
	if len(targets) != 0 || len(skipped) != 1 || skipped[0].Reason != "needs-import" {
		t.Fatalf("targets %v skipped %v", targets, skipped)
	}
}
