package patch

import (
	"cmp"
	"context"
	"slices"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
)

// Offer is one package version an allowed repository offers.
type Offer struct {
	Name, Arch, Version string
	Repo                string // repository URL
}

// Lister is implemented by the apt and dnf/yum backends; scve fix uses it to
// choose exact target versions.
type Lister interface {
	Available(ctx context.Context, s Sources, names []string) ([]Offer, error)
}

// Target is one package scve fix upgrades.
type Target struct {
	Pkg      Pkg
	From     string   // installed version
	Repo     string   // repository URL of the chosen version
	Findings []string // finding IDs it fixes
}

// Skipped is a finding scve fix cannot fix from the allowed repositories.
type Skipped struct {
	Package, ID, Fixed string
	Reason             string // "needs-import" or "no-fix"
}

// SelectTargets turns findings into targets (docs/spec/m3-patch.md,
// "Choosing targets"):
//   - findings are grouped by source package; every installed binary package
//     built from that source moves together to the same version;
//   - the target is the lowest offered version that is at least the fixed
//     version of every selected finding of the group (smallest change);
//   - when the offers do not fix a package of the group, every finding of the
//     group is skipped as "needs-import".
//
// offers must already be limited to the allowed repositories.
func SelectTargets(ecosystem string, findings []match.Finding, installed []inventory.Package, offers []Offer) ([]Target, []Skipped) {
	type group struct {
		source   string
		fixed    string
		findings []match.Finding
	}
	var groups []*group
	var skipped []Skipped
	bySource := map[string]*group{}
	for _, f := range findings {
		if f.FixedVersion == "" {
			skipped = append(skipped, Skipped{Package: f.Package, ID: f.ID, Reason: "no-fix"})
			continue
		}
		src := cmp.Or(f.Source, f.Package)
		g := bySource[src]
		if g == nil {
			g = &group{source: src}
			bySource[src] = g
			groups = append(groups, g)
		}
		g.findings = append(g.findings, f)
		if g.fixed == "" || compare(ecosystem, f.FixedVersion, g.fixed) > 0 {
			g.fixed = f.FixedVersion
		}
	}

	var targets []Target
	for _, g := range groups {
		var members []inventory.Package
		for _, p := range installed {
			if cmp.Or(p.SourceName, p.Name) == g.source {
				members = append(members, p)
			}
		}
		if len(members) == 0 {
			for _, f := range g.findings {
				for _, p := range installed {
					if p.Name == f.Package {
						members = append(members, p)
					}
				}
			}
		}
		// Candidate versions per member: offered, fixing, not a downgrade.
		cands := make([][]string, len(members))
		ok := len(members) > 0
		for i, m := range members {
			if compare(ecosystem, m.Version, g.fixed) >= 0 {
				cands[i] = append(cands[i], m.Version)
			}
			for _, o := range offers {
				if o.Name != m.Name || !offerArch(o.Arch, m.Arch) {
					continue
				}
				if compare(ecosystem, o.Version, g.fixed) >= 0 && compare(ecosystem, o.Version, m.Version) >= 0 && !slices.Contains(cands[i], o.Version) {
					cands[i] = append(cands[i], o.Version)
				}
			}
			if len(cands[i]) == 0 {
				ok = false
			}
		}
		if !ok {
			for _, f := range g.findings {
				skipped = append(skipped, Skipped{Package: f.Package, ID: f.ID, Fixed: f.FixedVersion, Reason: "needs-import"})
			}
			continue
		}
		lowest := func(vs []string) string {
			best := ""
			for _, v := range vs {
				if best == "" || compare(ecosystem, v, best) < 0 {
					best = v
				}
			}
			return best
		}
		// Prefer one common version for the whole group.
		common := slices.Clone(cands[0])
		for _, c := range cands[1:] {
			common = slices.DeleteFunc(common, func(v string) bool { return !slices.Contains(c, v) })
		}
		shared := lowest(common)
		var ids []string
		for _, f := range g.findings {
			if !slices.Contains(ids, f.ID) {
				ids = append(ids, f.ID)
			}
		}
		for i, m := range members {
			v := shared
			if v == "" {
				v = lowest(cands[i])
			}
			if v == m.Version {
				continue
			}
			t := Target{Pkg: Pkg{Name: m.Name, Arch: m.Arch, Version: v}, From: m.Version, Findings: ids}
			for _, o := range offers {
				if o.Name == m.Name && o.Version == v && offerArch(o.Arch, m.Arch) {
					t.Repo = o.Repo
					break
				}
			}
			targets = append(targets, t)
		}
	}
	return targets, skipped
}

func offerArch(offer, installed string) bool {
	return offer == "" || installed == "" || offer == installed || offer == "all" || offer == "noarch"
}

// compare orders versions; a version that cannot be compared counts as lower,
// so it is never taken as a fix.
func compare(ecosystem, a, b string) int {
	c, err := match.CompareVersions(ecosystem, a, b)
	if err != nil {
		if a == b {
			return 0
		}
		return -1
	}
	return c
}
