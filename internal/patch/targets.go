package patch

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
)

// Offer is one package version an allowed repository offers.
type Offer struct {
	Name, Arch, Version       string
	Repo                      string // repository URL
	SourceName, SourceVersion string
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
//   - when the offers cannot reach the highest fixed version, the highest
//     fixed version they can reach is used instead and only the findings
//     above it are skipped as "needs-import" (fix what can be fixed).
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
		src := f.Source
		if src == "" {
			src = f.Package
			for _, p := range installed {
				if p.Name == f.Package && p.SourceName != "" {
					src = p.SourceName
					break
				}
			}
		}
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
		// Intersect source versions, retaining the lowest eligible binary
		// for each version. A Debian binNMU can have a different binary EVR.
		choose := func(fixed string) ([]Offer, bool) {
			deb := strings.HasPrefix(ecosystem, "Debian") || strings.HasPrefix(ecosystem, "Ubuntu")
			choices := make([]map[string]Offer, len(members))
			for i, m := range members {
				choices[i] = map[string]Offer{}
				current := m.Version
				if deb {
					current = cmp.Or(m.SourceVersion, m.Version)
				}
				if compare(ecosystem, current, fixed) >= 0 {
					choices[i][current] = Offer{Name: m.Name, Version: m.Version, Arch: m.Arch}
				}
				for _, o := range offers {
					if o.Name != m.Name || !offerArch(o.Arch, m.Arch) || compare(ecosystem, o.Version, m.Version) < 0 {
						continue
					}
					v := o.Version
					if deb {
						if o.SourceName != "" && o.SourceName != g.source {
							continue
						}
						v = cmp.Or(o.SourceVersion, o.Version)
					}
					if compare(ecosystem, v, fixed) < 0 || compare(ecosystem, v, current) < 0 {
						continue
					}
					if prev, ok := choices[i][v]; !ok || compare(ecosystem, o.Version, prev.Version) < 0 {
						choices[i][v] = o
					}
				}
			}
			chosen := make([]Offer, len(members))
			ok := len(members) > 0
			for i, ch := range choices {
				best := ""
				for v := range ch {
					if deb && slices.ContainsFunc(choices, func(m map[string]Offer) bool { _, found := m[v]; return !found }) {
						continue
					}
					if best == "" || compare(ecosystem, v, best) < 0 {
						best = v
					}
				}
				if best == "" {
					ok = false
					break
				}
				chosen[i] = ch[best]
			}
			return chosen, ok
		}
		// Fix what the offers can fix: try the highest fixed version first,
		// then lower ones. Findings whose fix is above the chosen version stay
		// "needs-import" (seen on Rocky Linux Plus 9.8, whose repository stops
		// before the fixes of most nginx advisories).
		var fixes []string
		for _, f := range g.findings {
			if !slices.ContainsFunc(fixes, func(v string) bool { return compare(ecosystem, v, f.FixedVersion) == 0 }) {
				fixes = append(fixes, f.FixedVersion)
			}
		}
		slices.SortFunc(fixes, func(a, b string) int { return compare(ecosystem, b, a) })
		var chosen []Offer
		used := ""
		for _, fixed := range fixes {
			if ch, ok := choose(fixed); ok {
				chosen, used = ch, fixed
				break
			}
		}
		var covered []match.Finding
		for _, f := range g.findings {
			if used == "" || compare(ecosystem, f.FixedVersion, used) > 0 {
				skipped = append(skipped, Skipped{Package: f.Package, ID: f.ID, Fixed: f.FixedVersion, Reason: "needs-import"})
				continue
			}
			covered = append(covered, f)
		}
		if used == "" {
			continue
		}
		var ids []string
		for _, f := range covered {
			if !slices.Contains(ids, f.ID) {
				ids = append(ids, f.ID)
			}
		}
		for i, m := range members {
			v := chosen[i].Version
			if v == m.Version {
				continue
			}
			t := Target{Pkg: Pkg{Name: m.Name, Arch: m.Arch, Version: v}, From: m.Version, Findings: ids, Repo: chosen[i].Repo}
			targets = append(targets, t)
		}
	}
	return targets, skipped
}

// offerArch reports whether an offer can be the installed package. apt-cache
// madison prints the architecture of the Packages index, not of the package,
// so an Architecture: all package is offered as "amd64" (seen on Ubuntu 24.04:
// "nginx-common | 1.24.0-2ubuntu7 | ... noble/main amd64 Packages").
func offerArch(offer, installed string) bool {
	return offer == "" || installed == "" || offer == installed ||
		offer == "all" || offer == "noarch" || installed == "all" || installed == "noarch"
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

// DpkgInventory keeps M1's inventory semantics unchanged for other callers.
// https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html
func DpkgInventory(status []byte) ([]inventory.Package, error) {
	lines := bytes.Split(status, []byte("\n"))
	for i, b := range lines {
		k, v, ok := strings.Cut(string(b), ":")
		if ok && k == "Status" && strings.TrimSpace(v) == "hold ok installed" {
			lines[i] = []byte("Status: install ok installed")
		}
	}
	return inventory.ParseDpkgStatus(bytes.NewReader(bytes.Join(lines, []byte("\n"))))
}
