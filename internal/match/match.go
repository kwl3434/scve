package match

import (
	"cmp"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/risk"
	"github.com/kwl3434/scve/internal/vulndb"
)

type Finding = risk.Finding

var cveID = regexp.MustCompile(`^(?:DEBIAN-|UBUNTU-)?(CVE-[0-9]{4}-[0-9]{4,})$`)

func findingIDs(v vulndb.Vuln) []string {
	var ids []string
	for _, list := range [][]string{{v.ID}, v.Aliases, v.Upstream} {
		for _, id := range list {
			if match := cveID.FindStringSubmatch(id); match != nil {
				ids = append(ids, match[1])
			}
		}
	}
	if len(ids) == 0 {
		return []string{v.ID}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

type findingGroup struct {
	Finding
	score float64
}

func (g *findingGroup) merge(eco, advisory, fix string, score float64) error {
	g.Advisories = append(g.Advisories, advisory)
	g.score = max(g.score, score)
	if fix == "" {
		return nil
	}
	if g.FixedVersion != "" {
		c, err := CompareVersions(eco, fix, g.FixedVersion)
		if err != nil || c <= 0 {
			return err
		}
	}
	g.FixedVersion = fix
	return nil
}

func lowest(eco, a, b string) string {
	if a == "" {
		return b
	}
	if b != "" {
		if c, _ := CompareVersions(eco, b, a); c < 0 {
			return b
		}
	}
	return a
}

// Each introduction starts an interval. A limit closes the interval but
// is not evidence of a fix. Git commit ranges cannot describe OS versions.
func affected(a vulndb.Affected, version string) (bool, string, error) {
	eco := a.Package.Ecosystem
	hit := false
	fix := ""
	for _, v := range a.Versions {
		c, err := CompareVersions(eco, version, v)
		if err != nil {
			return false, "", err
		}
		if c == 0 {
			hit = true
			break
		}
	}
	for _, r := range a.Ranges {
		if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
			continue
		}
		active := false
		for _, e := range r.Events {
			if e.Introduced != "" {
				if e.Introduced == "0" {
					active = true
					continue
				}
				c, err := CompareVersions(eco, version, e.Introduced)
				if err != nil {
					return false, "", err
				}
				active = c >= 0
				continue
			}
			end := cmp.Or(e.Fixed, e.LastAffected, e.Limit)
			if end == "" || !active {
				continue
			}
			c, err := CompareVersions(eco, version, end)
			if err != nil {
				return false, "", err
			}
			if c < 0 || c == 0 && e.LastAffected != "" {
				hit = true
				fix = lowest(eco, fix, e.Fixed)
			}
			active = false
		}
		hit = hit || active
	}
	return hit, fix, nil
}

type target struct{ name, version string }

// Debian, Ubuntu and Rocky use source packages per https://ossf.github.io/osv-schema/.
// https://osv.dev/vulnerability/DEBIAN-CVE-2026-136270
// https://osv.dev/vulnerability/USN-9730-1
// https://osv.dev/vulnerability/RLSA-2024%3A6783 lists openssl for Rocky Linux 9.
// Alma advisories list binary RPMs: https://osv.dev/vulnerability/ALSA-2024%3A9333.
// Red Hat accepts both forms: https://osv.dev/vulnerability/RHSA-2026%3A113789.
func targets(id string, p inventory.Package) []target {
	source := target{cmp.Or(p.SourceName, p.Name), cmp.Or(p.SourceVersion, p.Version)}
	binary := target{p.Name, p.Version}
	switch id {
	case "almalinux":
		return []target{binary}
	case "rhel":
		if source != binary {
			return []target{binary, source}
		}
	}
	return []target{source}
}

// An advisory may contain many unrelated products and several matching entries.
// Only matching entries contribute a fix or a package-specific score.
func evaluate(v vulndb.Vuln, release string, t target) (hit bool, fix string, score float64, err error) {
	for _, a := range v.Affected {
		if a.Package.Ecosystem != release || a.Package.Name != t.name {
			continue
		}
		if m, known := entryModular(a); known && m != modular(t.version) {
			continue
		}
		if modular(t.version) && !sameStream(a, t.version) {
			continue
		}
		ok, candidate, err := affected(a, t.version)
		if err != nil {
			return false, "", 0, err
		}
		if ok {
			hit = true
			fix = lowest(release, fix, candidate)
			score = max(score, baseScore(a.Severity, a.DatabaseSpecific))
		}
	}
	if hit {
		score = max(score, baseScore(v.Severity, v.DatabaseSpecific))
	}
	return
}

func Match(osInfo inventory.OS, pkgs []inventory.Package, db *vulndb.DB, kev map[string]vulndb.KEV, epss map[string]float64) ([]Finding, error) {
	eco, ok := osInfo.Ecosystem()
	if !ok || db == nil {
		return nil, fs.ErrInvalid
	}
	releases := []string{eco}
	if osInfo.ID == "rhel" {
		// The host inventory carries no stream. Query each exact product separately.
		// https://osv.dev/vulnerability/RHSA-2026%3A30848
		releases = append(releases, db.RHELStreams(eco)...)
	}
	now := time.Now().UTC()
	var groups []findingGroup
	positions := map[[2]string]int{}
	for _, p := range pkgs {
		for _, release := range releases {
			for _, t := range targets(osInfo.ID, p) {
				for _, v := range db.Lookup(release, t.name) {
					hit, fix, score, err := evaluate(v, release, t)
					if err != nil {
						return nil, err
					}
					if !hit {
						continue
					}
					for _, id := range findingIDs(v) {
						key := [2]string{p.Name, id}
						i, exists := positions[key]
						if !exists {
							i = len(groups)
							positions[key] = i
							f := Finding{Package: p.Name, InstalledVersion: p.Version, ID: id}
							if p.SourceName != p.Name {
								f.Source = p.SourceName
							}
							groups = append(groups, findingGroup{Finding: f})
						}
						if err := groups[i].merge(eco, v.ID, fix, score); err != nil {
							return nil, err
						}
					}
				}
			}
		}
	}
	out := make([]Finding, 0, len(groups))
	for _, g := range groups {
		f := g.Finding
		slices.Sort(f.Advisories)
		f.Advisories = slices.Compact(f.Advisories)
		if cveID.MatchString(f.ID) {
			_, f.KEV = kev[f.ID]
			f.EPSS = epss[f.ID]
		}
		risk.Prioritize(&f, g.score, now, risk.DefaultPolicy())
		out = append(out, f)
	}
	return out, nil
}

// RHEL-family modules: one package name (nginx) can come from the default
// stream (1.20.1-32.el9_9.2) or a module stream
// (2:1.26.3-10.module_el9.9.0+364+649eade1.4, seen on AlmaLinux 9), and the
// advisories of one never apply to the other. Module builds carry
// ".module_" (Alma, Rocky) or ".module+" (RHEL) in their release.
func modular(version string) bool {
	return strings.Contains(version, ".module_") || strings.Contains(version, ".module+")
}

// entryModular reports whether an affected entry is for module builds, and
// whether its versions say so at all.
func entryModular(a vulndb.Affected) (isModule, known bool) {
	check := func(v string) {
		if v == "" || v == "0" {
			return
		}
		if modular(v) {
			isModule = true
		}
		known = true
	}
	for _, v := range a.Versions {
		check(v)
	}
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			check(e.Introduced)
			check(e.Fixed)
			check(e.LastAffected)
		}
	}
	return isModule, known
}

// streamKey is the upstream major.minor of an rpm version ("1:1.14.1-9.module_el8..."
// -> "1.14"). RHEL-family module streams follow it (nginx:1.14, nginx:1.22).
func streamKey(version string) string {
	if _, v, ok := strings.Cut(version, ":"); ok {
		version = v
	}
	version, _, _ = strings.Cut(version, "-")
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return version
	}
	return parts[0] + "." + parts[1]
}

// sameStream reports whether a module entry belongs to the installed module
// stream. Seen on AlmaLinux 8: nginx 1:1.14.1-9.module_el8.3.0 (stream 1.14)
// matched an advisory whose fix 1:1.22.1-1.module_el8.8.0 exists only in
// stream 1.22, so every fix of the package looked missing. An entry whose
// module versions are all of other streams does not apply; an entry without
// module versions is left to the other rules.
func sameStream(a vulndb.Affected, installed string) bool {
	want := streamKey(installed)
	seen := false
	check := func(v string) bool {
		if v == "" || v == "0" || !modular(v) {
			return false
		}
		seen = true
		return streamKey(v) == want
	}
	for _, v := range a.Versions {
		if check(v) {
			return true
		}
	}
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			if check(e.Introduced) || check(e.Fixed) || check(e.LastAffected) {
				return true
			}
		}
	}
	return !seen
}
