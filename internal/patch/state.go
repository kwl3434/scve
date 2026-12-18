package patch

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// pkgState is an installed-package list indexed by name and arch. A name/arch
// can carry several versions at once (rpm install-only packages such as
// kernel-core), so each key holds a sorted set of versions.
type pkgState map[string][]string

func pkgKey(name, arch string) string { return name + "\x00" + arch }

func keyParts(k string) (string, string) {
	n, a, _ := strings.Cut(k, "\x00")
	return n, a
}

func stateOf(pkgs []Pkg) pkgState {
	s := pkgState{}
	for _, p := range pkgs {
		k := pkgKey(p.Name, p.Arch)
		if !slices.Contains(s[k], p.Version) {
			s[k] = append(s[k], p.Version)
			slices.Sort(s[k])
		}
	}
	return s
}

func (s pkgState) has(name, arch, version string) bool {
	return slices.Contains(s[pkgKey(name, arch)], version)
}

func (s pkgState) versions(name, arch string) []string { return s[pkgKey(name, arch)] }

func (s pkgState) describe(name, arch string) string {
	return strings.Join(s.versions(name, arch), ", ")
}

// diffOf compares two installed lists. A single-version package that changed
// is one Change; for multi-version packages each added or removed version is
// its own Change.
func diffOf(before, after []Pkg) []Change {
	b, a := stateOf(before), stateOf(after)
	keys := map[string]bool{}
	for k := range b {
		keys[k] = true
	}
	for k := range a {
		keys[k] = true
	}
	var out []Change
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		name, arch := keyParts(k)
		bv, av := b[k], a[k]
		if slices.Equal(bv, av) {
			continue
		}
		if len(bv) <= 1 && len(av) <= 1 {
			c := Change{Name: name, Arch: arch}
			if len(bv) == 1 {
				c.From = bv[0]
			}
			if len(av) == 1 {
				c.To = av[0]
			}
			out = append(out, c)
			continue
		}
		for _, v := range bv {
			if !slices.Contains(av, v) {
				out = append(out, Change{Name: name, Arch: arch, From: v})
			}
		}
		for _, v := range av {
			if !slices.Contains(bv, v) {
				out = append(out, Change{Name: name, Arch: arch, To: v})
			}
		}
	}
	return out
}

// mergeDiff adds the changes of fresh that diff does not name yet.
func mergeDiff(diff, fresh []Change) []Change {
	out := slices.Clone(diff)
	for _, f := range fresh {
		found := false
		for _, d := range diff {
			if d.Name == f.Name && d.Arch == f.Arch && (d.From == f.From || d.To == f.To) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, f)
		}
	}
	return out
}

// restored reports whether the package of change c is back at its snapshot
// state in cur.
func restored(c Change, snap, cur pkgState) bool {
	if c.From != "" && !cur.has(c.Name, c.Arch, c.From) {
		return false
	}
	if len(snap.versions(c.Name, c.Arch)) == 0 {
		return len(cur.versions(c.Name, c.Arch)) == 0
	}
	if c.To != "" && !snap.has(c.Name, c.Arch, c.To) && cur.has(c.Name, c.Arch, c.To) {
		return false
	}
	return true
}

// leftAsTx reports whether the package of change c is still where the tx left
// it (manual rollback rule).
func leftAsTx(c Change, snap, cur pkgState) bool {
	if c.To == "" {
		if len(snap.versions(c.Name, c.Arch)) <= 1 {
			return len(cur.versions(c.Name, c.Arch)) == 0
		}
		return !cur.has(c.Name, c.Arch, c.From)
	}
	return cur.has(c.Name, c.Arch, c.To) && (c.From == "" || !cur.has(c.Name, c.Arch, c.From))
}

func inPlan(c Change, plan []Change) bool {
	for _, p := range plan {
		if samePkg(p.Name, p.Arch, c.Name, c.Arch) {
			return true
		}
	}
	return false
}

// escapeVersion encodes ':' like apt does in package file names (%3a).
func escapeVersion(v string) string { return strings.ReplaceAll(v, ":", "%3a") }

func stripEpoch(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		return rest
	}
	return v
}

// oldFileFor finds the previous-version package file of name/arch/version
// among files. It accepts the Debian naming name_version_arch.deb (epoch ':'
// written as %3a) and the rpm naming name-version-release.arch.rpm.
func oldFileFor(files []string, name, arch, version string) string {
	name, arch = splitArch(name, arch)
	if name == "" || version == "" {
		return ""
	}
	debPrefix := name + "_" + escapeVersion(version) + "_"
	debPrefixRaw := name + "_" + version + "_"
	rpmPrefix := name + "-" + stripEpoch(version) + "."
	for _, f := range files {
		base := filepath.Base(f)
		for _, prefix := range []string{debPrefix, debPrefixRaw} {
			if rest, ok := strings.CutPrefix(base, prefix); ok {
				fileArch, ext, ok := strings.Cut(rest, ".")
				if ok && ext != "" && fileArch != "" && (arch == "" || fileArch == arch || fileArch == "all" || fileArch == "noarch") {
					return f
				}
			}
		}
		if rest, ok := strings.CutPrefix(base, rpmPrefix); ok {
			if fileArch, ok := strings.CutSuffix(rest, ".rpm"); ok && fileArch != "" && !strings.Contains(fileArch, ".") &&
				(arch == "" || fileArch == arch || fileArch == "noarch") {
				return f
			}
		}
	}
	return ""
}

func describeVersion(v string) string {
	if v == "" {
		return "not installed"
	}
	return v
}

func changeText(c Change) string {
	n := c.Name
	if c.Arch != "" {
		n += ":" + c.Arch
	}
	return n + " " + describeVersion(c.From) + " -> " + describeVersion(c.To)
}

func changesText(cs []Change) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, changeText(c))
	}
	return strings.Join(parts, "; ")
}

func pkgsText(ps []Pkg) string {
	parts := make([]string, 0, len(ps))
	for _, p := range ps {
		n := p.Name
		if p.Arch != "" && !strings.Contains(n, ":") {
			n += ":" + p.Arch
		}
		parts = append(parts, n+" "+p.Version)
	}
	return strings.Join(parts, ", ")
}
