package match

import (
	"cmp"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/risk"
	"github.com/kwl3434/scve/internal/vulndb"
)

// Library is one language package found in the files of a system.
type Library struct {
	Ecosystem string // "PyPI", "npm", "Go" or "Maven", as in OSV
	Name      string
	Version   string
	Location  string // file or directory it was found in
}

// NeedsRebuild is the fix state of a library with a fixed version: scve never
// changes it, because it belongs to an application that must be tested or
// built again by its owner.
const NeedsRebuild = "needs-rebuild"

// Libraries matches language packages. db must hold their ecosystems.
func Libraries(libs []Library, db *vulndb.DB, kev map[string]vulndb.KEV, epss map[string]float64) ([]Finding, error) {
	if db == nil {
		return nil, fs.ErrInvalid
	}
	now := time.Now().UTC()
	var groups []findingGroup
	positions := map[Library]int{}
	for _, l := range libs {
		for _, v := range db.Lookup(l.Ecosystem, l.Name) {
			hit, fix, score, err := evaluate(v, l.Ecosystem, target{l.Name, l.Version})
			if err != nil {
				// A version that does not follow the rules of its ecosystem,
				// such as a local build, cannot be judged.
				continue
			}
			if !hit {
				continue
			}
			for _, id := range libraryIDs(v) {
				key := l
				key.Version = l.Version + "\x00" + id
				i, exists := positions[key]
				if !exists {
					i = len(groups)
					positions[key] = i
					groups = append(groups, findingGroup{Finding: Finding{Package: l.Name, InstalledVersion: l.Version, ID: id, Ecosystem: l.Ecosystem, Location: l.Location}})
				}
				if err := groups[i].merge(l.Ecosystem, v.ID, fix, score); err != nil {
					return nil, err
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
		f.Fix = "no-fix"
		if f.FixedVersion != "" {
			f.Fix = NeedsRebuild
		}
		risk.Prioritize(&f, g.score, now, risk.DefaultPolicy())
		if malicious(f.ID) {
			f.Priority, f.Due = "urgent", now.Add(risk.DefaultPolicy().UrgentDue)
		}
		out = append(out, f)
	}
	return out, nil
}

// OSV lists packages that are malware themselves as MAL-YEAR-NUMBER.
func malicious(id string) bool { return strings.HasPrefix(id, "MAL-") }

// libraryIDs names a finding by CVE. The databases of the language ecosystems
// describe one problem under several IDs (GHSA, PYSEC, GO); without a CVE they
// meet at the GitHub ID.
func libraryIDs(v vulndb.Vuln) []string {
	ids := findingIDs(v)
	if len(ids) != 1 || ids[0] != v.ID || malicious(v.ID) {
		return ids
	}
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(id, "GHSA-") {
			return []string{id}
		}
	}
	return ids
}

// languageOrder returns the version order of a language ecosystem.
func languageOrder(ecosystem string) func(a, b string) (int, error) {
	switch ecosystem {
	case "npm", "Go":
		return compareSemver
	case "PyPI":
		return comparePython
	case "Maven":
		return func(a, b string) (int, error) { return compareMaven(a, b), nil }
	}
	return nil
}

// https://semver.org/#spec-item-11
var semver = regexp.MustCompile(`^v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]*)?$`)

func compareSemver(a, b string) (int, error) {
	x, y := semver.FindStringSubmatch(strings.TrimSpace(a)), semver.FindStringSubmatch(strings.TrimSpace(b))
	if x == nil || y == nil {
		return 0, fs.ErrInvalid
	}
	for i := 1; i <= 3; i++ {
		if c := number(x[i], y[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case x[4] == y[4]:
		return 0, nil
	case x[4] == "":
		return 1, nil
	case y[4] == "":
		return -1, nil
	}
	p, q := strings.Split(x[4], "."), strings.Split(y[4], ".")
	for i := range min(len(p), len(q)) {
		m, n := digits(p[i]), digits(q[i])
		c := 0
		switch {
		case m && n:
			c = number(p[i], q[i])
		case m:
			c = -1
		case n:
			c = 1
		default:
			c = strings.Compare(p[i], q[i])
		}
		if c != 0 {
			return c, nil
		}
	}
	return cmp.Compare(len(p), len(q)), nil
}

// https://packaging.python.org/en/latest/specifications/version-specifiers/
var pythonVersion = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
	`(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?([0-9]*))?` +
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]*))?` +
	`(?:[-_.]?(dev)[-_.]?([0-9]*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

type pythonKey struct {
	epoch, release  string
	pre, preN       string // "" sorts by phase below
	post, dev       string // "" = absent, otherwise digits
	hasPost, hasDev bool
	phase           int
	local           []string
}

func parsePython(v string) (k pythonKey, ok bool) {
	m := pythonVersion.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return k, false
	}
	k.epoch, k.release, k.preN = m[1], m[2], m[4]
	k.hasPost = m[5] != "" || m[6] != ""
	k.post = m[5] + m[7]
	k.hasDev, k.dev = m[8] != "", m[9]
	switch m[3] {
	case "a", "alpha":
		k.phase = 1
	case "b", "beta":
		k.phase = 2
	case "c", "rc", "pre", "preview":
		k.phase = 3
	default:
		// 1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1
		k.phase = 4
		if k.hasDev && !k.hasPost {
			k.phase = 0
		}
	}
	if m[10] != "" {
		k.local = strings.FieldsFunc(m[10], func(r rune) bool { return strings.ContainsRune("-_.", r) })
	}
	return k, true
}

func comparePython(a, b string) (int, error) {
	x, ok := parsePython(a)
	y, ok2 := parsePython(b)
	if !ok || !ok2 {
		return 0, fs.ErrInvalid
	}
	flag := func(p, q bool) int {
		switch {
		case p == q:
			return 0
		case p:
			return 1
		}
		return -1
	}
	if c := number(x.epoch, y.epoch); c != 0 {
		return c, nil
	}
	p, q := strings.Split(x.release, "."), strings.Split(y.release, ".")
	for i := range max(len(p), len(q)) {
		m, n := "", ""
		if i < len(p) {
			m = p[i]
		}
		if i < len(q) {
			n = q[i]
		}
		if c := number(m, n); c != 0 {
			return c, nil
		}
	}
	if c := cmp.Or(cmp.Compare(x.phase, y.phase), number(x.preN, y.preN), flag(x.hasPost, y.hasPost), number(x.post, y.post),
		-flag(x.hasDev, y.hasDev), number(x.dev, y.dev)); c != 0 {
		return c, nil
	}
	for i := range min(len(x.local), len(y.local)) {
		m, n := digits(x.local[i]), digits(y.local[i])
		c := 0
		switch {
		case m && n:
			c = number(x.local[i], y.local[i])
		case m != n:
			c = flag(m, n)
		default:
			c = strings.Compare(x.local[i], y.local[i])
		}
		if c != 0 {
			return c, nil
		}
	}
	return cmp.Compare(len(x.local), len(y.local)), nil
}

// https://maven.apache.org/pom.html#version-order-specification
type mavenToken struct {
	dash  bool // separated by "-" or by a change between digits and letters
	value string
}

var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

func mavenTokens(v string) []mavenToken {
	var out []mavenToken
	dash := false
	add := func(s string, beforeDigit bool) {
		switch s = strings.ToLower(s); s {
		case "cr":
			s = "rc"
		case "ga", "final", "release":
			s = ""
		case "a", "b", "m":
			if beforeDigit {
				s = map[string]string{"a": "alpha", "b": "beta", "m": "milestone"}[s]
			}
		}
		if digits(s) {
			if s = strings.TrimLeft(s, "0"); s == "" {
				s = "0"
			}
		}
		// ".qualifier" and "-qualifier" are the same.
		out = append(out, mavenToken{dash || !digits(s), s})
	}
	start := 0
	for i := 0; i <= len(v); i++ {
		if i == len(v) || v[i] == '.' || v[i] == '-' {
			if i == start {
				add("0", false)
			} else {
				add(v[start:i], false)
			}
			if i < len(v) {
				dash = v[i] == '-'
			}
			start = i + 1
		} else if i > start && digit(v[i]) != digit(v[i-1]) {
			add(v[start:i], digit(v[i]))
			dash, start = true, i
		}
	}
	// Trailing null values are dropped, also before each hyphen.
	null := func(t mavenToken) bool { return t.value == "0" || t.value == "" }
	for end := len(out); end > 1; {
		i := end
		for i > 1 && null(out[i-1]) {
			i--
		}
		out = append(out[:i], out[end:]...)
		for end = min(i, len(out)); end > 1; {
			end--
			if out[end].dash {
				break
			}
		}
	}
	return out
}

func compareMaven(a, b string) int {
	x, y := mavenTokens(strings.TrimSpace(a)), mavenTokens(strings.TrimSpace(b))
	for i := range max(len(x), len(y)) {
		// The shorter version continues with values that mean nothing.
		pad := func(other mavenToken) mavenToken {
			if !other.dash && digits(other.value) {
				return mavenToken{false, "0"}
			}
			return mavenToken{other.dash, ""}
		}
		var p, q mavenToken
		switch {
		case i >= len(x):
			q = y[i]
			p = pad(q)
		case i >= len(y):
			p = x[i]
			q = pad(p)
		default:
			p, q = x[i], y[i]
		}
		if c := compareMavenToken(p, q); c != 0 {
			return c
		}
	}
	return 0
}

// qualifier < "-number" < ".number"
func compareMavenToken(p, q mavenToken) int {
	rank := func(t mavenToken) int {
		switch {
		case !digits(t.value):
			return 0
		case t.dash:
			return 1
		}
		return 2
	}
	if c := cmp.Compare(rank(p), rank(q)); c != 0 {
		return c
	}
	if digits(p.value) {
		return number(p.value, q.value)
	}
	order := func(s string) int {
		if i := slices.Index(mavenQualifiers, s); i >= 0 {
			return i
		}
		return len(mavenQualifiers)
	}
	return cmp.Or(cmp.Compare(order(p.value), order(q.value)), strings.Compare(p.value, q.value))
}
