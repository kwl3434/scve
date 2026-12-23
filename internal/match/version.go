package match

import (
	"cmp"
	"io/fs"
	"strings"
)

// CompareVersions follows the native ordering rules. Run the upstream
// comparison cases offline with go run ./internal/match/conformance.go.
// https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
// https://rpm.org/docs/6.0.x/man/rpm-version.7
// Compare epoch, upstream version and revision/release independently.
// Numeric runs are unbounded, so never convert them to machine integers.
func CompareVersions(ecosystem, a, b string) (int, error) {
	if order := languageOrder(ecosystem); order != nil {
		return order(a, b)
	}
	family, _, _ := strings.Cut(ecosystem, ":")
	compare := debPart
	switch family {
	case "Debian", "Ubuntu":
	case "Windows":
		return compareBuild(a, b)
	case "Alpine":
		return compareApk(a, b)
	case "Rocky Linux", "AlmaLinux", "Red Hat":
		compare = rpmPart
	default:
		return 0, fs.ErrInvalid
	}
	ae, av, ar := splitVersion(a)
	be, bv, br := splitVersion(b)
	if av == "" || bv == "" || !digits(ae) || !digits(be) {
		return 0, fs.ErrInvalid
	}
	if c := number(ae, be); c != 0 {
		return c, nil
	}
	if c := compare(av, bv); c != 0 {
		return c, nil
	}
	return compare(ar, br), nil
}

// compareBuild orders Windows builds: 10.0.20348.5870 < 10.0.20348.6016.
func compareBuild(a, b string) (int, error) {
	p, q := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(p), len(q)) {
		m, n := "0", "0"
		if i < len(p) {
			m = p[i]
		}
		if i < len(q) {
			n = q[i]
		}
		if !digits(m) || !digits(n) {
			return 0, fs.ErrInvalid
		}
		if c := number(m, n); c != 0 {
			return c, nil
		}
	}
	return 0, nil
}

func splitVersion(v string) (epoch, version, release string) {
	epoch, version, ok := strings.Cut(v, ":")
	if !ok {
		epoch, version = "0", v
	}
	if i := strings.LastIndexByte(version, '-'); i >= 0 {
		version, release = version[:i], version[i+1:]
	}
	return
}
func digit(c byte) bool  { return c >= '0' && c <= '9' }
func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func digits(s string) bool {
	for i := range len(s) {
		if !digit(s[i]) {
			return false
		}
	}
	return s != ""
}
func number(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}
func run(s string, accept func(byte) bool) (string, string) {
	i := 0
	for i < len(s) && accept(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func debOrder(s string) int {
	switch {
	case s == "" || digit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case letter(s[0]):
		return int(s[0])
	default:
		return int(s[0]) + 256
	}
}

func debPart(a, b string) int {
	for a != "" || b != "" {
		x, y := debOrder(a), debOrder(b)
		if x != y {
			return cmp.Compare(x, y)
		}
		if x != 0 {
			a, b = a[1:], b[1:]
			continue
		}
		n, restA := run(a, digit)
		m, restB := run(b, digit)
		if c := number(n, m); c != 0 {
			return c
		}
		a, b = restA, restB
	}
	return 0
}

// RPM ignores separators. Tilde precedes the end of a version and
// caret follows it, but precedes the next ordinary segment.
func rpmSegment(s string) (int, string, string) {
	for i := range len(s) {
		switch c := s[i]; {
		case c == '~':
			return -1, "", s[i+1:]
		case c == '^':
			return 1, "", s[i+1:]
		case letter(c):
			v, r := run(s[i:], letter)
			return 2, v, r
		case digit(c):
			v, r := run(s[i:], digit)
			return 3, v, r
		}
	}
	return 0, "", ""
}
func rpmPart(a, b string) int {
	for {
		ka, x, restA := rpmSegment(a)
		kb, y, restB := rpmSegment(b)
		if ka != kb {
			return cmp.Compare(ka, kb)
		}
		if ka == 0 {
			return 0
		}
		compare := strings.Compare
		if ka == 3 {
			compare = number
		}
		if c := compare(x, y); c != 0 {
			return c
		}
		a, b = restA, restB
	}
}
