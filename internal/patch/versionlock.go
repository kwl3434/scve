package patch

import (
	"regexp"
	"strings"

	"github.com/kwl3434/scve/internal/match"
)

// Keep complete rules. A bare name loses excludes, release globs and epochs.
// https://dnf-plugins-core.readthedocs.io/en/latest/versionlock.html
// https://dnf5.readthedocs.io/en/latest/commands/versionlock.8.html
func parseVersionlock(b []byte) []string {
	var rules []string
	five := false
	for _, l := range lines(b) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if n, ok := strings.CutPrefix(l, "Package name:"); ok {
			five = true
			rules = append(rules, "Package name: "+strings.TrimSpace(n))
			continue
		}
		if five {
			rules[len(rules)-1] += "\n" + l
			continue
		}
		if !strings.ContainsAny(l, " \t") {
			rules = append(rules, l)
		}
	}
	return rules
}

// Translate the shell's glob tokens to an anchored RE2 expression.
// In brackets ! negates, ] may appear first, and ranges and POSIX
// classes use the C locale (the backend runs with LC_ALL=C).
func glob(pattern, value string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '\\':
			if i+1 >= len(pattern) {
				return false
			}
			i++
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		case '[':
			j := i + 1
			negate := j < len(pattern) && (pattern[j] == '!' || pattern[j] == '^')
			if negate {
				j++
			}
			start := j
			if j < len(pattern) && pattern[j] == ']' {
				j++
			}
			for j < len(pattern) && pattern[j] != ']' {
				if pattern[j] == '\\' && j+1 < len(pattern) {
					j++
				} else if strings.HasPrefix(pattern[j:], "[:") {
					if end := strings.Index(pattern[j:], ":]"); end >= 0 {
						j += end + 1
					}
				}
				j++
			}
			if j >= len(pattern) {
				b.WriteString("\\[")
				continue
			}
			b.WriteByte('[')
			if negate {
				b.WriteByte('^')
			}
			b.WriteString(pattern[start : j+1])
			i = j
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	ok, _ := regexp.MatchString(b.String(), value)
	return ok
}

func rpmHeld(t Pkg, rules []string) bool {
	positive, allowed := false, false
	for _, raw := range rules {
		if rule, ok := strings.CutPrefix(raw, "Package name: "); ok {
			name, conditions, _ := strings.Cut(rule, "\n")
			if !glob(name, t.Name) {
				continue
			}
			positive = true
			ok := conditions != ""
			for _, line := range strings.Split(conditions, "\n") {
				if !matchesCondition(t, line) {
					ok = false
				}
			}
			allowed = allowed || ok
			continue
		}
		rule, exclude := strings.CutPrefix(raw, "!")
		if m := lockENVRA.FindStringSubmatch(rule); m != nil {
			epoch, rest, _ := strings.Cut(rule, ":")
			rule = m[1] + "-" + epoch + ":" + strings.TrimPrefix(rest, m[1]+"-")
		}
		// Split against the actual package name to preserve hyphenated names.
		matchedName := false
		hit := false
		for i, ch := range rule {
			if ch != '-' || !glob(rule[:i], t.Name) {
				continue
			}
			pat := rule[i+1:]
			// An EVR contains at most one hyphen (version-release).
			// A lock on bash-completion must not apply to bash.
			if strings.Count(pat, "-") > 1 {
				continue
			}
			matchedName = true
			v := t.Version
			if !strings.Contains(pat, ":") {
				v = stripEpoch(v)
			} else if !strings.Contains(v, ":") {
				v = "0:" + v
			}
			hit = glob(pat, v) || glob(pat, v+"."+t.Arch)
			if !strings.Contains(pat, "-") {
				version, _, _ := strings.Cut(v, "-")
				hit = hit || glob(pat, version)
			}
			if hit {
				break
			}
		}
		if !matchedName {
			if glob(rule, t.Name) {
				return true
			}
			continue
		}
		if exclude {
			if hit {
				return true
			}
			continue
		}
		positive = true
		allowed = allowed || hit
	}
	return positive && !allowed
}

func matchesCondition(t Pkg, line string) bool {
	f := strings.Fields(strings.TrimLeft(line, "- "))
	if len(f) != 3 {
		return false
	}
	v := t.Version
	switch strings.ToLower(f[0]) {
	case "arch":
		hit := glob(f[2], t.Arch)
		return (f[1] == "=" || f[1] == "==") && hit || f[1] == "!=" && !hit
	case "epoch":
		var ok bool
		v, _, ok = strings.Cut(v, ":")
		if !ok {
			v = "0"
		}
	case "evr":
	default:
		return false
	}
	c, err := match.CompareVersions("Red Hat", v, f[2])
	if err != nil {
		return false
	}
	switch f[1] {
	case "=", "==":
		return c == 0
	case "!=":
		return c != 0
	case ">":
		return c > 0
	case "<":
		return c < 0
	case ">=":
		return c >= 0
	case "<=":
		return c <= 0
	}
	return false
}
