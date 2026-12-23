package match

import (
	"cmp"
	"io/fs"
	"regexp"
	"strings"
)

// Alpine: digits{.digits}{letter}{_suffix{digits}}{~hash}{-r#}
// https://wiki.alpinelinux.org/wiki/Package_policies and apk_version.c
var apkVersion = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)([a-z]?)((?:_[a-z]+[0-9]*)*)(?:~[0-9a-f]+)?(?:-r([0-9]+))?$`)
var apkSuffix = regexp.MustCompile(`_([a-z]+)([0-9]*)`)

var apkSuffixes = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func compareApk(a, b string) (int, error) {
	x, y := apkVersion.FindStringSubmatch(a), apkVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, fs.ErrInvalid
	}
	p, q := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := range min(len(p), len(q)) {
		c := 0
		if i > 0 && (p[i][0] == '0' || q[i][0] == '0') {
			// 1.02 is older than 1.1: a leading zero makes it a fraction.
			c = strings.Compare(strings.TrimRight(p[i], "0"), strings.TrimRight(q[i], "0"))
		} else {
			c = number(p[i], q[i])
		}
		if c != 0 {
			return c, nil
		}
	}
	if c := cmp.Or(cmp.Compare(len(p), len(q)), strings.Compare(x[2], y[2])); c != 0 {
		return c, nil
	}
	s, t := apkSuffix.FindAllStringSubmatch(x[3], -1), apkSuffix.FindAllStringSubmatch(y[3], -1)
	for i := range max(len(s), len(t)) {
		rank := func(list [][]string) (int, string) {
			if i >= len(list) {
				return 0, ""
			}
			return apkSuffixes[list[i][1]], list[i][2]
		}
		m, mn := rank(s)
		n, nn := rank(t)
		if c := cmp.Or(cmp.Compare(m, n), number(mn, nn)); c != 0 {
			return c, nil
		}
	}
	return number(x[4], y[4]), nil
}
