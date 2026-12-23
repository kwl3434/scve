package match_test

import (
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/match"
)

// Cases from the tests of apk-tools (test/version.data).
func TestApkVersionOrder(t *testing.T) {
	for _, line := range strings.Split(strings.TrimSpace(`
2.34 > 0.1.0_alpha
0.1.0_alpha = 0.1.0_alpha
0.1.0_alpha < 0.1.3_alpha
0.1.3_alpha > 0.1.0_alpha
0.1.0_alpha2 > 0.1.0_alpha
0.1.0_alpha < 2.2.39-r1
2.2.39-r1 > 1.0.4-r3
1.0.4-r3 < 1.0.4-r4
1.0.4-r4 < 1.6
1.6 > 1.0.2
1.0.2 > 0.7-r1
0.7-r1 < 1.0.0
1.0.0 < 1.0.1
1.0.1 < 1.1
1.1 > 1.1_alpha1
1.1_alpha1 < 1.2.1
1.2.1 > 1.2
1.3_alpha < 1.3.1
1.3.1 < 1.3.2
0.1.0 < 0.1.0.1
1.4 < 1.4a
1.4a < 1.4b
1.0_p10 > 1.0_p9
1.0_rc1 < 1.0
1.0_git20200101 > 1.0
3.0.12-r4 < 3.0.13-r0
1.02 < 1.1
1.01 < 1.02
1.36.1-r29 < 1.36.1-r30`), "\n") {
		f := strings.Fields(line)
		want := map[string]int{"<": -1, "=": 0, ">": 1}[f[1]]
		if got, err := match.CompareVersions("Alpine:v3.22", f[0], f[2]); err != nil || got != want {
			t.Errorf("%s: %d, %v", line, got, err)
		}
		if got, err := match.CompareVersions("Alpine:v3.22", f[2], f[0]); err != nil || got != -want {
			t.Errorf("reversed %s: %d, %v", line, got, err)
		}
	}
}
