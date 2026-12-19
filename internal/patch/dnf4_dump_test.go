package patch

import (
	"context"
	"slices"
	"testing"
)

// Found on a real AlmaLinux 9 host (dnf-plugins-core 4.3.0): config-manager
// --dump without a section argument prints only [main]; "*" is needed to
// see the configured repositories.
func TestDnf4DumpAsksForEveryRepository(t *testing.T) {
	run := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		switch {
		case slices.Equal(args, []string{"--version"}):
			return []byte("4.14.0\n"), nil, 0, nil
		case len(args) > 0 && args[0] == "config-manager":
			if args[len(args)-1] != "*" {
				return []byte("[main]\ngpgcheck = 1\n"), nil, 0, nil
			}
			return []byte("[main]\ngpgcheck = 1\n[corp]\nenabled = 1\nbaseurl = http://mirror.corp/repo\n"), nil, 0, nil
		}
		return nil, nil, 0, nil
	})
	d := &dnf{run: run, root: t.TempDir()}
	view, err := d.repositoryView(context.Background(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(view, func(s yumSection) bool { return s.id == "corp" }) {
		t.Fatalf("repository view %+v misses corp", view)
	}
}
