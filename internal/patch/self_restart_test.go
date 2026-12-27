package patch

import (
	"context"
	"os"
	"slices"
	"testing"
)

// The agent continues as a new version without a new process, so
// needs-restarting lists it for as long as it runs. Restarting it would end
// the transaction that it carries out.
func TestNeverRestartsItself(t *testing.T) {
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "needs-restarting" {
			return nil, nil, -1, os.ErrNotExist
		}
		return []byte("scve-agent.service\nnginx.service\nscve-server.service\n"), nil, 0, nil
	})
	e := Engine{Svc: NewSystemd(r)}
	tx := Tx{Diff: []Change{{Name: "brotli", From: "1", To: "2"}}}
	checks := []Check{{Kind: "unit", Local: true, Unit: "scve-agent"}}
	units, note := e.unitsFor(t.Context(), append(tx.Diff, Change{Name: "scve-agent", To: "2"}), checks)
	units = e.excludeRebootOnly(&tx, units)
	if note != "" || !slices.Equal(units, []string{"nginx.service"}) {
		t.Fatal(units, note)
	}
}
