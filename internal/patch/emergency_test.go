package patch_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
)

func TestReview3_58_EmergencyBaselinePrecedesRestore(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(map[bool]string{false: "fallback", true: "both unavailable"}[blocked], func(t *testing.T) {
			e := newEnv(t)
			e.failHTTPAfterInstall()
			var once sync.Once
			var path string
			var before []patch.Pkg
			e.probe.onProbe = func(_, _, phase string, _ int) {
				if phase != "after" {
					return
				}
				once.Do(func() {
					tx := liveJournal(t, e.dir)
					main := journalPath(e.dir, tx.ID)
					path = filepath.Join(filepath.Dir(main), "emergency.json")
					before = e.pm.list()
					breakJournal(t, main)
					if blocked {
						if err := os.MkdirAll(filepath.Join(path, "blocker"), 0700); err != nil {
							t.Error(err)
						}
					}
				})
			}
			started := false
			e.pm.onRestore = func(context.Context) {
				started = true
				if blocked {
					return
				}
				var record patch.Tx
				b, err := os.ReadFile(path)
				if err != nil || json.Unmarshal(b, &record) != nil || record.State != "rolling-back" || record.Schema != 1 || len(record.Diff) == 0 || !slices.Equal(record.BeforeRestore, before) {
					t.Error("restore started without a durable scope and baseline", err)
				}
				panic(simulatedCrash{})
			}
			if blocked {
				tx, err := e.eng.Apply(t.Context(), debianRequest())
				if err == nil || tx.State != patch.StateRollbackFailed || tx.Reason != patch.ReasonJournal || e.pm.count("Restore") != 1 {
					t.Fatalf("unrecorded restore: state %q reason %q err %v", tx.State, tx.Reason, err)
				}
				expectInstalled(t, e.pm, debianInitial())
			} else {
				crashOnce(func() { _, _ = e.eng.Apply(t.Context(), debianRequest()) })
			}
			if path == "" || !started {
				t.Fatal("unexpected emergency launch", blocked, started)
			}
		})
	}
}
