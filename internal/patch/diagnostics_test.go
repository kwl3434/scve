package patch_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

func TestInterruptWaitsForInstallAndUndo(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.pm.onInstall = func(writer context.Context) {
		cancel()
		if writer.Done() != nil || writer.Err() != nil {
			t.Error("install inherited interrupt")
		}
		_ = e.clk.Sleep(writer, 15*time.Minute)
	}
	e.pm.onRestore = func(writer context.Context) {
		if writer.Done() != nil || writer.Err() != nil {
			t.Error("restore inherited interrupt")
		}
		_ = e.clk.Sleep(writer, 15*time.Minute)
	}
	tx, err := e.applyCtx(ctx, debianRequest())
	expectState(t, tx, err, patch.StateRolledBack)
	if tx.Reason != patch.ReasonInterrupted || e.pm.count("Install") != 1 || e.pm.count("Restore") != 1 {
		t.Fatal(tx.State, tx.Reason)
	}
	expectInstalled(t, e.pm, debianInitial())
}

func TestInstallLockRefusal(t *testing.T) {
	e := newEnv(t)
	e.eng.LockWait = 15 * time.Second
	e.pm.onInstall = func(context.Context) {
		e.pm.mu.Lock()
		e.pm.lockedUntil = t0.Add(time.Hour)
		e.pm.mu.Unlock()
	}
	tx, err := e.apply(debianRequest())
	expectRefused(t, tx, err)
	if tx.Reason != patch.ReasonDBLocked || e.pm.count("Restore") != 0 || len(tx.Events[len(tx.Events)-1].Params) == 0 {
		t.Fatal("did not report a lock refusal")
	}
	expectInstalled(t, e.pm, debianInitial())
}

func TestRefusalDetailsSurviveJournalAndJSON(t *testing.T) {
	for _, tc := range []struct{ method, reason, want string }{
		{"port", patch.ReasonCheckNotAllowed, "203.0.113.9:443"},
		{"target", patch.ReasonInvalidTarget, "bad name"},
		{"Holds", patch.ReasonPackageManager, "lockfile-17"},
		{"Refresh", patch.ReasonPackageManager, "mirror-21"},
		{"DownloadSize", patch.ReasonSpaceUnknown, "missing-size-45"},
		{"Available", patch.ReasonPackageManager, "metadata-23"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			e := newEnv(t)
			req := debianRequest()
			switch tc.method {
			case "port":
				req.Checks = []patch.Check{{Kind: "port", Addr: tc.want}}
			case "target":
				req.Targets[0].Name = tc.want
			default:
				e.pm.errs[tc.method] = errors.New(tc.want + " https://example.test/path?x=private-marker")
			}
			var tx patch.Tx
			var err error
			if tc.method == "Available" {
				tx, err = e.plan(req)
			} else {
				tx, err = e.apply(req)
				tx = readJournal(t, e.dir, tx.ID)
			}
			expectRefused(t, tx, err)
			if tx.Reason != tc.reason {
				t.Fatal(tx.Reason)
			}
			for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
				b, err := json.Marshal(tx.Report(lang))
				if err != nil || strings.Contains(string(b), "private-marker") {
					t.Fatal("invalid or unredacted diagnostic")
				}
				var report patch.Tx
				if err := json.Unmarshal(b, &report); err != nil {
					t.Fatal(err)
				}
				ev := report.Events[len(report.Events)-1]
				if ev.DetailKey != tc.reason || !strings.Contains(strings.Join(ev.Params, " "), tc.want) || !strings.Contains(ev.Detail, tc.want) || ev.Detail != ev.Text(lang) {
					t.Fatal(lang, ev.DetailKey)
				}
			}
		})
	}
}
