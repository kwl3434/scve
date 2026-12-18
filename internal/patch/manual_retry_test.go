package patch_test

import (
	"errors"
	"slices"
	"testing"
)

func TestManualRetryRefreshesRestoreBaseline(t *testing.T) {
	e := newEnv(t)
	first, err := e.apply(debianRequest())
	expectState(t, first, err, "done")
	e.pm.restoreErrOnly = true
	e.pm.errs["Restore"] = errors.New("restore failed")
	failed, err := e.rollback(first.ID)
	expectState(t, failed, err, "rollback-failed")

	app := pkg("app", "amd64", "2.0-1")
	e.pm.setInstalled(app)
	delete(e.pm.errs, "Restore")
	retry, err := e.rollback(first.ID)
	expectState(t, retry, err, "rolled-back")
	record := readJournal(t, e.dir, first.ID)
	if !slices.Contains(record.BeforeRestore, app) || !slices.Contains(e.pm.list(), app) || len(record.Mismatches) != 0 || record.Reason != "" {
		t.Fatal(record.BeforeRestore, record.Mismatches, record.Reason)
	}
}

func TestInterruptedManualRestoreKeepsBaseline(t *testing.T) {
	e := newEnv(t)
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
	app := pkg("app", "amd64", "2.0-1")
	tx.State, tx.ManualRollback = "rolling-back", true
	tx.BeforeRestore = append(e.pm.list(), app)
	writeJournal(t, e.dir, tx)
	got, err := e.recover()
	if err != nil || len(got) != 1 || got[0].State != "rollback-failed" || !slices.Contains(got[0].Mismatches, chg("app", "amd64", "2.0-1", "")) {
		t.Fatal(got, err)
	}
}
