package patch_test

// Crash recovery (Engine.Recover) for every journal state, manual rollback and
// its refusal, retention of old package files, List and Get.
// Journals are written the way the spec describes: StateDir/tx/<id>/tx.json
// holding the Tx as JSON.

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

const crashID = "20261217T233000Z-crash"

var mainSteps = []string{"checking-before", "snapshot", "fetching", "installing", "restarting", "checking"}

// crashInstalled: the host as a crash during the install left it — both
// targets upgraded and a new dependency libfoo installed.
func crashInstalled() []patch.Pkg {
	return []patch.Pkg{pkg("libssl3", "amd64", verFix), pkg("openssl", "amd64", verFix), pkg("nginx", "amd64", verNginx), pkg("libfoo", "amd64", "1.0-1")}
}

func crashDiff() []patch.Change {
	return append(debianPlan(), chg("libfoo", "amd64", "", "1.0-1"))
}

// writeCrashJournal writes the journal a tx leaves when it stops in state.
func writeCrashJournal(e *env, state string, stateful bool) patch.Tx {
	e.t.Helper()
	r := debianRequest()
	r.Checks = nil
	r.Stateful = stateful
	tx := patch.Tx{ID: crashID, State: state, Request: r, Plan: debianPlan()}
	reached := slices.Index(mainSteps, state)
	if reached < 0 { // rolling-back and terminal states went through the whole main path
		reached = len(mainSteps) - 1
	}
	for i, s := range mainSteps[:reached+1] {
		tx.Events = append(tx.Events, patch.Event{Time: t0.Add(time.Duration(i-30) * time.Minute), Step: s, Status: "started"})
	}
	if state == "rolling-back" {
		tx.Events = append(tx.Events, patch.Event{Time: t0.Add(-20 * time.Minute), Step: "rolling-back", Status: "started"})
	}
	if reached >= 1 {
		tx.Snapshot = debianInitial()
	}
	if reached >= 2 {
		tx.OldFiles = append(tx.OldFiles, e.seedOldFile(crashID, pkg("libssl3", "amd64", verOld)))
	}
	if reached >= 3 {
		tx.OldFiles = append(tx.OldFiles, e.seedOldFile(crashID, pkg("openssl", "amd64", verOld)))
	}
	if reached >= 4 {
		tx.Diff = crashDiff()
	}
	writeJournal(e.t, e.dir, tx)
	return tx
}

func findTx(txs []patch.Tx, id string) (patch.Tx, bool) {
	for _, tx := range txs {
		if tx.ID == id {
			return tx, true
		}
	}
	return patch.Tx{}, false
}

func expectRecovered(t *testing.T, e *env, txs []patch.Tx, want string) {
	t.Helper()
	got, ok := findTx(txs, crashID)
	if !ok {
		t.Errorf("Recover did not return the tx it handled")
	} else if got.State != want {
		t.Errorf("Recover returned state %q, want %q\n%s", got.State, want, eventsText(got))
	}
	if j := readJournal(t, e.dir, crashID); j.State != want {
		t.Errorf("journal state %q after Recover, want %q", j.State, want)
	}
	if g, err := e.eng.Get(crashID); err != nil || g.State != want {
		t.Errorf("Get = state %q, err %v; want %q", g.State, err, want)
	}
}

// The manager shows and mails the first failed event as the cause.
func expectCrashEvent(t *testing.T, txs []patch.Tx, step string) {
	t.Helper()
	tx, _ := findTx(txs, crashID)
	i := slices.IndexFunc(tx.Events, func(e patch.Event) bool { return e.Status == "failed" })
	if i < 0 || tx.Events[i].Step != step || tx.Events[i].DetailKey != patch.ReasonCrash {
		t.Errorf("the first failed event does not say that scve stopped at %s\n%s", step, eventsText(tx))
	}
}

func TestRecoverNothingChangedYet(t *testing.T) {
	for _, state := range []string{"checking-before", "snapshot", "fetching"} {
		t.Run(state, func(t *testing.T) {
			e := newEnv(t)
			writeCrashJournal(e, state, false)
			txs, err := e.recover()
			if err != nil {
				t.Fatal(err)
			}
			expectRecovered(t, e, txs, "aborted")
			expectCrashEvent(t, txs, state)
			expectNoPackageChange(t, e.pm)
			expectInstalled(t, e.pm, debianInitial())
		})
	}
}

func TestRecoverHalfChanged(t *testing.T) {
	for _, state := range []string{"installing", "restarting", "checking"} {
		t.Run(state, func(t *testing.T) {
			e := newEnv(t)
			e.pm.setInstalled(crashInstalled()...)
			writeCrashJournal(e, state, false)
			txs, err := e.recover()
			if err != nil {
				t.Fatal(err)
			}
			expectRecovered(t, e, txs, "rolled-back")
			expectCrashEvent(t, txs, state)
			restores := e.pm.callsOf("Restore")
			if len(restores) != 1 {
				t.Fatalf("Restore called %d times, want once", len(restores))
			}
			sameSet(t, "files restored", baseNames(restores[0].Files), debianOldFiles())
			expectRemove(t, restores[0].Remove, []patch.Change{chg("libfoo", "amd64", "", "1.0-1")})
			expectInstalled(t, e.pm, debianInitial())
			for _, m := range []string{"Fetch", "Install"} {
				if n := e.pm.count(m); n != 0 {
					t.Errorf("Recover called %s %d times", m, n)
				}
			}

			// A second Recover finds a terminal state and does nothing.
			if _, err := e.recover(); err != nil {
				t.Fatal(err)
			}
			if n := e.pm.count("Restore"); n != 1 {
				t.Errorf("second Recover restored again (Restore %d)", n)
			}
		})
	}
	t.Run("stateful", func(t *testing.T) {
		e := newEnv(t)
		e.pm.setInstalled(crashInstalled()...)
		writeCrashJournal(e, "installing", true)
		txs, err := e.recover()
		if err != nil {
			t.Fatal(err)
		}
		expectRecovered(t, e, txs, "failed-needs-human")
		if n := e.pm.count("Restore"); n != 0 {
			t.Errorf("Restore called %d times on a stateful host", n)
		}
		expectInstalled(t, e.pm, crashInstalled())
	})
}

// rolling-back: run the rollback again; it restores to the snapshot.
func TestRecoverRollingBack(t *testing.T) {
	e := newEnv(t)
	// The interrupted rollback had already put libssl3 back.
	e.pm.setInstalled(pkg("libssl3", "amd64", verOld), pkg("openssl", "amd64", verFix), pkg("libfoo", "amd64", "1.0-1"))
	tx0 := writeCrashJournal(e, "rolling-back", false)
	txs, err := e.recover()
	if err != nil {
		t.Fatal(err)
	}
	expectRecovered(t, e, txs, "rolled-back")
	restores := e.pm.callsOf("Restore")
	if len(restores) == 0 {
		t.Fatal("rollback was not run again")
	}
	files := baseNames(restores[len(restores)-1].Files)
	if !slices.Contains(files, pkgFile("deb", pkg("openssl", "amd64", verOld))) {
		t.Errorf("files restored %q do not include openssl's old file", files)
	}
	allowed := baseNames(tx0.OldFiles)
	for _, f := range files {
		if !slices.Contains(allowed, f) {
			t.Errorf("restored %s, which is not one of the tx's old files %q", f, allowed)
		}
	}
	expectRemove(t, restores[len(restores)-1].Remove, []patch.Change{chg("libfoo", "amd64", "", "1.0-1")})
	expectInstalled(t, e.pm, debianInitial())
}

func TestRecoverTerminalStatesDoNothing(t *testing.T) {
	for _, state := range []string{"done", "refused", "unhealthy-before", "aborted", "rolled-back", "rollback-failed", "failed-needs-human"} {
		t.Run(state, func(t *testing.T) {
			e := newEnv(t)
			e.pm.setInstalled(crashInstalled()...)
			writeCrashJournal(e, state, false)
			if _, err := e.recover(); err != nil {
				t.Fatal(err)
			}
			if j := readJournal(t, e.dir, crashID); j.State != state {
				t.Errorf("journal state changed to %q", j.State)
			}
			expectNoPackageChange(t, e.pm)
			expectInstalled(t, e.pm, crashInstalled())
		})
	}
}

func TestRecoverEmptyStateDir(t *testing.T) {
	e := newEnv(t)
	txs, err := e.recover()
	if err != nil || len(txs) != 0 {
		t.Errorf("Recover on an empty StateDir = %d txs, err %v", len(txs), err)
	}
}

func TestManualRollback(t *testing.T) {
	e := newEnv(t)
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
	e.clk.Advance(time.Hour)

	rb, err := e.rollback(tx.ID)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.State != "rolled-back" {
		t.Fatalf("state %q, want rolled-back\n%s", rb.State, eventsText(rb))
	}
	restores := e.pm.callsOf("Restore")
	if len(restores) != 1 {
		t.Fatalf("Restore called %d times, want once", len(restores))
	}
	sameSet(t, "files restored", baseNames(restores[0].Files), debianOldFiles())
	expectInstalled(t, e.pm, debianInitial())
}

// Refuse when a package of the diff is no longer at the version the tx left,
// and name the package and both versions.
func TestManualRollbackRefusedWhenChangedSince(t *testing.T) {
	cases := []struct {
		name   string
		change func(e *env)
		words  []string
		now    []patch.Pkg
	}{
		{"upgraded since", func(e *env) { e.pm.setInstalled(pkg("openssl", "amd64", verNext)) },
			[]string{"openssl", verFix, verNext},
			[]patch.Pkg{pkg("libssl3", "amd64", verFix), pkg("openssl", "amd64", verNext), pkg("nginx", "amd64", verNginx)}},
		{"removed since", func(e *env) { e.pm.removeInstalled("openssl", "amd64") },
			[]string{"openssl", verFix},
			[]patch.Pkg{pkg("libssl3", "amd64", verFix), pkg("nginx", "amd64", verNginx)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			tx, err := e.apply(debianRequest())
			expectState(t, tx, err, "done")
			c.change(e)
			e.pm.calls = nil // count only what the refused rollback does, not the apply above

			rb, err := e.rollback(tx.ID)
			if err == nil && rb.State != "refused" {
				t.Fatalf("manual rollback not refused: state %q", rb.State)
			}
			for _, m := range []string{"Restore", "Install"} {
				if n := e.pm.count(m); n != 0 {
					t.Errorf("%s called %d times on a refused rollback", m, n)
				}
			}
			g, gerr := e.eng.Get(tx.ID)
			if gerr != nil || g.State != "done" {
				t.Errorf("original tx state %q (err %v) after a refused rollback, want done", g.State, gerr)
			}
			expectMentions(t, refusalText(err, rb, g), c.words...)
			expectInstalled(t, e.pm, c.now)
		})
	}
}

func TestManualRollbackUnknownID(t *testing.T) {
	e := newEnv(t)
	if _, err := e.rollback("20991231T000000Z-nope"); err == nil {
		t.Error("Rollback of an unknown tx returned no error")
	}
	expectNoPackageChange(t, e.pm)
	if _, err := e.eng.Get("20991231T000000Z-nope"); err == nil {
		t.Error("Get of an unknown tx returned no error")
	}
}

func TestListNewestFirst(t *testing.T) {
	e := newEnv(t)
	if list, err := e.eng.List(); err != nil || len(list) != 0 {
		t.Fatalf("List on an empty StateDir = %d, %v", len(list), err)
	}
	var ids []string
	for i := 0; i < 3; i++ {
		e.pm.setInstalled(debianInitial()...)
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
		if slices.Contains(ids, tx.ID) {
			t.Fatalf("tx ID %q reused", tx.ID)
		}
		ids = append(ids, tx.ID)
		e.clk.Advance(time.Hour)
	}
	list, err := e.eng.List()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tx := range list {
		got = append(got, tx.ID)
	}
	want := slices.Clone(ids)
	slices.Reverse(want)
	if !slices.Equal(got, want) {
		t.Errorf("List order %q, want newest first %q", got, want)
	}
}

// ------------------------------------------------------------- retention

// seedFinished writes a finished (done) tx that ended at finished, with one
// old package file. File times are set too, so the result does not depend on
// whether the engine reads ages from the journal or from the files.
func seedFinished(e *env, finished time.Time) string {
	e.t.Helper()
	id := finished.Format("20060102T150405Z") + "-seed"
	old := e.seedOldFile(id, pkg("libssl3", "amd64", verOld))
	tx := patch.Tx{
		ID: id, State: "done", Request: debianRequest(), Plan: debianPlan(),
		Snapshot: debianInitial(), Diff: debianPlan(), OldFiles: []string{old},
		Events: []patch.Event{
			{Time: finished.Add(-6 * time.Minute), Step: "checking-before", Status: "started"},
			{Time: finished, Step: "checking", Status: "passed"},
		},
	}
	writeJournal(e.t, e.dir, tx)
	for _, p := range []string{old, filepath.Dir(old), journalPath(e.dir, id), filepath.Join(e.dir, "tx", id)} {
		if err := os.Chtimes(p, finished, finished); err != nil {
			e.t.Fatal(err)
		}
	}
	return old
}

func daysAgo(n int) time.Time { return t0.Add(-time.Duration(n) * 24 * time.Hour) }

// runRetention finishes one more tx and calls Recover, the two places where
// the engine can apply retention.
func runRetention(t *testing.T, e *env) patch.Tx {
	t.Helper()
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
	if _, err := e.recover(); err != nil {
		t.Fatal(err)
	}
	for _, f := range tx.OldFiles {
		if !fileExists(f) {
			t.Errorf("old file %s of the newest tx was deleted", f)
		}
	}
	return tx
}

func expectKept(t *testing.T, label string, files map[int]string, ages ...int) {
	t.Helper()
	for _, a := range ages {
		if !fileExists(files[a]) {
			t.Errorf("%s: old files of the tx finished %d days ago were deleted, want kept", label, a)
		}
	}
}

func expectDeleted(t *testing.T, label string, files map[int]string, ages ...int) {
	t.Helper()
	for _, a := range ages {
		if fileExists(files[a]) {
			t.Errorf("%s: old files of the tx finished %d days ago were kept, want deleted", label, a)
		}
	}
}

// Keep the old files of the last 5 finished tx or 30 days, whichever keeps more.
func TestRetention(t *testing.T) {
	seed := func(e *env, ages ...int) map[int]string {
		files := map[int]string{}
		for _, a := range ages {
			files[a] = seedFinished(e, daysAgo(a))
		}
		return files
	}
	t.Run("all older than 30 days: last 5 kept", func(t *testing.T) {
		e := newEnv(t)
		files := seed(e, 40, 41, 42, 43, 44, 45, 46, 47, 48)
		runRetention(t, e)
		// With the new tx counted, 40–43 are the other four of the last five;
		// 44 is the fifth only if retention ran before the new tx finished.
		expectKept(t, "count rule", files, 40, 41, 42, 43)
		expectDeleted(t, "count rule", files, 45, 46, 47, 48)
	})
	t.Run("all within 30 days: all kept", func(t *testing.T) {
		e := newEnv(t)
		files := seed(e, 1, 2, 3, 4, 5, 6, 7, 8, 9)
		runRetention(t, e)
		expectKept(t, "age rule", files, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	})
	t.Run("mixed: whichever keeps more", func(t *testing.T) {
		e := newEnv(t)
		files := seed(e, 10, 11, 12, 40, 41, 42, 43, 44, 45)
		runRetention(t, e)
		expectKept(t, "mixed", files, 10, 11, 12, 40)
		expectDeleted(t, "mixed", files, 42, 43, 44, 45)
	})
}
