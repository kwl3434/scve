package patch_test

// Regression tests for the third cross review of M3a (engine side), named
// after the finding numbers of the review (57-68 new; 13 and 30 are in
// review3_backend_test.go).
//
// Expectations come from docs/spec/m3-patch.md ("Rules added after the second
// review" and "Rules added after the first review" override older text) and
// from the expected results the findings state, not from the implementation.
// Only the fakes of fakes_test.go are used: nothing runs apt, dpkg, rpm, dnf,
// yum or systemctl, and nothing uses the network.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// ------------------------------------------------- 58: unjournaled automatic rollback

// Finding 58: the health checks fail after the install; the journal can record
// neither "rolling-back" nor the restore baseline, but the package manager
// still runs. scve dies while its restore unit is working, so the disk still
// says "checking". The next Recover read the installed list at once (it waits
// only for units of journals in installing or rolling-back) and planned a
// second restore while the first one was still running.
//
// Rules: "If packages may already have changed, the engine still tries to roll
// back" (first review); "Recover first waits until that unit is no longer
// active (systemctl is-active) before reading the installed list" (second
// review). Expected (finding): when the rollback could not be recorded, the
// next run treats the existence and result of the restore unit as unknown.
// So while the restore unit scve-tx-<id>-rolling-back is still active,
// Recover reads no installed list and starts no Restore.
func TestReview3_58_UnjournaledAutoRollbackIsNotReadOverARunningRestore(t *testing.T) {
	e := newEnv(t)
	e.failHTTPAfterInstall()

	var mu sync.Mutex
	var id string
	var checking []byte // the journal as the disk holds it when the writes start failing
	running := false    // the restore unit started by the crashed scve is still working
	var capture sync.Once
	e.probe.onProbe = func(kind, target, phase string, n int) {
		if phase != "after" {
			return
		}
		capture.Do(func() {
			j := liveJournal(t, e.dir)
			b, err := os.ReadFile(journalPath(e.dir, j.ID))
			if err != nil {
				t.Errorf("read journal: %v", err)
				return
			}
			mu.Lock()
			id, checking = j.ID, b
			mu.Unlock()
			breakJournal(t, journalPath(e.dir, j.ID)) // every later journal write fails
		})
	}
	e.pm.onRestore = func(context.Context) {
		mu.Lock()
		running = true
		mu.Unlock()
		panic(simulatedCrash{}) // scve dies; the restore unit keeps running
	}
	crashOnce(func() { _, _ = e.eng.Apply(context.Background(), debianRequest()) })

	e.probe.mu.Lock()
	e.probe.onProbe = nil
	e.probe.mu.Unlock()
	e.pm.mu.Lock()
	e.pm.onRestore = nil
	e.pm.mu.Unlock()
	mu.Lock()
	txID, saved, started := id, checking, running
	mu.Unlock()
	if txID == "" || saved == nil {
		t.Fatal("the health checks after the install never ran")
	}
	if !started {
		t.Fatal("the automatic rollback did not run Restore; spec: if packages may already have changed, the engine still tries to roll back")
	}
	var onDisk patch.Tx
	if err := json.Unmarshal(saved, &onDisk); err != nil || onDisk.State != "checking" {
		t.Fatalf("journal before the failing writes: state %q (err %v), want checking", onDisk.State, err)
	}
	// The failed writes never reached the disk: tx.json still says checking.
	path := journalPath(e.dir, txID)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, saved, 0o644); err != nil {
		t.Fatal(err)
	}

	polls := 0
	e.svc.mu.Lock()
	e.svc.txUnit = func(unit string, n int) bool {
		if !strings.Contains(unit, txID) || !strings.Contains(unit, "rolling-back") {
			return false
		}
		mu.Lock()
		polls++
		still := polls <= 3
		finish := !still && running
		if finish {
			running = false
		}
		mu.Unlock()
		if finish { // the old restore unit completes and exits
			e.pm.setInstalled(debianInitial()...)
		}
		return still
	}
	e.svc.mu.Unlock()
	var early []string
	e.pm.mu.Lock()
	e.pm.onInstalled = func() {
		mu.Lock()
		if running {
			early = append(early, "Installed")
		}
		mu.Unlock()
	}
	e.pm.beforeRestore = func([]string, []patch.Pkg) {
		mu.Lock()
		if running {
			early = append(early, "Restore")
		}
		mu.Unlock()
	}
	e.pm.mu.Unlock()

	txs, err := e.recover()
	mu.Lock()
	seen := slices.Clone(early)
	mu.Unlock()
	if len(seen) > 0 {
		t.Errorf("Recover called %q while scve-tx-%s-rolling-back (started by the crashed scve, never journaled) was still active; "+
			"its existence and result must be treated as unknown", seen, txID)
	}
	got, _ := findTx(txs, txID)
	if got.State == "rolled-back" {
		expectInstalled(t, e.pm, debianInitial())
	}
	t.Logf("Recover: state %q, err %v", got.State, err)
}

// ------------------------------------------------- 60: retry keeps unresolved changes

// Finding 60: tx A added libfoo; B later installed app, which needs libfoo.
// Rolling A back removed both, so it ended rollback-failed naming app. A
// manual retry of A without putting app back cleared BeforeRestore and
// Mismatches; libfoo was already gone, so the new baseline had no app and the
// retry declared rolled-back.
//
// Rules: "A rollback is verified against the whole installed list ... every
// name outside the tx's diff must be unchanged, otherwise rollback-failed
// naming the extra changes." Expected (finding): the retry keeps the
// unresolved changes the earlier attempt caused; no rolled-back while app is
// missing. Once app is back, the retry may succeed.
func TestReview3_60_RetryKeepsUnresolvedChangesOfEarlierAttempt(t *testing.T) {
	e := newEnv(t)
	e.pm.extra = []patch.Change{chg("libfoo", "amd64", "", "1.0-1")} // tx A pulls in libfoo
	a, err := e.apply(debianRequest())
	expectState(t, a, err, "done")
	e.pm.extra = nil
	e.clk.Advance(time.Hour)
	app := pkg("app", "amd64", "2.0-1") // installed later by B, needs libfoo
	e.pm.setInstalled(app)
	e.pm.beforeRestore = func(files []string, remove []patch.Pkg) {
		if slices.ContainsFunc(remove, func(p patch.Pkg) bool { return p.Name == "libfoo" }) {
			e.pm.removeInstalled("app", "amd64") // removed together with libfoo
		}
	}
	first, err := e.rollback(a.ID)
	if first.State != "rollback-failed" {
		t.Fatalf("first rollback of A: state %q (err %v), want rollback-failed naming app (finding 39)\n%s", first.State, err, eventsText(first))
	}
	e.pm.mu.Lock()
	e.pm.beforeRestore = nil
	e.pm.mu.Unlock()

	// Retry without putting app back.
	e.clk.Advance(time.Minute)
	retry, err := e.rollback(a.ID)
	if retry.State == "rolled-back" {
		t.Errorf("retry declared rolled-back while app %s, removed by the first attempt, is still missing\n%s", app.Version, eventsText(retry))
	}
	if j := readJournal(t, e.dir, a.ID); j.State == "rolled-back" {
		t.Errorf("journal of A says rolled-back while app is still missing")
	}
	if retry.State == "rollback-failed" {
		expectMentions(t, refusalText(err, retry)+strings.Join(keysChanges(retry.Mismatches), "\n"), "app")
	}

	// app is put back: now the rollback of A can be proven.
	e.pm.setInstalled(app)
	e.clk.Advance(time.Minute)
	again, err := e.rollback(a.ID)
	if again.State != "rolled-back" {
		t.Errorf("retry after app was put back: state %q (err %v), want rolled-back\n%s", again.State, err, eventsText(again))
	}
}

// ------------------------------------------------- 61: after-rollback state without proof

// Finding 61: a journal with schema 1, a valid request and snapshot and the
// diff foo 1->2, in state hook-after-rollback, but with no restore baseline
// and no record of a verified restore, passed validation; Recover finished the
// last step and wrote rolled-back while the host still had foo 2.
//
// Rules: "No success without proof. rolled-back requires a successful
// Installed read after the restore that matches the snapshot for every changed
// name". Expected (finding): such a journal is corrupt, or the whole installed
// list is verified again. Either way it never ends rolled-back with foo 2.
func TestReview3_61_AfterRollbackStateWithoutProofIsNotSuccess(t *testing.T) {
	e := newEnv(t)
	foo1, foo2 := pkg("foo", "amd64", "1"), pkg("foo", "amd64", "2")
	e.pm.setInstalled(foo2) // the host still has foo 2
	r := debianRequest()
	r.Targets = []patch.Pkg{foo2}
	r.Checks = nil
	diff := []patch.Change{chg("foo", "amd64", "1", "2")}
	tx := patch.Tx{
		ID: crashID, State: "hook-after-rollback", Request: r,
		Plan: diff, Snapshot: append(debianInitial(), foo1), Diff: diff,
		OldFiles: []string{e.seedOldFile(crashID, foo1)},
		Reason:   patch.ReasonCheckFailed,
		Events: []patch.Event{
			{Time: t0.Add(-30 * time.Minute), Step: "checking-before", Status: "started"},
			{Time: t0.Add(-28 * time.Minute), Step: "installing", Status: "started"},
			{Time: t0.Add(-25 * time.Minute), Step: "checking", Status: "started"},
			{Time: t0.Add(-10 * time.Minute), Step: "hook-after-rollback", Status: "started"},
		},
	}
	writeJournal(t, e.dir, tx) // no before_restore, no verified restore
	txs, err := e.recover()
	got, ok := findTx(txs, crashID)
	j := readJournal(t, e.dir, crashID)
	fooBack := slices.Contains(e.pm.list(), foo1)
	if ok && got.State == "rolled-back" && !fooBack {
		t.Errorf("Recover returned rolled-back while foo is still %s (err %v)\n%s", foo2.Version, err, eventsText(got))
	}
	if j.State == "rolled-back" && !fooBack {
		t.Errorf("journal says rolled-back while foo is still %s", foo2.Version)
	}
	t.Logf("Recover: state %q (found %v), journal %q, err %v", got.State, ok, j.State, err)
}

// ------------------------------------------------- 62: empty plan, stale target

// Finding 62: the target foo:amd64=2 was already installed during the check
// before, so the plan was empty; another job then put foo 1 back before the
// final snapshot, and the tx ended done with foo 1 recorded.
//
// Rule: "After Install, every target must be installed at exactly the
// requested version" (no success without proof). Expected (finding): the last
// snapshot is checked for every target's name, arch and version. A tx that
// ends done has foo:amd64 at 2.
func TestReview3_62_EmptyPlanChecksTargetsInLastSnapshot(t *testing.T) {
	e := newEnv(t)
	foo1, foo2 := pkg("foo", "amd64", "1"), pkg("foo", "amd64", "2")
	e.pm.setInstalled(foo2)
	e.pm.offer(internalRepo, "foo=1", "foo=2")
	var once sync.Once
	e.probe.onProbe = func(kind, target, phase string, n int) {
		once.Do(func() { e.pm.setInstalled(foo1) }) // another job, right after the check before
	}
	r := debianRequest()
	r.Targets = []patch.Pkg{foo2}
	tx, err := e.apply(r)
	if tx.State == "done" && !slices.Contains(e.pm.list(), foo2) {
		t.Errorf("tx ended done while foo:amd64 is %v, want 2 (snapshot %q)\n%s", keysPkgs(e.pm.list()), keysPkgs(tx.Snapshot), eventsText(tx))
	}
	if j := readJournal(t, e.dir, tx.ID); j.State == "done" && !slices.Contains(e.pm.list(), foo2) {
		t.Errorf("journal says done while foo:amd64 is not at 2")
	}
	t.Logf("state %q reason %q err %v", tx.State, tx.Reason, err)
}

// ------------------------------------------------- 63: APT's own lock wait

// Finding 63: after the snapshot another APT job got the dpkg lock first and
// installed app; scve's apt-get waited inside (DPkg::Lock::Timeout), then
// installed the targets and returned success, so scve's own retry never ran.
// The health check then failed and the automatic rollback removed app as part
// of this tx's change.
//
// Expected (finding): changes another job made during the wait are told apart;
// without proof of who made them the automatic removal stops. The fake gives
// the engine no such proof, so app (not in the plan, appearing while Install
// waited) is never removed by the automatic rollback.
func TestReview3_63_ChangesByAnotherJobDuringAptLockWaitAreNotRemoved(t *testing.T) {
	e := newEnv(t)
	e.failHTTPAfterInstall()
	app := pkg("app", "amd64", "2.0-1")
	var once sync.Once
	e.pm.onInstall = func(context.Context) {
		once.Do(func() {
			// apt-get waits for the dpkg lock while another apt-get installs app.
			e.pm.setInstalled(app)
			e.clk.Advance(2 * time.Minute)
		})
	}
	tx, err := e.apply(debianRequest())
	for _, c := range e.pm.callsOf("Restore") {
		for _, rm := range c.Remove {
			if rm.Name == "app" {
				t.Errorf("the automatic rollback removed app, installed by another job while apt-get waited for the lock (remove list %v)", c.Remove)
			}
		}
	}
	if !slices.Contains(e.pm.list(), app) {
		t.Errorf("app %s is no longer installed after the rollback", app.Version)
	}
	t.Logf("state %q reason %q err %v; diff %q", tx.State, tx.Reason, err, keysChanges(tx.Diff))
}

// ------------------------------------------------- 67: re-check files before a retry

// Finding 67: in a manual rollback the saved .deb passed its hash check; the
// first restore failed to get the lock, and during the wait the file was
// replaced by one with the same name, arch and version but other content. The
// retry re-read the installed list and the database state only and passed the
// same file list again.
//
// Rule: "Saved old package files: their SHA-256 is recorded when first saved;
// a file whose hash differs is never reused". Expected (finding): the hash is
// checked again right before the restore command is run again.
func TestReview3_67_OldFileIsRecheckedBeforeRestoreRetry(t *testing.T) {
	e := newEnv(t)
	a, err := e.apply(debianRequest())
	expectState(t, a, err, "done")
	e.clk.Advance(time.Hour)

	target := ""
	for _, f := range a.OldFiles {
		if strings.HasPrefix(filepath.Base(f), "openssl_") {
			target = f
		}
	}
	if target == "" {
		t.Fatalf("no saved old file of openssl in %q", a.OldFiles)
	}
	e.pm.mu.Lock()
	e.pm.lockedUntil = e.clk.Now().Add(30 * time.Second) // the first Restore cannot get the lock
	e.pm.mu.Unlock()
	var mu sync.Mutex
	tampered := false
	e.clk.mu.Lock()
	e.clk.onSleep = func(ctx context.Context, d time.Duration) {
		if e.pm.count("Restore") == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if tampered {
			return
		}
		tampered = true
		if err := os.WriteFile(target, []byte("fake package openssl "+verOld+"\nTAMPERED\n"), 0o644); err != nil {
			t.Errorf("replace %s: %v", target, err)
		}
	}
	e.clk.mu.Unlock()
	var used []string
	e.pm.mu.Lock()
	e.pm.beforeRestore = func(files []string, _ []patch.Pkg) {
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), "TAMPERED") {
				used = append(used, f)
			}
		}
	}
	e.pm.mu.Unlock()

	tx, err := e.rollback(a.ID)
	mu.Lock()
	didTamper := tampered
	mu.Unlock()
	if !didTamper {
		t.Fatalf("no lock wait after the first Restore (state %q, err %v, Restore calls %d); the scenario needs a retry", tx.State, err, e.pm.count("Restore"))
	}
	if len(used) > 0 {
		t.Errorf("the restore retry used %q, whose content changed after its hash was checked", used)
	}
	t.Logf("manual rollback: state %q, err %v", tx.State, err)
}
