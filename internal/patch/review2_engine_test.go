package patch_test

// Regression tests for the second cross review of M3a (engine side), named
// after the finding numbers of the review (1-36 "not fixed", 37-56 new).
//
// Expectations come from docs/spec/m3-patch.md, "Rules added after the second
// review" and "Rules added after the first review" (they override older text),
// and from the M3a contract above them — not from the implementation. Only
// the fakes of fakes_test.go are used: nothing runs apt, dpkg, rpm, dnf, yum or
// systemctl, and nothing uses the network.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// ---------------------------------------------------------------- helpers

// crashOnce runs f and swallows a simulatedCrash panic (the process "dies").
func crashOnce(f func()) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(simulatedCrash); !ok {
				panic(r)
			}
		}
	}()
	f()
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// expectChangesBlocked: Apply refuses (or fails) and nothing downloads or
// changes packages.
func expectChangesBlocked(t *testing.T, e *env, what string) {
	t.Helper()
	tx, err := e.apply(debianRequest())
	if err == nil && tx.State != "refused" {
		t.Errorf("Apply with %s: state %q, want refused\n%s", what, tx.State, eventsText(tx))
	}
	for _, m := range []string{"Fetch", "Install", "Restore"} {
		if n := e.pm.count(m); n != 0 {
			t.Errorf("%s called %d times with %s", m, n, what)
		}
	}
}

// ------------------------------------------------- 27: localhost checks

// Finding 27: a server-defined check on "localhost" passed validation and was
// resolved again at connect time, so a host whose "localhost" resolves to an
// outside address could be probed there. Expected (finding): connect directly
// to loopback, or resolve once, verify the address is local and pin it. The
// engine therefore either refuses the check or hands the Prober a loopback
// address literal — never the name.
// Assumption: the pinning is visible at the Prober interface (the fake Prober
// does no name resolution of its own).
func TestReview2_27_LocalhostCheckIsPinnedToLoopback(t *testing.T) {
	for _, c := range []patch.Check{
		{Kind: "port", Addr: "localhost:8080"},
		{Kind: "http", URL: "http://localhost:8080/health"},
	} {
		t.Run(c.Kind, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{c}
			tx, err := e.apply(r)
			if tx.State == "refused" {
				expectNoPackageChange(t, e.pm)
				return
			}
			calls := e.probe.callsOf(c.Kind, "", "")
			if len(calls) == 0 {
				t.Fatalf("state %q (err %v) but the %s check was never probed", tx.State, err, c.Kind)
			}
			for _, pc := range calls {
				host := pc.Target
				if c.Kind == "http" {
					u, perr := url.Parse(pc.Target)
					if perr != nil {
						t.Errorf("probed URL %q does not parse: %v", pc.Target, perr)
						continue
					}
					host = u.Hostname()
				} else if h, _, serr := net.SplitHostPort(pc.Target); serr == nil {
					host = h
				}
				ip, perr := netip.ParseAddr(host)
				if perr != nil || !ip.Unmap().IsLoopback() {
					t.Errorf("server-defined %s check %q probed as %q: want a loopback address literal, not a name resolved at connect time", c.Kind, c.Addr+c.URL, pc.Target)
				}
			}
		})
	}
}

// ------------------------------------------------- 30: --plan runs nothing

// Finding 30: --plan ran local command checks (which may change files).
// Rule: "--plan runs no checks that can change anything: local command checks
// are listed but not run in a plan."
func TestReview2_30_PlanRunsNoCommandChecks(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("command fails=%v", fails), func(t *testing.T) {
			e := newEnv(t)
			if fails {
				e.probe.command = func([]string, string, int) error { return errors.New("exit status 1") }
			}
			r := debianRequest()
			r.Checks = append(r.Checks, patch.Check{Kind: "command", Argv: []string{"/usr/local/sbin/count-runs", "/var/tmp/runs"}, Local: true})
			tx, err := e.plan(r)
			if n := len(e.probe.callsOf("command", "", "")); n != 0 {
				t.Errorf("Plan ran the local command check %d times; a plan runs no command checks", n)
			}
			if tx.State != "planned" {
				t.Errorf("Plan state %q (reason %q, err %v), want planned: the command check is listed, not run", tx.State, tx.Reason, err)
			}
			if fileExists(filepath.Join(e.dir, "tx.lock")) {
				t.Error("Plan created StateDir/tx.lock")
			}
		})
	}
}

// ------------------------------------------------- 36: own errors translated

// Finding 36: scve's own error details (here "journal id mismatch") stayed
// English after a translated reason. Rule: "Every user-facing detail is an
// i18n key with parameters, including scve's own errors (journal id mismatch,
// bad local checks file)." The refusal Apply and Plan report for a journal
// whose id differs from its directory must render without that English text.
func TestReview2_36_JournalIDMismatchDetailIsTranslated(t *testing.T) {
	english := []string{"journal id mismatch", "id mismatch", "invalid journal state"}
	e := newEnv(t)
	tx := patch.Tx{ID: "20261217T233000Z-other", State: "done", Request: debianRequest(), Snapshot: debianInitial(), Plan: debianPlan(), Diff: debianPlan()}
	writeJournal(t, e.dir, tx)
	// The journal is moved under another directory name.
	if err := os.Rename(filepath.Join(e.dir, "tx", tx.ID), filepath.Join(e.dir, "tx", crashID)); err != nil {
		t.Fatal(err)
	}
	for _, op := range []struct {
		name string
		run  func() (patch.Tx, error)
	}{
		{"Plan", func() (patch.Tx, error) { return e.plan(debianRequest()) }},
		{"Apply", func() (patch.Tx, error) { return e.apply(debianRequest()) }},
	} {
		t.Run(op.name, func(t *testing.T) {
			got, err := op.run()
			if got.State != "refused" {
				t.Fatalf("%s state %q (err %v), want refused while a journal is unreadable", op.name, got.State, err)
			}
			if got.Reason == "" {
				t.Error("refused without a reason key")
			}
			for _, lang := range []string{"ko", "ja", "zh-TW"} {
				for _, ev := range got.Events {
					text := ev.Text(lang)
					for _, w := range english {
						if strings.Contains(strings.ToLower(text), w) {
							t.Errorf("%s event %q in %s still contains the English detail %q: %q (key %q params %q)", op.name, ev.Step, lang, w, text, ev.DetailKey, ev.Params)
						}
					}
				}
			}
		})
	}
}

// ------------------------------------------------- 37: wait for the old writer

// Finding 37: after scve died, the package manager it started could still be
// running; recovery read the installed list at once, saw "no change" and
// declared rolled-back, then the old process finished the install. Rule:
// "Recover first waits until that unit [scve-tx-<id>-<step>] is no longer
// active (systemctl is-active) before reading the installed list."
// Assumption: the engine asks through Services.Active with a unit name that
// starts with scve-tx-<id>.
func TestReview2_37_RecoverWaitsForOldPackageManagerUnit(t *testing.T) {
	e := newEnv(t)
	writeCrashJournal(e, "installing", false) // the host is still at the snapshot
	var mu sync.Mutex
	polls, done := 0, false
	var units []string
	finish := func() { // the old package manager completes the install and exits
		mu.Lock()
		first := !done
		done = true
		mu.Unlock()
		if first {
			e.pm.setInstalled(crashInstalled()...)
		}
	}
	e.svc.txUnit = func(unit string, n int) bool {
		mu.Lock()
		units = append(units, unit)
		if !strings.Contains(unit, crashID) {
			mu.Unlock()
			return false
		}
		polls++
		running := polls <= 3
		mu.Unlock()
		if !running {
			finish()
		}
		return running
	}
	txs, err := e.recover()
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	mu.Lock()
	asked := polls
	mu.Unlock()
	finish() // a writer nobody waited for finishes now
	if asked == 0 {
		t.Errorf("Recover never asked whether scve-tx-%s-* is still active (asked about %q)", crashID, units)
	} else if asked < 4 {
		t.Errorf("Recover stopped asking while the unit was still active (%d polls)", asked)
	}
	expectInstalled(t, e.pm, debianInitial())
	got, ok := findTx(txs, crashID)
	if !ok || got.State != "rolled-back" {
		t.Errorf("Recover returned %q (found %v), want rolled-back after the old writer finished\n%s", got.State, ok, eventsText(got))
	}
}

// ------------------------------------------------- 38: journals without a snapshot

// Finding 38: a journal without a snapshot was read as "everything installed is
// new" and recovery removed every package. Rule: "Journals carry schema: 1. A
// journal without it, or without a snapshot and request while in a state
// after snapshot, is corrupt: changes are blocked and a person must act." With
// the first-review rule, Recover returns an error and Apply refuses.
func TestReview2_38_SnapshotlessJournalIsCorrupt(t *testing.T) {
	req := mustJSON(t, debianRequest())
	snap := mustJSON(t, debianInitial())
	cases := []struct {
		name    string
		journal map[string]any
	}{
		{"finding input: no schema, no snapshot", map[string]any{"id": crashID, "state": "installing"}},
		{"installing without snapshot", map[string]any{"schema": 1, "id": crashID, "state": "installing", "request": req, "plan": mustJSON(t, debianPlan())}},
		{"restarting without request", map[string]any{"schema": 1, "id": crashID, "state": "restarting", "snapshot": snap, "plan": mustJSON(t, debianPlan()), "diff": mustJSON(t, crashDiff())}},
		{"rolling-back without snapshot", map[string]any{"schema": 1, "id": crashID, "state": "rolling-back", "request": req, "diff": mustJSON(t, crashDiff())}},
		{"checking with empty snapshot", map[string]any{"schema": 1, "id": crashID, "state": "checking", "request": req, "snapshot": []any{}, "diff": mustJSON(t, crashDiff())}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.pm.setInstalled(crashInstalled()...)
			writeRawJournal(t, e.dir, crashID, c.journal)
			before, err := os.ReadFile(journalPath(e.dir, crashID))
			if err != nil {
				t.Fatal(err)
			}
			txs, rerr := e.recover()
			if rerr == nil {
				got, _ := findTx(txs, crashID)
				t.Errorf("Recover returned no error for a corrupt journal (tx state %q)", got.State)
			}
			if n := e.pm.count("Restore"); n != 0 {
				t.Errorf("Restore called %d times from a corrupt journal (remove lists %v)", n, e.pm.callsOf("Restore"))
			}
			expectInstalled(t, e.pm, crashInstalled())
			if after, err := os.ReadFile(journalPath(e.dir, crashID)); err != nil || string(after) != string(before) {
				t.Errorf("the corrupt journal was changed or removed (err %v); a person must resolve it", err)
			}
			expectChangesBlocked(t, e, "a corrupt journal")
			expectInstalled(t, e.pm, crashInstalled())
		})
	}
}

// ------------------------------------------------- 39: whole-list verification

// Finding 39: a rollback verified only the names in the tx's diff; a package the
// package manager removed as well (app, which needs libfoo) went unnoticed.
// Rule: "A rollback is verified against the whole installed list: ... every
// name outside the tx's diff must be unchanged, otherwise rollback-failed
// naming the extra changes."
func TestReview2_39_RollbackVerifiesWholeInstalledList(t *testing.T) {
	e := newEnv(t)
	e.pm.extra = []patch.Change{chg("libfoo", "amd64", "", "1.0-1")} // tx A pulls in libfoo
	a, err := e.apply(debianRequest())
	expectState(t, a, err, "done")
	e.pm.extra = nil
	e.clk.Advance(time.Hour)
	app := pkg("app", "amd64", "2.0-1") // installed later and depends on libfoo
	e.pm.setInstalled(app)
	e.pm.beforeRestore = func(files []string, remove []patch.Pkg) {
		if slices.ContainsFunc(remove, func(p patch.Pkg) bool { return p.Name == "libfoo" }) {
			e.pm.removeInstalled("app", "amd64") // removed together with libfoo
		}
	}
	tx, err := e.rollback(a.ID)
	expectState(t, tx, err, "rollback-failed")
	text := refusalText(err, tx) + strings.Join(keysChanges(tx.Mismatches), "\n")
	expectMentions(t, text, "app")
}

// ------------------------------------------------- 40: journals of the first commit

// Finding 40: a manual-rollback journal written by 415f4c2 has no
// manual_rollback field; recovery took it for an automatic rollback, diffed the
// whole snapshot again and removed nginx, installed after the tx. Rule: such a
// journal has no "schema": 1 and is corrupt — changes are blocked and a person
// must act.
func TestReview2_40_PreSchemaManualRollbackJournalNeedsHuman(t *testing.T) {
	e := newEnv(t)
	nginx := pkg("nginx", "amd64", verNginx)
	snapshot := []patch.Pkg{pkg("libssl3", "amd64", verOld), pkg("openssl", "amd64", verOld)} // before nginx existed
	tx := patch.Tx{
		ID: crashID, State: "rolling-back", Request: debianRequest(), Plan: debianPlan(),
		Snapshot: snapshot, Diff: debianPlan(),
		OldFiles: []string{
			e.seedOldFile(crashID, pkg("libssl3", "amd64", verOld)),
			e.seedOldFile(crashID, pkg("openssl", "amd64", verOld)),
		},
		Events: []patch.Event{
			{Time: t0.Add(-48 * time.Hour), Step: "checking-before", Status: "started"},
			{Time: t0.Add(-47 * time.Hour), Step: "checking", Status: "passed"},
			{Time: t0.Add(-10 * time.Minute), Step: "rolling-back", Status: "started", Detail: "manual rollback"},
		},
	}
	writeJournalFields(t, e.dir, tx, map[string]any{"schema": nil, "manual_rollback": nil, "scope_unknown": nil, "digests": nil})
	e.pm.installed = map[string]patch.Pkg{}
	e.pm.setInstalled(pkg("libssl3", "amd64", verFix), pkg("openssl", "amd64", verFix), nginx)
	installed := e.pm.list()

	txs, err := e.recover()
	got, _ := findTx(txs, crashID)
	if err == nil && got.State != "failed-needs-human" && got.State != "rollback-failed" {
		t.Errorf("Recover of a journal without schema: err nil and state %q; want an error (corrupt journal) or a state that needs a person", got.State)
	}
	for _, c := range e.pm.callsOf("Restore") {
		for _, r := range c.Remove {
			if r.Name == "nginx" {
				t.Errorf("recovery removed nginx, which the tx never changed")
			}
		}
	}
	if n := e.pm.count("Restore"); n != 0 {
		t.Errorf("Restore called %d times from a journal whose scope cannot be trusted", n)
	}
	expectInstalled(t, e.pm, installed)
}

// ------------------------------------------------- 43: plan vs diff by version

// Finding 43: the plan adds kernel-core 611 only; the real transaction also
// removed kernel-core 427, whose package file cannot be obtained. inPlan
// compared names only, so the removal counted as planned and the tx ended done.
// Rules: "The plan-vs-diff comparison compares direction and version, not just
// names"; step 8: "the diff contains a package not in the plan whose old file is
// missing ... → roll back"; 427 cannot come back, so the rollback cannot prove
// the snapshot: rollback-failed.
func TestReview2_43_UnplannedVersionRemovalWithoutFileFails(t *testing.T) {
	e := newKernelEnv(t)
	e.pm.extra = []patch.Change{chg("kernel-core", "x86_64", k427, "")}
	e.pm.setMissing("kernel-core", k427)
	tx, err := e.apply(kernelRequest())
	if tx.State == "done" {
		t.Fatalf("tx ended done although kernel-core %s was removed outside the plan and cannot be restored\n%s", k427, eventsText(tx))
	}
	expectState(t, tx, err, "rollback-failed")
	found := false
	for _, m := range tx.Mismatches {
		found = found || m.Name == "kernel-core"
	}
	if !found {
		t.Errorf("Mismatches %v do not name kernel-core", keysChanges(tx.Mismatches))
	}
}

// ------------------------------------------------- 52: lock errors after a change

// Finding 52: dnf exit 200 ("problem with acquiring or releasing of locks")
// after the change was treated as "locked before start" and the install ran
// again. Rule: "Only lock failures detected before the transaction starts (apt
// Could not get lock, dnf exit 200 with no change in the installed list) are
// retried; after a lock wait, the engine reads the installed list again before
// any retry."
func TestReview2_52_LockErrorAfterChangeIsNotRetried(t *testing.T) {
	t.Run("exit 200 after the packages changed", func(t *testing.T) {
		e := newDnfEnv(t)
		e.pm.errs["Install"] = fmt.Errorf("%w: dnf exited with code 200: Failed to release the lock", patch.ErrDBLocked)
		tx, err := e.apply(dnfRequest())
		if n := e.pm.count("Install"); n != 1 {
			t.Errorf("Install ran %d times; a lock error after the installed list changed must not be retried", n)
		}
		// Step 8: install returned an error → roll back.
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, dnfInitial())
	})
	t.Run("locked before the start: installed list read again before the retry", func(t *testing.T) {
		e := newDnfEnv(t)
		var once sync.Once
		e.pm.onInstall = func(context.Context) {
			once.Do(func() {
				e.pm.mu.Lock()
				e.pm.lockedUntil = e.clk.Now().Add(30 * time.Second)
				e.pm.mu.Unlock()
			})
		}
		tx, err := e.apply(dnfRequest())
		expectState(t, tx, err, "done")
		var installs []int
		calls := e.pm.allCalls()
		for i, c := range calls {
			if c.Method == "Install" {
				installs = append(installs, i)
			}
		}
		if len(installs) < 2 {
			t.Fatalf("Install ran %d times; a lock failure before the start is retried", len(installs))
		}
		for k := 1; k < len(installs); k++ {
			read := false
			for _, c := range calls[installs[k-1]+1 : installs[k]] {
				read = read || c.Method == "Installed"
			}
			if !read {
				t.Errorf("Install retry %d ran without reading the installed list after the lock wait", k)
			}
		}
	})
}

// ------------------------------------------------- 54: after-rollback steps

// Finding 54: rolled-back was saved before the restarts, checks and the
// post_rollback hook, so a crash there skipped them for good. Rule: "The
// after-rollback steps are journaled (restarting-after-rollback,
// checking-after-rollback, hook-after-rollback); rolled-back is written only
// after them, and Recover resumes them."
func TestReview2_54_AfterRollbackStepsAreJournaled(t *testing.T) {
	e := newEnv(t)
	e.failHTTPAfterInstall()
	marker := filepath.Join(t.TempDir(), "post_rollback.ran")
	e.eng.Hooks.PostRollback = hookArgv(marker, "ok")
	stateNow := func() string {
		js := allJournals(t, e.dir)
		if len(js) != 1 {
			return fmt.Sprintf("<%d journals>", len(js))
		}
		return js[0].State
	}
	var mu sync.Mutex
	seen := map[string][]string{}
	note := func(what string) {
		s := stateNow()
		mu.Lock()
		seen[what] = append(seen[what], s)
		mu.Unlock()
	}
	e.svc.onRestart = func(unit, phase string) {
		if phase == "rollback" {
			note("restart")
		}
	}
	e.probe.onProbe = func(kind, target, phase string, n int) {
		if phase == "rollback" {
			note("check")
		}
	}
	e.probe.onHook = func([]string) { note("hook") }

	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "rolled-back")
	for what, want := range map[string]string{
		"restart": "restarting-after-rollback",
		"check":   "checking-after-rollback",
		"hook":    "hook-after-rollback",
	} {
		got := seen[what]
		if len(got) == 0 {
			if what == "hook" && fileExists(marker) {
				continue // the hook ran outside the Prober; its state cannot be observed here
			}
			t.Errorf("no after-rollback %s observed", what)
			continue
		}
		for _, s := range got {
			if s != want {
				t.Errorf("journal state during the after-rollback %s: %q, want %q (rolled-back only after these steps)", what, s, want)
			}
		}
	}
	if j := readJournal(t, e.dir, tx.ID); j.State != "rolled-back" {
		t.Errorf("final journal state %q, want rolled-back", j.State)
	}
}

// The journals here are the ones the engine itself leaves when scve dies in
// each after-rollback step (third review, finding 61: an after-rollback
// journal without the restore baseline and the proof of a verified restore may
// be treated as corrupt, so hand-written journals no longer fit).
func TestReview2_54_RecoverResumesAfterRollbackSteps(t *testing.T) {
	steps := []string{"restarting-after-rollback", "checking-after-rollback", "hook-after-rollback"}
	for i, state := range steps {
		t.Run(state, func(t *testing.T) {
			e := newEnv(t)
			e.failHTTPAfterInstall()
			marker := filepath.Join(t.TempDir(), "post_rollback.ran")
			e.eng.Hooks.PostRollback = hookArgv(marker, "ok")
			var once sync.Once
			crash := func() { once.Do(func() { panic(simulatedCrash{}) }) }
			switch i {
			case 0:
				e.svc.onRestart = func(unit, phase string) {
					if phase == "rollback" {
						crash()
					}
				}
			case 1:
				e.probe.onProbe = func(kind, target, phase string, n int) {
					if phase == "rollback" {
						crash()
					}
				}
			case 2:
				e.probe.onHook = func([]string) { crash() }
			}
			crashOnce(func() { _, _ = e.eng.Apply(context.Background(), debianRequest()) })
			e.svc.mu.Lock()
			e.svc.onRestart = nil
			e.svc.mu.Unlock()
			e.probe.mu.Lock()
			e.probe.onProbe, e.probe.onHook = nil, nil
			e.probe.mu.Unlock()
			j := liveJournal(t, e.dir)
			if j.State != state {
				t.Fatalf("journal state after scve died in the %s step: %q", state, j.State)
			}
			expectInstalled(t, e.pm, debianInitial()) // the packages are back at the snapshot
			installs, restores := e.pm.count("Install"), e.pm.count("Restore")
			restarts := len(e.svc.restartedIn("rollback"))
			probes := len(e.probe.callsOf("http", healthURL, "rollback"))

			txs, err := e.recover()
			if err != nil {
				t.Fatalf("Recover of a journal in %s: %v", state, err)
			}
			got, ok := findTx(txs, j.ID)
			if !ok || got.State != "rolled-back" {
				t.Errorf("Recover returned state %q (found %v), want rolled-back\n%s", got.State, ok, eventsText(got))
			}
			if jj := readJournal(t, e.dir, j.ID); jj.State != "rolled-back" {
				t.Errorf("journal state %q, want rolled-back", jj.State)
			}
			if e.pm.count("Install") != installs || e.pm.count("Restore") != restores {
				t.Errorf("Recover called Install or Restore; the packages are already back")
			}
			if i == 0 && !slices.Contains(e.svc.restartedIn("rollback")[restarts:], "nginx.service") {
				t.Errorf("the interrupted after-rollback restart of nginx.service did not run")
			}
			if i <= 1 && len(e.probe.callsOf("http", healthURL, "rollback")) == probes {
				t.Errorf("the after-rollback checks did not run")
			}
			if !fileExists(marker) {
				t.Errorf("the post_rollback hook did not run")
			}
			expectInstalled(t, e.pm, debianInitial())
		})
	}
}

// ------------------------------------------------- 55: changed old files

// Finding 55: a saved old package file whose bytes changed (same name and
// metadata) was rejected once, then fetched "again" by reusing the same file,
// and its new hash overwrote the recorded one. Rule: "their SHA-256 is recorded
// when first saved; a file whose hash differs is never reused (fetch again from
// allowed sources or fail)."
func TestReview2_55_ChangedOldFileIsNeverReused(t *testing.T) {
	e := newEnv(t)
	e.pm.reuseExisting = true // a backend keeps a matching file it finds in old/
	e.pm.onInstall = func(context.Context) { panic(simulatedCrash{}) }
	crashOnce(func() { _, _ = e.eng.Apply(context.Background(), debianRequest()) })
	e.pm.mu.Lock()
	e.pm.onInstall = nil
	e.pm.mu.Unlock()
	j := liveJournal(t, e.dir)
	if j.State != "installing" {
		t.Fatalf("journal state after the crash %q, want installing", j.State)
	}
	e.pm.setInstalled(debianFixed()...) // the install completed

	tampered := ""
	for _, f := range j.OldFiles {
		if strings.HasPrefix(filepath.Base(f), "openssl_") {
			tampered = f
		}
	}
	if tampered == "" {
		t.Fatalf("no saved old file of openssl in %q", j.OldFiles)
	}
	if err := os.WriteFile(tampered, []byte("fake package openssl "+verOld+"\nTAMPERED\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var used []string
	e.pm.beforeRestore = func(files []string, _ []patch.Pkg) {
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), "TAMPERED") {
				used = append(used, f)
			}
		}
	}
	txs, err := e.recover()
	if len(used) > 0 {
		t.Errorf("the rollback used %q, whose hash differs from the one recorded when it was saved", used)
	}
	got, _ := findTx(txs, j.ID)
	if got.State == "rolled-back" {
		expectInstalled(t, e.pm, debianInitial())
	} else {
		t.Logf("Recover ended %q (err %v): the changed file was refused", got.State, err)
	}
}
