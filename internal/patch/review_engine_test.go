package patch_test

// Regression tests for the first cross review of M3a (engine side).
//
// Every expectation comes from docs/spec/m3-patch.md, section "Rules added
// after the first review" (it overrides older text), and from the M3a
// contract above it — not from the implementation.
//
// Naming: the review findings file could not be read while these tests were
// written, so the tests are named after the spec rule they pin
// (TestReviewRule_...), not after a finding number.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// ------------------------------------------------- Plan is read-only

// Rule: "--plan and Engine.Plan are read-only. No lock file, no Refresh, no
// download, no Recover."
func TestReviewRule_PlanIsReadOnly(t *testing.T) {
	for _, c := range []struct {
		name string
		env  func(*testing.T) *env
		req  func() patch.Request
	}{
		{"apt", newEnv, debianRequest},
		{"dnf", newDnfEnv, dnfRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := c.env(t)
			tx, err := e.plan(c.req())
			if err != nil || tx.State != "planned" {
				t.Fatalf("Plan = state %q reason %q err %v, want planned", tx.State, tx.Reason, err)
			}
			for _, m := range []string{"Refresh", "Fetch", "Install", "Restore"} {
				if n := e.pm.count(m); n != 0 {
					t.Errorf("Plan called PackageManager.%s %d times; Plan is read-only", m, n)
				}
			}
			if fileExists(filepath.Join(e.dir, "tx.lock")) {
				t.Error("Plan created StateDir/tx.lock; Plan takes no lock file")
			}
			if entries, err := os.ReadDir(e.dir); err == nil && len(entries) > 0 {
				t.Errorf("Plan wrote %d entries into StateDir; want none", len(entries))
			}
		})
	}
}

// Rule: "If an unfinished tx exists, the plan says so" — and Plan must not
// recover it (no Recover, nothing restored, the journal untouched).
func TestReviewRule_PlanReportsUnfinishedTxWithoutRecovering(t *testing.T) {
	e := newEnv(t)
	e.pm.setInstalled(crashInstalled()...)
	writeCrashJournal(e, "installing", false)
	before, err := os.ReadFile(journalPath(e.dir, crashID))
	if err != nil {
		t.Fatal(err)
	}

	tx, err := e.plan(debianRequest())
	for _, m := range []string{"Refresh", "Fetch", "Install", "Restore"} {
		if n := e.pm.count(m); n != 0 {
			t.Errorf("Plan called PackageManager.%s %d times with an unfinished tx; Plan is read-only", m, n)
		}
	}
	after, rerr := os.ReadFile(journalPath(e.dir, crashID))
	if rerr != nil || !bytes.Equal(before, after) {
		t.Errorf("Plan changed the unfinished journal (err %v); Plan must not run Recover", rerr)
	}
	expectMentions(t, refusalText(err, tx), crashID)
	expectInstalled(t, e.pm, crashInstalled())
	if fileExists(filepath.Join(e.dir, "tx.lock")) {
		t.Error("Plan created StateDir/tx.lock")
	}
}

// Rule: "... and fix refuses until scve rollback/recovery has run."
func TestReviewRule_ApplyRefusesWhileTxUnfinished(t *testing.T) {
	e := newEnv(t)
	e.pm.setInstalled(crashInstalled()...)
	writeCrashJournal(e, "installing", false)

	tx, err := e.apply(debianRequest())
	if err == nil && tx.State != "refused" {
		t.Fatalf("Apply with an unfinished tx: state %q, want refused\n%s", tx.State, eventsText(tx))
	}
	for _, m := range []string{"Fetch", "Install"} {
		if n := e.pm.count(m); n != 0 {
			t.Errorf("Apply called %s %d times while another tx is unfinished", m, n)
		}
	}

	// After recovery has run, fix works again.
	if _, err := e.recover(); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	expectInstalled(t, e.pm, debianInitial())
	tx2, err := e.apply(debianRequest())
	expectState(t, tx2, err, "done")
}

// Rule: "Old-version availability is checked from repository metadata only
// (apt-cache madison/policy, dnf repoquery)." Step 1 still refuses a plan whose
// old versions cannot be restored, unless AllowNoRollback.
func TestReviewRule_PlanChecksOldVersionsFromMetadata(t *testing.T) {
	t.Run("old version offered by no repository", func(t *testing.T) {
		e := newEnv(t)
		e.pm.unoffer(internalRepo, "openssl="+verOld)
		tx, err := e.plan(debianRequest())
		if tx.State != "refused" {
			t.Fatalf("Plan state %q (reason %q, err %v), want refused: openssl %s cannot be restored", tx.State, tx.Reason, err, verOld)
		}
		expectMentions(t, refusalText(err, tx), "openssl")
		if n := e.pm.count("Fetch"); n != 0 {
			t.Errorf("Plan downloaded (Fetch %d times) to check availability", n)
		}
	})
	t.Run("old version only on a repository the request does not allow", func(t *testing.T) {
		e := newEnv(t)
		e.pm.unoffer(internalRepo, "openssl="+verOld)
		e.pm.offer(externalRepo, "openssl="+verOld)
		tx, err := e.plan(debianRequest()) // internal only
		if tx.State != "refused" {
			t.Fatalf("Plan state %q (reason %q, err %v), want refused: the old version is only on the external mirror", tx.State, tx.Reason, err)
		}
		if n := e.pm.count("Fetch"); n != 0 {
			t.Errorf("Plan called Fetch %d times", n)
		}
	})
	t.Run("AllowNoRollback", func(t *testing.T) {
		e := newEnv(t)
		e.pm.unoffer(internalRepo, "openssl="+verOld)
		r := debianRequest()
		r.AllowNoRollback = true
		tx, err := e.plan(r)
		if err != nil || tx.State != "planned" {
			t.Fatalf("Plan state %q reason %q err %v, want planned with AllowNoRollback", tx.State, tx.Reason, err)
		}
		if n := e.pm.count("Fetch"); n != 0 {
			t.Errorf("Plan called Fetch %d times", n)
		}
	})
}

// ------------------------------------------------- server-defined port checks

// Rule: "Server-defined port checks may target only loopback or the host's own
// addresses, like http."
func TestReviewRule_ServerPortCheckMustBeLocal(t *testing.T) {
	for _, addr := range []string{"203.0.113.5:5432", "198.51.100.7:443", "[2001:db8::1]:5432"} {
		t.Run("refuse "+addr, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{{Kind: "port", Addr: addr}}
			tx, err := e.apply(r)
			expectRefused(t, tx, err)
			if n := len(e.probe.callsOf("port", "", "")); n != 0 {
				t.Errorf("server-defined port check on %s probed %d times", addr, n)
			}
			expectNoPackageChange(t, e.pm)
			expectInstalled(t, e.pm, debianInitial())
		})
	}
	for _, addr := range []string{"127.0.0.1:5432", "[::1]:5432"} {
		t.Run("allow "+addr, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{{Kind: "port", Addr: addr}}
			tx, err := e.apply(r)
			expectState(t, tx, err, "done")
			if len(e.probe.callsOf("port", addr, "after")) == 0 {
				t.Errorf("%s was not probed", addr)
			}
		})
	}
	t.Run("local check may use any address", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Checks = []patch.Check{{Kind: "port", Addr: "203.0.113.5:5432", Local: true}}
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
	})
}

// ------------------------------------------------- journal failures

// breakJournal replaces tx.json by a non-empty directory, so the atomic
// replace (temp file + rename) of the next journal write fails.
func breakJournal(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Errorf("break journal: %v", err)
		return
	}
	if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o755); err != nil {
		t.Errorf("break journal: %v", err)
	}
}

// Rule: "If a step's journal cannot be written before the step, the step does
// not run."
func TestReviewRule_JournalFailureBeforeInstallStopsTx(t *testing.T) {
	e := newEnv(t)
	var once sync.Once
	e.pm.onFetch = func(context.Context) {
		once.Do(func() {
			j := liveJournal(t, e.dir)
			breakJournal(t, journalPath(e.dir, j.ID))
		})
	}
	tx, err := e.apply(debianRequest())
	if n := e.pm.count("Install"); n != 0 {
		t.Errorf("Install ran %d times although its journal could not be written", n)
	}
	if n := e.pm.count("Restore"); n != 0 {
		t.Errorf("Restore ran %d times although nothing changed", n)
	}
	if tx.State == "done" {
		t.Errorf("state done although the journal could not be written (err %v)", err)
	}
	expectInstalled(t, e.pm, debianInitial())
}

// Rule: "If packages may already have changed, the engine still tries to roll
// back and ends rollback-failed when the journal cannot record the result."
// The restarting step's journal cannot be written, so no restart and no
// check runs.
func TestReviewRule_JournalFailureAfterInstallRollsBackAndEndsRollbackFailed(t *testing.T) {
	e := newEnv(t)
	var once sync.Once
	e.pm.onInstall = func(context.Context) {
		once.Do(func() {
			j := liveJournal(t, e.dir)
			breakJournal(t, journalPath(e.dir, j.ID))
		})
	}
	tx, err := e.apply(debianRequest())
	if tx.State != "rollback-failed" {
		t.Fatalf("state %q (reason %q, err %v), want rollback-failed\n%s", tx.State, tx.Reason, err, eventsText(tx))
	}
	if n := e.pm.count("Restore"); n == 0 {
		t.Error("no rollback was attempted after the packages changed")
	}
	if got := e.svc.restartedIn("after"); len(got) != 0 {
		t.Errorf("units restarted %q although the restarting step could not be journaled", got)
	}
	if n := len(e.probe.callsOf("http", "", "after")); n != 0 {
		t.Errorf("health checks ran %d times although the step could not be journaled", n)
	}
	expectInstalled(t, e.pm, debianInitial())
}

// ------------------------------------------------- no success without proof

// Rule: "rolled-back requires a successful Installed read after the restore
// ... If the installed list cannot be read, the state is rollback-failed."
func TestReviewRule_RolledBackNeedsInstalledProof(t *testing.T) {
	listErr := errors.New("dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 4242")
	t.Run("automatic rollback", func(t *testing.T) {
		e := newEnv(t)
		e.failHTTPAfterInstall()
		e.pm.onRestore = func(context.Context) {
			e.pm.mu.Lock()
			e.pm.errs["Installed"] = listErr
			e.pm.mu.Unlock()
		}
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rollback-failed")
		if j := readJournal(t, e.dir, tx.ID); j.State != "rollback-failed" {
			t.Errorf("journal state %q, want rollback-failed", j.State)
		}
		expectInstalled(t, e.pm, debianInitial()) // the restore worked; only the proof is missing
	})
	t.Run("recovery", func(t *testing.T) {
		e := newEnv(t)
		e.pm.setInstalled(crashInstalled()...)
		writeCrashJournal(e, "installing", false)
		e.pm.errs["Installed"] = listErr
		txs, err := e.recover()
		if err != nil {
			t.Logf("Recover returned %v", err)
		}
		if got, ok := findTx(txs, crashID); ok && got.State == "rolled-back" {
			t.Errorf("Recover reported rolled-back without reading the installed list")
		}
		if j := readJournal(t, e.dir, crashID); j.State == "rolled-back" {
			t.Errorf("journal state rolled-back without reading the installed list")
		}
	})
}

// Rule: "After Install, every target must be installed at exactly the
// requested version, otherwise the tx fails and rolls back."
func TestReviewRule_TargetsMustBeInstalledExactly(t *testing.T) {
	t.Run("install reports success but one target is missing", func(t *testing.T) {
		e := newEnv(t)
		e.pm.installApplies = 1 // only libssl3; Install returns nil
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, debianInitial())
	})
	t.Run("a target ends at another version", func(t *testing.T) {
		e := newEnv(t)
		e.pm.extra = []patch.Change{chg("openssl", "amd64", verFix, verNext)}
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, debianInitial())
	})
}

// Rule: rolled-back compares "the full set of installed versions per name and
// arch (kernels and other multi-version packages)".
const (
	k427 = "0:5.14.0-427.13.1.el9_4"
	k503 = "0:5.14.0-503.14.1.el9_5"
	k611 = "0:5.14.0-611.5.1.el9_7"
)

func newKernelEnv(t *testing.T) *env {
	e := newDnfEnv(t)
	e.pm.mu.Lock()
	e.pm.multi["kernel-core"] = true
	e.pm.mu.Unlock()
	e.pm.setInstalled(pkg("kernel-core", "x86_64", k427), pkg("kernel-core", "x86_64", k503))
	e.pm.offer(yumInternal, "kernel-core="+k611)
	return e
}

func kernelInitial() []patch.Pkg {
	return append(dnfInitial(), pkg("kernel-core", "x86_64", k427), pkg("kernel-core", "x86_64", k503))
}

func kernelRequest() patch.Request {
	r := dnfRequest()
	r.Targets = []patch.Pkg{pkg("kernel-core", "x86_64", k611)}
	return r
}

func TestReviewRule_MultiVersionRollbackComparesFullSet(t *testing.T) {
	t.Run("only the added version is removed", func(t *testing.T) {
		e := newKernelEnv(t)
		e.failHTTPAfterInstall()
		tx, err := e.apply(kernelRequest())
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, kernelInitial())
	})
	t.Run("added version left behind", func(t *testing.T) {
		e := newKernelEnv(t)
		e.failHTTPAfterInstall()
		e.pm.restoreSkip["kernel-core"] = true
		tx, err := e.apply(kernelRequest())
		expectState(t, tx, err, "rollback-failed")
		found := false
		for _, m := range tx.Mismatches {
			if m.Name == "kernel-core" {
				found = true
			}
		}
		if !found {
			t.Errorf("Mismatches %v do not name kernel-core", keysChanges(tx.Mismatches))
		}
	})
}

// ------------------------------------------------- kernels

// Rule: "the engine recognises kernel packages by name (linux-image-*,
// linux-modules-*, kernel, kernel-core, kernel-modules*), sets RebootRequired
// when one changed". Services.RebootRequired reports false here.
func TestReviewRule_KernelByNameSetsRebootRequired(t *testing.T) {
	cases := []struct {
		name, arch, version string
		dnf                 bool
	}{
		{"linux-image-6.8.0-52-generic", "amd64", "6.8.0-52.52", false},
		{"linux-modules-6.8.0-52-generic", "amd64", "6.8.0-52.52", false},
		{"kernel", "x86_64", k611, true},
		{"kernel-core", "x86_64", k611, true},
		{"kernel-modules", "x86_64", k611, true},
		{"kernel-modules-extra", "x86_64", k611, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var e *env
			var r patch.Request
			if c.dnf {
				e, r = newDnfEnv(t), dnfRequest()
				e.pm.offer(yumInternal, c.name+"="+c.version)
			} else {
				e, r = newEnv(t), debianRequest()
				e.pm.offer(internalRepo, c.name+"="+c.version)
			}
			r.Targets = []patch.Pkg{pkg(c.name, c.arch, c.version)}
			tx, err := e.apply(r)
			expectState(t, tx, err, "done")
			if !tx.RebootRequired {
				t.Errorf("RebootRequired = false after %s changed", c.name)
			}
		})
	}
}

// ------------------------------------------------- manual rollback scope

type simulatedCrash struct{}

// Rule: "A manual rollback records its own scope (the diff of the tx being
// undone) in the journal before it starts; recovery of an interrupted manual
// rollback uses that scope, never a fresh diff against the old snapshot."
// A package a person installed after the tx (htop) is outside that scope.
func TestReviewRule_ManualRollbackRecoveryKeepsItsScope(t *testing.T) {
	e := newEnv(t)
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
	e.clk.Advance(time.Hour)
	htop := pkg("htop", "amd64", "3.0.5-7build2")
	e.pm.setInstalled(htop)

	// The process dies inside the restore of the manual rollback.
	var during patch.Tx
	e.pm.onRestore = func(context.Context) {
		during = liveJournal(t, e.dir)
		panic(simulatedCrash{})
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(simulatedCrash); !ok {
					panic(r)
				}
			}
		}()
		_, _ = e.eng.Rollback(context.Background(), tx.ID)
	}()
	if during.State != "rolling-back" {
		t.Errorf("journal state during the manual restore %q, want rolling-back (scope recorded before it starts)", during.State)
	}
	for _, c := range during.Diff {
		if c.Name == "htop" {
			t.Errorf("manual rollback scope contains htop, which the tx did not change")
		}
	}
	e.pm.mu.Lock()
	e.pm.onRestore = nil
	e.pm.mu.Unlock()

	txs, err := e.recover()
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	for _, c := range e.pm.callsOf("Restore") {
		for _, r := range c.Remove {
			if r.Name == "htop" {
				t.Errorf("recovery of the manual rollback removes htop (fresh diff against the old snapshot)")
			}
		}
	}
	rolledBack := false
	for _, x := range txs {
		if x.State == "rolled-back" {
			rolledBack = true
		}
	}
	if !rolledBack {
		var states []string
		for _, x := range txs {
			states = append(states, x.ID+"="+x.State)
		}
		t.Errorf("Recover finished no tx as rolled-back; got %q", states)
	}
	expectInstalled(t, e.pm, append(debianInitial(), htop))
}

// ------------------------------------------------- unreadable journals

// Rule: "A tx.json that cannot be read or whose id differs from its directory
// name makes Recover return an error, and Apply refuses until a person
// resolves it."
func TestReviewRule_UnreadableJournalBlocksChanges(t *testing.T) {
	other, err := json.MarshalIndent(patch.Tx{ID: "20261217T233000Z-other", State: "done", Request: debianRequest(),
		Snapshot: debianInitial(), Diff: debianPlan()}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		content []byte
	}{
		{"not JSON", []byte(`{"id": "` + crashID + `", "state": "installing", "snap`)},
		{"id differs from its directory", other},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if err := os.MkdirAll(filepath.Join(e.dir, "tx", crashID), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journalPath(e.dir, crashID), c.content, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := e.recover(); err == nil {
				t.Error("Recover returned no error for an unreadable journal")
			}
			tx, err := e.apply(debianRequest())
			if err == nil && tx.State != "refused" {
				t.Errorf("Apply with an unreadable journal: state %q, want refused", tx.State)
			}
			for _, m := range []string{"Fetch", "Install", "Restore"} {
				if n := e.pm.count(m); n != 0 {
					t.Errorf("%s called %d times while a journal is unreadable", m, n)
				}
			}
			expectInstalled(t, e.pm, debianInitial())
			if !fileExists(journalPath(e.dir, crashID)) {
				t.Error("the unreadable journal was removed; a person must resolve it")
			}
		})
	}
}

// ------------------------------------------------- disk space

// Rule: "when the download size cannot be determined, refuse (reason: space
// unknown)."
func TestReviewRule_SpaceUnknownRefuses(t *testing.T) {
	e := newEnv(t)
	e.pm.errs["DownloadSize"] = errors.New("E: unable to compute the download size")
	tx, err := e.apply(debianRequest())
	expectRefused(t, tx, err)
	if !strings.Contains(tx.Reason, "space") {
		t.Errorf("reason %q, want the space-unknown reason", tx.Reason)
	}
	expectNoPackageChange(t, e.pm)
	expectInstalled(t, e.pm, debianInitial())

	ptx, perr := e.plan(debianRequest())
	if ptx.State != "refused" {
		t.Errorf("Plan state %q (err %v), want refused", ptx.State, perr)
	}
}

// Step 1: refuse when free space in StateDir is below 2 × download size + 200 MiB.
func TestReviewRule_SpaceBoundary(t *testing.T) {
	size := 100 * mib
	need := 2*size + 200*mib
	t.Run("one byte short", func(t *testing.T) {
		e := newEnv(t)
		e.pm.downloadSize = size
		e.free = need - 1
		tx, err := e.apply(debianRequest())
		expectRefused(t, tx, err)
		expectNoPackageChange(t, e.pm)
	})
	t.Run("exactly enough", func(t *testing.T) {
		e := newEnv(t)
		e.pm.downloadSize = size
		e.free = need
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
	})
}
