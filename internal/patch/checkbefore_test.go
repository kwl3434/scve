package patch_test

// Step 1 "Check before": every refusal changes nothing (no Fetch, Install or
// Restore), plus request validation, the tx lock and the package DB lock.
//
// Not covered: "not root (production)". The contract has no way to tell the
// engine it runs in production or to fake the user id, so it cannot be tested
// through the fixed Go contract on Windows.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// Risk 2: a held target refuses the whole request; the hold stays.
func TestCheckBeforeHeldTarget(t *testing.T) {
	for _, hold := range []string{"libssl3", "libssl3:amd64"} {
		t.Run(hold, func(t *testing.T) {
			e := newEnv(t)
			e.pm.holds = []string{"nginx", hold}
			tx, err := e.apply(debianRequest())
			expectRefused(t, tx, err)
			expectNoPackageChange(t, e.pm)
			expectMentions(t, refusalText(err, tx), "libssl3")
			expectInstalled(t, e.pm, debianInitial()) // openssl was not patched on its own either

			ptx, perr := e.plan(debianRequest())
			if ptx.State != "refused" {
				t.Errorf("Plan state %q (err %v), want refused", ptx.State, perr)
			}
			expectNoPackageChange(t, e.pm)
		})
	}
	t.Run("hold outside the targets", func(t *testing.T) {
		e := newEnv(t)
		e.pm.holds = []string{"nginx"}
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
	})
}

// Risk 3: the target version must come from the allowed repositories.
func TestCheckBeforeVersionNotOffered(t *testing.T) {
	t.Run("internal only, version only on the external mirror", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Targets = []patch.Pkg{pkg("libssl3", "amd64", verNext)}
		tx, err := e.apply(r)
		expectRefused(t, tx, err)
		expectNoPackageChange(t, e.pm)
		expectMentions(t, refusalText(err, tx), "libssl3", verNext)
		for _, c := range e.pm.allCalls() {
			if (c.Method == "Refresh" || c.Method == "Plan") && e.pm.allowsExternal(c.Sources) {
				t.Errorf("%s got sources %+v that allow an external repository", c.Method, c.Sources)
			}
		}
	})
	t.Run("internal only with no repository list stays internal", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Sources = patch.Sources{InternalOnly: true}
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
		for _, c := range e.pm.allCalls() {
			if (c.Method == "Refresh" || c.Method == "Plan" || c.Method == "Install") && e.pm.allowsExternal(c.Sources) {
				t.Errorf("%s got sources %+v that allow an external repository", c.Method, c.Sources)
			}
		}
	})
	t.Run("dry run resolves a different version", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Targets = []patch.Pkg{pkg("libssl3", "amd64", verNext)}
		r.Sources.InternalOnly = false
		e.pm.planOverride = func([]patch.Pkg) []patch.Change {
			return []patch.Change{chg("libssl3", "amd64", verOld, verFix)}
		}
		tx, err := e.apply(r)
		expectRefused(t, tx, err)
		expectNoPackageChange(t, e.pm)
	})
}

func TestCheckBeforeFreeSpace(t *testing.T) {
	e := newEnv(t)
	e.free = 100 * mib // below 2 × download size + 200 MiB for any download size
	tx, err := e.apply(debianRequest())
	expectRefused(t, tx, err)
	expectNoPackageChange(t, e.pm)
	e.mu.Lock()
	n := len(e.freeDirs)
	e.mu.Unlock()
	if n == 0 {
		t.Error("Engine.FreeSpace was not called")
	}
}

// Risk 1: a required check that already fails → unhealthy-before, nothing changes.
func TestCheckBeforeUnhealthy(t *testing.T) {
	cases := []struct {
		name  string
		check patch.Check
		setup func(e *env)
		word  string
	}{
		{"unit inactive", patch.Check{Kind: "unit", Unit: "nginx.service"},
			func(e *env) { e.svc.active = func(string, string, int) (bool, error) { return false, nil } }, "nginx.service"},
		{"unit query error", patch.Check{Kind: "unit", Unit: "nginx.service"},
			func(e *env) {
				e.svc.active = func(string, string, int) (bool, error) { return false, errors.New("Failed to connect to bus") }
			}, "nginx.service"},
		{"http 503", patch.Check{Kind: "http", URL: healthURL},
			func(e *env) { e.probe.http = func(string, string, int) (int, error) { return 503, nil } }, ""},
		{"port closed", patch.Check{Kind: "port", Addr: "127.0.0.1:5432"},
			func(e *env) {
				e.probe.port = func(string, string, int) error { return errors.New("connection refused") }
			}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			marker := filepath.Join(t.TempDir(), "pre_patch")
			e.eng.Hooks.PrePatch = hookArgv(marker, "ok")
			c.setup(e)
			r := debianRequest()
			r.Checks = []patch.Check{c.check}
			tx, err := e.apply(r)
			expectState(t, tx, err, "unhealthy-before")
			if tx.Reason == "" {
				t.Error("unhealthy-before without a Reason")
			}
			failed := false
			for _, ev := range tx.Events {
				if ev.Step == "checking-before" && ev.Status == "failed" {
					failed = true
					if c.word != "" {
						expectMentions(t, ev.Detail, c.word)
					}
				}
			}
			if !failed {
				t.Errorf("no failed checking-before event:\n%s", eventsText(tx))
			}
			if len(tx.Snapshot) != 0 || len(tx.Diff) != 0 || len(tx.OldFiles) != 0 {
				t.Errorf("unhealthy-before has Snapshot %d, Diff %d, OldFiles %d entries; want none", len(tx.Snapshot), len(tx.Diff), len(tx.OldFiles))
			}
			expectNoPackageChange(t, e.pm)
			if fileExists(marker) {
				t.Error("pre_patch hook ran although the host was unhealthy before")
			}
			expectInstalled(t, e.pm, debianInitial())

			ptx, _ := e.plan(r)
			if ptx.State != "unhealthy-before" && ptx.State != "refused" {
				t.Errorf("Plan state %q, want unhealthy-before or refused", ptx.State)
			}
			expectNoPackageChange(t, e.pm)
		})
	}
}

func TestCheckBeforeOldFileMissing(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		e := newEnv(t)
		e.pm.setMissing("openssl", verOld)
		tx, err := e.apply(debianRequest())
		expectRefused(t, tx, err)
		// Fetch is how a missing file is found; nothing may be installed or restored.
		for _, m := range []string{"Install", "Restore"} {
			if n := e.pm.count(m); n != 0 {
				t.Errorf("%s called %d times", m, n)
			}
		}
		expectMentions(t, refusalText(err, tx), "openssl")
		expectInstalled(t, e.pm, debianInitial())
	})
	t.Run("AllowNoRollback", func(t *testing.T) {
		e := newEnv(t)
		e.pm.setMissing("openssl", verOld)
		r := debianRequest()
		r.AllowNoRollback = true
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
		expectInstalled(t, e.pm, debianFixed())
	})
}

// Risk 13: the server can never make a host run a command, and a server
// URL must be loopback or one of the host's own addresses.
func TestCheckBeforeServerDefinedChecks(t *testing.T) {
	t.Run("server command check", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Checks = []patch.Check{{Kind: "command", Argv: []string{"/bin/sh", "-c", "id"}}}
		tx, err := e.apply(r)
		expectRefused(t, tx, err)
		if n := len(e.probe.callsOf("command", "", "")); n != 0 {
			t.Errorf("server-defined command ran %d times", n)
		}
		expectNoPackageChange(t, e.pm)
	})
	t.Run("local command check", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		argv := []string{"/usr/local/sbin/check-app", "--quick"}
		r.Checks = []patch.Check{{Kind: "command", Argv: argv, Local: true}}
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
		calls := e.probe.callsOf("command", "", "")
		if len(calls) == 0 || calls[0].Target != "/usr/local/sbin/check-app --quick" {
			t.Errorf("local command check calls %+v", calls)
		}
	})
	for _, url := range []string{
		"http://203.0.113.5:8080/health",
		"http://127.0.0.1@203.0.113.5/health",
		"https://198.51.100.7/health",
		"http://[2001:db8::1]:8080/health",
	} {
		t.Run("refuse "+url, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{{Kind: "http", URL: url}}
			tx, err := e.apply(r)
			expectRefused(t, tx, err)
			if n := len(e.probe.callsOf("http", "", "")); n != 0 {
				t.Errorf("server-defined non-local URL probed %d times", n)
			}
			expectNoPackageChange(t, e.pm)
		})
	}
	for _, url := range []string{"http://127.0.0.1:8080/health", "http://127.0.0.2:8080/health", "http://[::1]:8080/health"} {
		t.Run("allow "+url, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{{Kind: "http", URL: url}}
			tx, err := e.apply(r)
			expectState(t, tx, err, "done")
			if len(e.probe.callsOf("http", url, "after")) == 0 {
				t.Errorf("%s was not probed", url)
			}
		})
	}
	t.Run("local check may use any URL", func(t *testing.T) {
		e := newEnv(t)
		r := debianRequest()
		r.Checks = []patch.Check{{Kind: "http", URL: "http://203.0.113.5:8080/health", Local: true}}
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
	})
}

// Risk 14: names and versions are validated before any package-manager call
// that uses them.
func TestRequestValidation(t *testing.T) {
	bad := []patch.Pkg{
		pkg("-y", "amd64", verFix),
		pkg("--allow-unauthenticated", "amd64", verFix),
		pkg("lib ssl3", "amd64", verFix),
		pkg("libssl3\n", "amd64", verFix),
		pkg("libssl3\n-y", "amd64", verFix),
		pkg("libssl3;id", "amd64", verFix),
		pkg("libssl3/jammy", "amd64", verFix),
		pkg(".libssl3", "amd64", verFix),
		pkg("", "amd64", verFix),
		pkg("libssl3", "amd64", "-1"),
		pkg("libssl3", "amd64", "1.0 -y"),
		pkg("libssl3", "amd64", "1.0\n-y"),
		pkg("libssl3", "amd64", ""),
	}
	for _, b := range bad {
		for _, method := range []string{"Apply", "Plan"} {
			t.Run(fmt.Sprintf("%s %q=%q", method, b.Name, b.Version), func(t *testing.T) {
				e := newEnv(t)
				r := debianRequest()
				r.Targets = []patch.Pkg{pkg("openssl", "amd64", verFix), b}
				var tx patch.Tx
				var err error
				if method == "Apply" {
					tx, err = e.apply(r)
				} else {
					tx, err = e.plan(r)
				}
				if err == nil && tx.State != "refused" {
					t.Errorf("accepted: state %q", tx.State)
				}
				for _, m := range []string{"Refresh", "Plan", "Fetch", "Install", "Restore"} {
					if n := e.pm.count(m); n != 0 {
						t.Errorf("PackageManager.%s called %d times with an invalid target", m, n)
					}
				}
			})
		}
	}

	good := []patch.Pkg{
		pkg("libstdc++6", "amd64", "12.3.0-1ubuntu1~22.04"),
		pkg("g++-12", "amd64", "12.3.0-1ubuntu1~22.04"),
		pkg("libfoo", "amd64", "1:2.0-1"),
		pkg("curl", "x86_64", "0:7.76.1-29.el9"),
		pkg("libbar", "amd64", "2.0~rc1"),
		pkg("libssl3:amd64", "", verFix),
	}
	for _, g := range good {
		t.Run(fmt.Sprintf("valid %q=%q", g.Name, g.Version), func(t *testing.T) {
			e := newEnv(t)
			e.pm.planOverride = func(targets []patch.Pkg) []patch.Change {
				var out []patch.Change
				for _, tg := range targets {
					out = append(out, chg(tg.Name, tg.Arch, "", tg.Version))
				}
				return out
			}
			r := debianRequest()
			r.Targets = []patch.Pkg{g}
			tx, err := e.plan(r)
			for _, c := range e.pm.callsOf("Plan") {
				if slices.Contains(c.Pkgs, g) {
					return
				}
			}
			t.Errorf("valid target rejected before the dry run (state %q, reason %q, err %v)", tx.State, tx.Reason, err)
		})
	}
}

// Risk 15 (tx.lock): a second tx while one is running is refused, changes
// nothing, and does not touch the running tx's journal — Recover neither.
func TestCheckBeforeAnotherTxRunning(t *testing.T) {
	dir := t.TempDir()
	a := newEnvAt(t, dir)
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	doRelease := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(doRelease)
	a.pm.onInstall = func(context.Context) {
		enterOnce.Do(func() { close(entered) })
		<-release
	}
	type result struct {
		tx  patch.Tx
		err error
	}
	aDone := make(chan result, 1)
	go func() {
		tx, err := a.eng.Apply(context.Background(), debianRequest())
		aDone <- result{tx, err}
	}()
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		t.Fatal("first tx never reached Install")
	}
	running := liveJournal(t, dir)
	if running.State != "installing" {
		t.Fatalf("running tx journal state %q, want installing", running.State)
	}

	b := newEnvAt(t, dir)
	tx, err := b.apply(debianRequest())
	expectRefused(t, tx, err)
	expectNoPackageChange(t, b.pm)

	recovered := make(chan struct{})
	go func() {
		_, _ = b.eng.Recover(context.Background())
		close(recovered)
	}()
	select {
	case <-recovered:
	case <-time.After(3 * time.Second): // Recover may wait for the lock; it must not act meanwhile
	}
	if n := b.pm.count("Restore"); n != 0 {
		t.Errorf("Recover rolled back a tx that another engine is running (Restore %d)", n)
	}
	if j := readJournal(t, dir, running.ID); j.State != "installing" {
		t.Errorf("running tx journal changed to %q", j.State)
	}

	doRelease()
	var ra result
	select {
	case ra = <-aDone:
	case <-time.After(60 * time.Second):
		t.Fatal("first tx did not finish")
	}
	expectState(t, ra.tx, ra.err, "done")
	select {
	case <-recovered:
	case <-time.After(60 * time.Second):
		t.Fatal("Recover did not return after the running tx finished")
	}
	if n := b.pm.count("Restore"); n != 0 {
		t.Errorf("Recover touched a tx that finished done (Restore %d)", n)
	}

	// The lock is released after the tx.
	c := newEnvAt(t, dir)
	tx3, err := c.apply(debianRequest())
	expectState(t, tx3, err, "done")
}

// Risk 15: a tx.lock file left by a crashed process (nobody holds it) must not
// block every later tx.
func TestCheckBeforeStaleLockFile(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.dir, "tx.lock"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
}

// Risk 15 (package DB lock): wait up to LockWait on the fake clock, then refuse.
func TestCheckBeforePackageDBLocked(t *testing.T) {
	t.Run("locked longer than the default 10 min", func(t *testing.T) {
		e := newEnv(t)
		e.pm.lockedUntil = t0.Add(11 * time.Minute)
		tx, err := e.apply(debianRequest())
		expectRefused(t, tx, err)
		expectNoPackageChange(t, e.pm)
		if waited := e.clk.Now().Sub(t0); waited < 10*time.Minute {
			t.Errorf("refused after %v of fake time; must wait LockWait (10 min)", waited)
		}
	})
	t.Run("released after 9 min", func(t *testing.T) {
		e := newEnv(t)
		e.pm.lockedUntil = t0.Add(9 * time.Minute)
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
	})
	t.Run("custom LockWait", func(t *testing.T) {
		e := newEnv(t)
		e.eng.LockWait = 2 * time.Minute
		e.pm.lockedUntil = t0.Add(3 * time.Minute)
		tx, err := e.apply(debianRequest())
		expectRefused(t, tx, err)
		expectNoPackageChange(t, e.pm)
		if waited := e.clk.Now().Sub(t0); waited < 2*time.Minute {
			t.Errorf("refused after %v of fake time; must wait LockWait (2 min)", waited)
		}
	})
}
