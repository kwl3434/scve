package patch_test

// Engine main path, rollback triggers, after-rollback checks, stateful hosts,
// kernel, hooks and the journal (docs/spec/m3-patch.md, M3a).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// checkSoak verifies steps 6 and 7: the grace period after the restarts, then
// probes every interval for the whole soak.
func checkSoak(t *testing.T, e *env, kind, target string, grace, interval, soak time.Duration) {
	t.Helper()
	installs := e.pm.callsOf("Install")
	if len(installs) == 0 {
		t.Fatal("Install was not called")
	}
	installAt := installs[0].Time
	lastRestart := installAt
	for _, c := range e.svc.callsOf("Restart") {
		if c.Phase == "after" && c.Time.After(lastRestart) {
			lastRestart = c.Time
		}
	}
	probes := e.probe.callsOf(kind, target, "after")
	if want := int(soak / interval); len(probes) < want {
		t.Fatalf("%d %s probes during a %v soak every %v, want at least %d", len(probes), kind, soak, interval, want)
	}
	if gap := probes[0].Time.Sub(lastRestart); gap < grace {
		t.Errorf("first probe %v after the last restart, want at least the grace period %v", gap, grace)
	}
	for i := 1; i < len(probes); i++ {
		if d := probes[i].Time.Sub(probes[i-1].Time); d < interval {
			t.Errorf("probes %d and %d are %v apart, want at least CheckInterval %v", i-1, i, d, interval)
			break
		}
	}
	if d := e.clk.Now().Sub(installAt); d < grace+soak {
		t.Errorf("done %v after Install, want at least grace %v + soak %v", d, grace, soak)
	}
}

func TestApplyDone(t *testing.T) {
	e := newEnv(t)
	r := debianRequest()
	tx, err := e.apply(r)
	expectState(t, tx, err, "done")
	if tx.ID == "" {
		t.Fatal("finished tx has no ID")
	}

	sameSet(t, "Plan", keysChanges(tx.Plan), keysChanges(debianPlan()))
	sameSet(t, "Snapshot", keysPkgs(tx.Snapshot), keysPkgs(debianInitial()))
	sameSet(t, "Diff", keysChanges(tx.Diff), keysChanges(debianPlan()))
	expectInstalled(t, e.pm, debianFixed())
	if tx.RebootRequired {
		t.Error("RebootRequired set without a kernel change")
	}
	if n := e.pm.count("Restore"); n != 0 {
		t.Errorf("Restore called %d times on a healthy tx", n)
	}

	// Check before: free space is measured in StateDir.
	e.mu.Lock()
	freeDirs := slices.Clone(e.freeDirs)
	e.mu.Unlock()
	if len(freeDirs) == 0 {
		t.Error("Engine.FreeSpace was never called")
	}
	for _, d := range freeDirs {
		if rel, err := filepath.Rel(e.dir, d); err != nil || strings.HasPrefix(rel, "..") {
			t.Errorf("FreeSpace(%q) is outside StateDir %q", d, e.dir)
		}
	}

	// Step 3: previous versions of every planned package, into StateDir/tx/<id>/old/.
	oldDir := filepath.Join(e.dir, "tx", tx.ID, "old")
	var fetchedBefore []patch.Pkg
	for _, c := range e.pm.callsOf("Fetch") {
		if filepath.Clean(c.Dir) != oldDir {
			t.Errorf("Fetch into %q, want %q", c.Dir, oldDir)
		}
		if c.Phase == "before" {
			fetchedBefore = append(fetchedBefore, c.Pkgs...)
		}
	}
	sameSet(t, "packages fetched before Install", keysPkgs(fetchedBefore),
		keysPkgs([]patch.Pkg{pkg("libssl3", "amd64", verOld), pkg("openssl", "amd64", verOld)}))
	sameSet(t, "OldFiles", baseNames(tx.OldFiles), debianOldFiles())
	for _, f := range tx.OldFiles {
		if !filepath.IsAbs(f) {
			f = filepath.Join(e.dir, f)
		}
		if !fileExists(f) {
			t.Errorf("old package file %s not kept after done", f)
		}
		if filepath.Dir(filepath.Clean(f)) != oldDir {
			t.Errorf("old package file %s is not in %s", f, oldDir)
		}
	}

	// Step 4: exactly the targets, from the allowed (internal) sources only.
	installs := e.pm.callsOf("Install")
	if len(installs) != 1 {
		t.Fatalf("Install called %d times, want 1", len(installs))
	}
	sameSet(t, "Install targets", keysPkgs(installs[0].Pkgs), keysPkgs(r.Targets))
	for _, c := range e.pm.allCalls() {
		if (c.Method == "Refresh" || c.Method == "Plan" || c.Method == "Install") && e.pm.allowsExternal(c.Sources) {
			t.Errorf("%s got sources %+v that allow an external repository on an internal-only request", c.Method, c.Sources)
		}
	}

	// Step 6: restart what the real change needs.
	var nr []svcCall
	for _, c := range e.svc.callsOf("NeedRestart") {
		if c.Phase == "after" {
			nr = append(nr, c)
		}
	}
	if len(nr) == 0 {
		t.Fatal("NeedRestart not called after Install")
	}
	sameSet(t, "NeedRestart changes", keysChanges(nr[0].Changed), keysChanges(tx.Diff))
	if !slices.Contains(e.svc.restartedIn("after"), "nginx.service") {
		t.Errorf("nginx.service not restarted; restarts %q", e.svc.restartedIn("after"))
	}
	if !slices.Contains(tx.Restarted, "nginx.service") {
		t.Errorf("Restarted = %q, want nginx.service", tx.Restarted)
	}

	// Step 7 with the defaults: grace 30 s, every 10 s, soak 5 min.
	checkSoak(t, e, "http", healthURL, 30*time.Second, 10*time.Second, 5*time.Minute)

	j := readJournal(t, e.dir, tx.ID)
	if j.State != "done" || j.ID != tx.ID {
		t.Errorf("journal state %q id %q, want done %q", j.State, j.ID, tx.ID)
	}
	if j.Request.Origin != "cli" {
		t.Errorf("journal Request.Origin %q, want cli", j.Request.Origin)
	}
	g, err := e.eng.Get(tx.ID)
	if err != nil || g.State != "done" {
		t.Errorf("Get(%s) = state %q, err %v", tx.ID, g.State, err)
	}
	for i, ev := range tx.Events {
		if ev.Time.Before(t0) || ev.Time.After(e.clk.Now()) {
			t.Errorf("event %d time %v is not from Engine.Now (fake clock %v..%v)", i, ev.Time, t0, e.clk.Now())
		}
		if i > 0 && ev.Time.Before(tx.Events[i-1].Time) {
			t.Errorf("event %d is older than event %d", i, i-1)
		}
	}
}

func TestApplyCustomTimings(t *testing.T) {
	e := newEnv(t)
	e.eng.CheckInterval = time.Minute
	e.eng.RestartGrace = 2 * time.Minute
	r := debianRequest()
	r.Soak = 10 * time.Minute
	tx, err := e.apply(r)
	expectState(t, tx, err, "done")
	checkSoak(t, e, "http", healthURL, 2*time.Minute, time.Minute, 10*time.Minute)
}

func TestApplyAllowExternal(t *testing.T) {
	e := newEnv(t)
	r := debianRequest()
	r.Targets = []patch.Pkg{pkg("libssl3", "amd64", verNext), pkg("openssl", "amd64", verNext)}
	r.Sources.InternalOnly = false
	tx, err := e.apply(r)
	expectState(t, tx, err, "done")
	expectInstalled(t, e.pm, []patch.Pkg{pkg("libssl3", "amd64", verNext), pkg("openssl", "amd64", verNext), pkg("nginx", "amd64", verNginx)})
}

// Each kind of failing check leads to a rollback, then the same units are
// restarted and the checks run once more (after-rollback checks).
func TestRollbackWhenCheckFails(t *testing.T) {
	cases := []struct {
		name  string
		check patch.Check
		fail  func(e *env)
		after func(e *env) int // probes after the rollback
	}{
		{"http status 500", patch.Check{Kind: "http", URL: healthURL},
			func(e *env) { e.failHTTPAfterInstall() },
			func(e *env) int { return len(e.probe.callsOf("http", healthURL, "rollback")) }},
		{"http error", patch.Check{Kind: "http", URL: healthURL},
			func(e *env) {
				e.probe.http = func(url, phase string, n int) (int, error) {
					if phase == "after" {
						return 0, errors.New("connection refused")
					}
					return 200, nil
				}
			},
			func(e *env) int { return len(e.probe.callsOf("http", healthURL, "rollback")) }},
		{"port", patch.Check{Kind: "port", Addr: "127.0.0.1:5432"},
			func(e *env) {
				e.probe.port = func(addr, phase string, n int) error {
					if phase == "after" {
						return errors.New("connection refused")
					}
					return nil
				}
			},
			func(e *env) int { return len(e.probe.callsOf("port", "127.0.0.1:5432", "rollback")) }},
		{"unit", patch.Check{Kind: "unit", Unit: "nginx.service"},
			func(e *env) {
				e.svc.active = func(unit, phase string, n int) (bool, error) { return phase != "after", nil }
			},
			func(e *env) int {
				n := 0
				for _, c := range e.svc.callsOf("Active") {
					if c.Phase == "rollback" {
						n++
					}
				}
				return n
			}},
		{"local command", patch.Check{Kind: "command", Argv: []string{"/usr/local/sbin/check-app", "--quick"}, Local: true},
			func(e *env) {
				e.probe.command = func(argv []string, phase string, n int) error {
					if phase == "after" {
						return errors.New("exit status 1")
					}
					return nil
				}
			},
			func(e *env) int { return len(e.probe.callsOf("command", "", "rollback")) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			r := debianRequest()
			r.Checks = []patch.Check{c.check}
			c.fail(e)
			tx, err := e.apply(r)
			expectState(t, tx, err, "rolled-back")

			restores := e.pm.callsOf("Restore")
			if len(restores) != 1 {
				t.Fatalf("Restore called %d times, want once (one transaction)", len(restores))
			}
			sameSet(t, "files restored", baseNames(restores[0].Files), debianOldFiles())
			expectRemove(t, restores[0].Remove, nil)
			expectInstalled(t, e.pm, debianInitial())

			if n := c.after(e); n < 1 {
				t.Error("checks did not run again after the rollback")
			}
			if !slices.Contains(e.svc.restartedIn("rollback"), "nginx.service") {
				t.Errorf("units not restarted after the rollback; restarts %q", e.svc.restartedIn("rollback"))
			}
			if firstEvent(tx, "rolling-back") < 0 {
				t.Errorf("no rolling-back event:\n%s", eventsText(tx))
			}
			if !statusAfterRollback(tx, "passed") {
				t.Errorf("after-rollback checks passed but no passed event was recorded after rolling-back:\n%s", eventsText(tx))
			}
		})
	}
}

// A check fails only when it fails 3 times in a row.
func TestThreeFailuresInARow(t *testing.T) {
	patterns := []struct {
		name string
		fail func(n int) bool // n counts probes after Install, from 1
	}{
		{"F F P", func(n int) bool { return n%3 != 0 }},
		{"P F F", func(n int) bool { return n%3 != 1 }},
		{"single blips", func(n int) bool { return n%5 == 0 }},
	}
	for _, p := range patterns {
		t.Run(p.name, func(t *testing.T) {
			e := newEnv(t)
			e.probe.http = func(url, phase string, n int) (int, error) {
				if phase == "after" && p.fail(n) {
					return 500, nil
				}
				return 200, nil
			}
			tx, err := e.apply(debianRequest())
			expectState(t, tx, err, "done")
			checkSoak(t, e, "http", healthURL, 30*time.Second, 10*time.Second, 5*time.Minute)
		})
	}
	t.Run("F F F", func(t *testing.T) {
		e := newEnv(t)
		e.probe.http = func(url, phase string, n int) (int, error) {
			if phase == "after" && n >= 4 && n <= 6 {
				return 500, nil
			}
			return 200, nil
		}
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rolled-back")
		if n := len(e.probe.callsOf("http", healthURL, "after")); n < 6 {
			t.Errorf("rolled back after %d probes; the third failure in a row is probe 6", n)
		}
	})
}

// error_rate: failed probes of the http check ÷ all probes over the soak
// must stay ≤ MaxPct, even when no three failures come in a row.
func TestErrorRateCheck(t *testing.T) {
	checks := []patch.Check{{Kind: "http", URL: healthURL}, {Kind: "error_rate", URL: healthURL, MaxPct: 10}}
	t.Run("two thirds failing", func(t *testing.T) {
		e := newEnv(t)
		e.probe.http = func(url, phase string, n int) (int, error) {
			if phase == "after" && n%3 != 0 {
				return 503, nil
			}
			return 200, nil
		}
		r := debianRequest()
		r.Checks = checks
		tx, err := e.apply(r)
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, debianInitial())
	})
	t.Run("one failure in the soak", func(t *testing.T) {
		e := newEnv(t)
		e.probe.http = func(url, phase string, n int) (int, error) {
			if phase == "after" && n == 5 {
				return 503, nil
			}
			return 200, nil
		}
		r := debianRequest()
		r.Checks = checks
		tx, err := e.apply(r)
		expectState(t, tx, err, "done")
	})
}

// HTTP passes on status 200–399 only.
func TestHTTPStatusRange(t *testing.T) {
	for _, c := range []struct {
		status int
		err    error
		pass   bool
	}{
		{200, nil, true}, {302, nil, true}, {399, nil, true},
		{199, nil, false}, {400, nil, false}, {500, nil, false}, {0, errors.New("timeout"), false},
	} {
		e := newEnv(t)
		e.probe.http = func(url, phase string, n int) (int, error) { return c.status, c.err }
		tx, err := e.apply(debianRequest())
		want := "done"
		if !c.pass {
			want = "unhealthy-before"
		}
		if tx.State != want {
			t.Errorf("status %d err %v: state %q (err %v), want %q", c.status, c.err, tx.State, err, want)
		}
	}
}

func TestRollbackWhenInstallFails(t *testing.T) {
	installErr := errors.New("E: Sub-process /usr/bin/dpkg returned an error code (1)")
	cases := []struct {
		name    string
		applies int
		wantOld []string
	}{
		{"half applied", 1, []string{pkgFile("deb", pkg("libssl3", "amd64", verOld))}},
		{"nothing applied", 0, nil},
		{"all applied then error", -1, debianOldFiles()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.pm.errs["Install"] = installErr
			e.pm.installApplies = c.applies
			tx, err := e.apply(debianRequest())
			expectState(t, tx, err, "rolled-back")
			expectInstalled(t, e.pm, debianInitial())
			restores := e.pm.callsOf("Restore")
			if len(c.wantOld) == 0 {
				for _, r := range restores {
					if len(r.Files) > 0 || len(r.Remove) > 0 {
						t.Errorf("nothing changed, but Restore got files %q remove %v", r.Files, r.Remove)
					}
				}
				return
			}
			if len(restores) != 1 {
				t.Fatalf("Restore called %d times, want once", len(restores))
			}
			// The diff, not the plan, decides what is restored.
			sameSet(t, "files restored", baseNames(restores[0].Files), c.wantOld)
		})
	}
}

// Risk 4: the package manager changes more than planned (extra upgrade, an
// obsoleted package removed, a new package). The diff is the truth.
func TestRollbackUsesTheRealDiff(t *testing.T) {
	e := newDnfEnv(t)
	e.pm.extra = []patch.Change{
		chg("libnghttp2", "x86_64", nghttpOld, nghttpNew),
		chg("libcurl-compat", "x86_64", curlOld, ""),
		chg("libcurl-common", "x86_64", "", curlNew),
	}
	e.failHTTPAfterInstall()
	tx, err := e.apply(dnfRequest())
	expectState(t, tx, err, "rolled-back")

	sameSet(t, "Plan", keysChanges(tx.Plan), keysChanges([]patch.Change{
		chg("curl", "x86_64", curlOld, curlNew), chg("libcurl", "x86_64", curlOld, curlNew),
	}))
	wantDiff := []patch.Change{
		chg("curl", "x86_64", curlOld, curlNew), chg("libcurl", "x86_64", curlOld, curlNew),
		chg("libnghttp2", "x86_64", nghttpOld, nghttpNew),
		chg("libcurl-compat", "x86_64", curlOld, ""),
		chg("libcurl-common", "x86_64", "", curlNew),
	}
	sameSet(t, "Diff", keysChanges(tx.Diff), keysChanges(wantDiff))
	var nr []svcCall
	for _, c := range e.svc.callsOf("NeedRestart") {
		if c.Phase == "after" {
			nr = append(nr, c)
		}
	}
	if len(nr) == 0 {
		t.Fatal("NeedRestart not called after Install")
	}
	sameSet(t, "NeedRestart changes (the diff, not the plan)", keysChanges(nr[0].Changed), keysChanges(wantDiff))

	restores := e.pm.callsOf("Restore")
	if len(restores) != 1 {
		t.Fatalf("Restore called %d times, want once (one transaction)", len(restores))
	}
	sameSet(t, "files restored", baseNames(restores[0].Files), []string{
		pkgFile("rpm", pkg("curl", "x86_64", curlOld)),
		pkgFile("rpm", pkg("libcurl", "x86_64", curlOld)),
		pkgFile("rpm", pkg("libnghttp2", "x86_64", nghttpOld)),
		pkgFile("rpm", pkg("libcurl-compat", "x86_64", curlOld)),
	})
	expectRemove(t, restores[0].Remove, []patch.Change{chg("libcurl-common", "x86_64", "", curlNew)})
	expectInstalled(t, e.pm, dnfInitial())
	if n := len(e.probe.callsOf("http", healthURL, "rollback")); n < 1 {
		t.Error("after-rollback checks did not run")
	}
}

// A package outside the plan changed and its old file cannot be fetched:
// roll back; that package cannot be put back, so verification reports it.
func TestRollbackWhenUnplannedChangeCannotBeRestored(t *testing.T) {
	e := newDnfEnv(t)
	e.pm.extra = []patch.Change{chg("libnghttp2", "x86_64", nghttpOld, nghttpNew)}
	e.pm.setMissing("libnghttp2", nghttpOld)
	tx, err := e.apply(dnfRequest()) // checks pass; the missing old file alone triggers the rollback
	expectState(t, tx, err, "rollback-failed")
	if e.pm.count("Restore") < 1 {
		t.Fatal("rollback was not attempted")
	}
	sameSet(t, "Mismatches (want From, got To)", keysChanges(tx.Mismatches),
		keysChanges([]patch.Change{chg("libnghttp2", "x86_64", nghttpOld, nghttpNew)}))
	expectInstalled(t, e.pm, []patch.Pkg{
		pkg("curl", "x86_64", curlOld), pkg("libcurl", "x86_64", curlOld),
		pkg("libnghttp2", "x86_64", nghttpNew), pkg("libcurl-compat", "x86_64", curlOld),
	})
}

func TestRollbackVerification(t *testing.T) {
	t.Run("one package not restored", func(t *testing.T) {
		e := newEnv(t)
		e.failHTTPAfterInstall()
		e.pm.restoreSkip["openssl"] = true
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rollback-failed")
		sameSet(t, "Mismatches", keysChanges(tx.Mismatches), keysChanges([]patch.Change{chg("openssl", "amd64", verOld, verFix)}))
		if j := readJournal(t, e.dir, tx.ID); j.State != "rollback-failed" {
			t.Errorf("journal state %q", j.State)
		}
	})
	t.Run("restore error, nothing restored", func(t *testing.T) {
		e := newEnv(t)
		e.failHTTPAfterInstall()
		e.pm.errs["Restore"] = errors.New("E: dpkg was interrupted")
		e.pm.restoreErrOnly = true
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rollback-failed")
		sameSet(t, "Mismatches", keysChanges(tx.Mismatches), keysChanges(debianPlan()))
	})
	t.Run("restore error but everything is back", func(t *testing.T) {
		// Verification by Installed decides, not the exit status.
		e := newEnv(t)
		e.failHTTPAfterInstall()
		e.pm.errs["Restore"] = errors.New("W: some warning turned into exit code 100")
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rolled-back")
		expectInstalled(t, e.pm, debianInitial())
	})
}

func TestAfterRollbackChecksStillFailing(t *testing.T) {
	e := newEnv(t)
	e.probe.http = func(url, phase string, n int) (int, error) {
		if phase == "before" {
			return 200, nil
		}
		return 500, nil
	}
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "rolled-back")
	if n := e.pm.count("Restore"); n != 1 {
		t.Errorf("Restore called %d times; after-rollback checks must not roll back again", n)
	}
	if n := len(e.probe.callsOf("http", healthURL, "rollback")); n < 1 {
		t.Error("checks did not run after the rollback")
	}
	if !statusAfterRollback(tx, "failed") {
		t.Errorf("failing after-rollback checks were not recorded:\n%s", eventsText(tx))
	}
	expectInstalled(t, e.pm, debianInitial())
}

// Interrupted (context cancelled during the soak) → roll back. The rollback
// must not use the cancelled context: a real backend killed by it would leave
// the host half-changed.
func TestRollbackWhenInterrupted(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.probe.onProbe = func(kind, target, phase string, n int) {
		if phase == "after" && n == 2 {
			cancel()
		}
	}
	tx, err := e.applyCtx(ctx, debianRequest())
	if tx.ID == "" {
		list, lerr := e.eng.List()
		if lerr != nil || len(list) == 0 {
			t.Fatalf("no tx after interruption: %v %v", err, lerr)
		}
		tx = list[0]
	}
	if tx.State != "rolled-back" {
		t.Fatalf("state %q after interruption, want rolled-back (err %v)\n%s", tx.State, err, eventsText(tx))
	}
	expectInstalled(t, e.pm, debianInitial())
}

func TestStatefulHost(t *testing.T) {
	t.Run("check fails", func(t *testing.T) {
		e := newEnv(t)
		e.failHTTPAfterInstall()
		r := debianRequest()
		r.Stateful = true
		tx, err := e.apply(r)
		expectState(t, tx, err, "failed-needs-human")
		if n := e.pm.count("Restore"); n != 0 {
			t.Errorf("Restore called %d times on a stateful host", n)
		}
		expectInstalled(t, e.pm, debianFixed())

		// The manual rollback remains available.
		rb, err := e.rollback(tx.ID)
		if err != nil {
			t.Fatalf("manual rollback after failed-needs-human: %v", err)
		}
		if rb.State != "rolled-back" {
			t.Fatalf("manual rollback state %q, want rolled-back", rb.State)
		}
		expectInstalled(t, e.pm, debianInitial())
	})
	t.Run("install fails", func(t *testing.T) {
		e := newEnv(t)
		e.pm.errs["Install"] = errors.New("E: Sub-process /usr/bin/dpkg returned an error code (1)")
		e.pm.installApplies = 1
		r := debianRequest()
		r.Stateful = true
		tx, err := e.apply(r)
		expectState(t, tx, err, "failed-needs-human")
		if n := e.pm.count("Restore"); n != 0 {
			t.Errorf("Restore called %d times on a stateful host", n)
		}
	})
}

// A kernel installs side by side: done, RebootRequired, no reboot, nothing removed.
func TestKernelSetsRebootRequired(t *testing.T) {
	e := newEnv(t)
	e.pm.setInstalled(pkg("linux-image-generic", "amd64", "6.8.0-51.51"))
	e.pm.offer(internalRepo, "linux-image-generic=6.8.0-52.52")
	e.pm.extra = []patch.Change{chg("linux-image-6.8.0-52-generic", "amd64", "", "6.8.0-52.52")}
	e.svc.reboot = func(phase string) (bool, error) { return phase != "before", nil }
	r := debianRequest()
	r.Targets = []patch.Pkg{pkg("linux-image-generic", "amd64", "6.8.0-52.52")}
	tx, err := e.apply(r)
	expectState(t, tx, err, "done")
	if !tx.RebootRequired {
		t.Error("RebootRequired = false after a kernel install")
	}
	if n := e.pm.count("Restore"); n != 0 {
		t.Errorf("Restore called %d times", n)
	}
	sameSet(t, "Diff", keysChanges(tx.Diff), keysChanges([]patch.Change{
		chg("linux-image-generic", "amd64", "6.8.0-51.51", "6.8.0-52.52"),
		chg("linux-image-6.8.0-52-generic", "amd64", "", "6.8.0-52.52"),
	}))
	var fetched []patch.Pkg
	for _, c := range e.pm.callsOf("Fetch") {
		fetched = append(fetched, c.Pkgs...)
	}
	sameSet(t, "fetched (new installs need no old file)", keysPkgs(fetched), keysPkgs([]patch.Pkg{pkg("linux-image-generic", "amd64", "6.8.0-51.51")}))
}

func TestPrePatchHook(t *testing.T) {
	t.Run("runs before any change", func(t *testing.T) {
		e := newEnv(t)
		marker := filepath.Join(t.TempDir(), "pre_patch")
		e.eng.Hooks.PrePatch = hookArgv(marker, "ok")
		e.pm.onFetch = func(context.Context) {
			if !fileExists(marker) {
				t.Error("Fetch ran before the pre_patch hook")
			}
		}
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
		if !fileExists(marker) {
			t.Error("pre_patch hook did not run")
		}
	})
	t.Run("non-zero exit aborts", func(t *testing.T) {
		e := newEnv(t)
		marker := filepath.Join(t.TempDir(), "pre_patch")
		e.eng.Hooks.PrePatch = hookArgv(marker, "fail")
		tx, err := e.apply(debianRequest())
		if tx.State != "aborted" && tx.State != "refused" {
			t.Fatalf("state %q after a failing pre_patch hook, want aborted (or refused); err %v", tx.State, err)
		}
		if !fileExists(marker) {
			t.Error("pre_patch hook did not run")
		}
		expectNoPackageChange(t, e.pm)
		expectInstalled(t, e.pm, debianInitial())
	})
}

func TestPostRollbackHook(t *testing.T) {
	t.Run("after a rollback", func(t *testing.T) {
		e := newEnv(t)
		marker := filepath.Join(t.TempDir(), "post_rollback")
		e.eng.Hooks.PostRollback = hookArgv(marker, "ok")
		e.failHTTPAfterInstall()
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "rolled-back")
		if !fileExists(marker) {
			t.Error("post_rollback hook did not run")
		}
	})
	t.Run("not after done", func(t *testing.T) {
		e := newEnv(t)
		marker := filepath.Join(t.TempDir(), "post_rollback")
		e.eng.Hooks.PostRollback = hookArgv(marker, "ok")
		tx, err := e.apply(debianRequest())
		expectState(t, tx, err, "done")
		if fileExists(marker) {
			t.Error("post_rollback hook ran without a rollback")
		}
	})
}

// The journal is written before each step starts: inspect tx.json from inside
// the fake calls of that step.
func TestJournalWrittenBeforeEachStep(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	seen := map[string]string{}
	note := func(where string) patch.Tx {
		j := liveJournal(t, e.dir)
		mu.Lock()
		defer mu.Unlock()
		if _, ok := seen[where]; !ok {
			seen[where] = j.State
		}
		return j
	}
	e.probe.onProbe = func(kind, target, phase string, n int) {
		switch phase {
		case "before":
			note("probe before install")
		case "after":
			note("probe after install")
		}
	}
	e.pm.onFetch = func(context.Context) {
		j := note("Fetch")
		sameSet(t, "journal Snapshot during Fetch", keysPkgs(j.Snapshot), keysPkgs(debianInitial()))
	}
	e.pm.onInstall = func(context.Context) {
		j := note("Install")
		sameSet(t, "journal Snapshot during Install", keysPkgs(j.Snapshot), keysPkgs(debianInitial()))
		sameSet(t, "journal OldFiles during Install", baseNames(j.OldFiles), debianOldFiles())
		sameSet(t, "journal Plan during Install", keysChanges(j.Plan), keysChanges(debianPlan()))
	}
	e.svc.onRestart = func(unit, phase string) {
		if phase == "after" {
			j := note("Restart")
			sameSet(t, "journal Diff during Restart", keysChanges(j.Diff), keysChanges(debianPlan()))
		}
	}
	e.pm.onRestore = func(context.Context) { note("Restore") }
	e.failHTTPAfterInstall()

	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "rolled-back")

	want := map[string]string{
		"probe before install": "checking-before",
		"Fetch":                "fetching",
		"Install":              "installing",
		"Restart":              "restarting",
		"probe after install":  "checking",
		"Restore":              "rolling-back",
	}
	mu.Lock()
	for where, state := range want {
		if seen[where] != state {
			t.Errorf("journal state during %s = %q, want %q", where, seen[where], state)
		}
	}
	mu.Unlock()

	if j := readJournal(t, e.dir, tx.ID); j.State != tx.State {
		t.Errorf("final journal state %q, returned %q", j.State, tx.State)
	}
	prev := -1
	for _, step := range []string{"checking-before", "snapshot", "fetching", "installing", "restarting", "checking", "rolling-back"} {
		i := firstEvent(tx, step)
		if i < 0 {
			t.Errorf("no %s event:\n%s", step, eventsText(tx))
			continue
		}
		if i < prev {
			t.Errorf("%s event comes before the previous step:\n%s", step, eventsText(tx))
		}
		prev = i
	}
}

// Engine.Plan runs step 1 and the dry run and writes nothing.
// Updated after the first review (spec "Rules added after the first review":
// --plan and Engine.Plan are read-only): no Refresh, no download (Fetch), no
// lock file and nothing else written into StateDir.
func TestEnginePlan(t *testing.T) {
	t.Run("planned", func(t *testing.T) {
		e := newEnv(t)
		tx, err := e.plan(debianRequest())
		if err != nil {
			t.Fatal(err)
		}
		if tx.State != "planned" {
			t.Fatalf("state %q, want planned (reason %q)", tx.State, tx.Reason)
		}
		sameSet(t, "Plan", keysChanges(tx.Plan), keysChanges(debianPlan()))
		for _, m := range []string{"Refresh", "Fetch", "Install", "Restore"} {
			if n := e.pm.count(m); n != 0 {
				t.Errorf("Plan called %s %d times; Plan is read-only", m, n)
			}
		}
		if entries, err := os.ReadDir(e.dir); err == nil && len(entries) > 0 {
			var names []string
			for _, en := range entries {
				names = append(names, en.Name())
			}
			t.Errorf("Plan wrote %q into StateDir; Plan is read-only (no tx.lock, no journal)", names)
		}
		if list, err := e.eng.List(); err != nil || len(list) != 0 {
			t.Errorf("List after Plan = %d txs, err %v; want none", len(list), err)
		}
		expectInstalled(t, e.pm, debianInitial())
	})
	t.Run("refused", func(t *testing.T) {
		e := newEnv(t)
		e.pm.holds = []string{"openssl"}
		tx, err := e.plan(debianRequest())
		if tx.State != "refused" {
			t.Fatalf("state %q (err %v), want refused", tx.State, err)
		}
		expectNoPackageChange(t, e.pm)
	})
}
