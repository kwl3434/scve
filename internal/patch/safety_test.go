package patch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
)

func TestDnfReplacing(t *testing.T) {
	b := []byte("Installing:\n newlib x86_64 2-1 internal 100 k\n    replacing oldlib.x86_64 1.0-1\n    replacing other.i686 2:1-1\nTransaction Summary\n")
	got := oldNeeded(parseDnfTable(b, nil))
	want := []Pkg{{"oldlib", "x86_64", "0:1.0-1"}, {"other", "i686", "2:1-1"}}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestVersionlockRules(t *testing.T) {
	for _, tc := range []struct {
		rule, v string
		held    bool
	}{
		{"bash-5.*", "0:5.2-1", false}, {"bash-5.*", "0:6.0-1", true},
		{"!bash-0:5.2-1.*", "0:5.2-2", false}, {"!bash-0:5.2-1.*", "0:5.2-1", true},
		{"0:bash-5.2-1.*", "0:5.2-1", false},
		{"Package name: ba*\n evr = 5.2-1", "0:5.3-1", true},
		{"Package name: b?sh\n evr != 5.2-1", "0:5.3-1", false},
		{"Package name: ba*\n evr >= 5.0\n arch = x86_64", "0:5.1-1", false},
	} {
		if got := rpmHeld(Pkg{"bash", "x86_64", tc.v}, parseVersionlock([]byte(tc.rule))); got != tc.held {
			t.Errorf("%s %s got %t", tc.rule, tc.v, got)
		}
	}
	pm := NewDnf(&stubRunner{code: map[string]int{"dnf versionlock": 1}}, false)
	if _, err := pm.Holds(t.Context()); err == nil {
		t.Fatal("failed plugin treated as no lock")
	}
}

func TestRestartExitCodes(t *testing.T) {
	for _, standalone := range []bool{true, false} {
		run := &stubRunner{missing: map[string]bool{"needrestart": true, "needs-restarting": !standalone}, out: map[string][]byte{}, code: map[string]int{}}
		k := "dnf5 needs-restarting"
		if standalone {
			k = "needs-restarting -s"
		}
		run.out[k] = []byte("nginx.service\n")
		run.code[k] = 1
		units, err := NewSystemd(run).NeedRestart(t.Context(), nil)
		if err != nil || !slices.Equal(units, []string{"nginx.service"}) {
			t.Fatalf("%v %v", units, err)
		}
		if !standalone {
			if ok, err := (&systemd{run: run, root: t.TempDir()}).RebootRequired(t.Context()); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}
	}
	svc := &systemd{root: t.TempDir(), run: &stubRunner{code: map[string]int{"needrestart": 1}}}
	if _, err := svc.NeedRestart(t.Context(), nil); err == nil {
		t.Fatal("needrestart error ignored")
	}
	if _, err := svc.RebootRequired(t.Context()); err == nil {
		t.Fatal("kernel check error ignored")
	}
}

func TestLockDeadlineAndCode(t *testing.T) {
	runner := &stubRunner{code: map[string]int{"dnf makecache": 200, "dnf install": 200}}
	pm := NewDnf(runner, false)
	if err := pm.Refresh(t.Context(), Sources{}); !errors.Is(err, ErrDBLocked) {
		t.Fatal(err)
	}
	if _, err := pm.Plan(t.Context(), Sources{}, nil); !errors.Is(err, ErrDBLocked) {
		t.Fatal(err)
	}
	if !slices.Contains(runner.calls[1].args, "--setopt=exit_on_lock=True") {
		t.Fatal(runner.calls)
	}
	eng := Engine{}
	err := eng.retryLocked(t.Context(), time.Now().Add(15*time.Millisecond), func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("no deadline")
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, ErrDBLocked) {
		t.Fatal(err)
	}
}

// A command that hangs without reporting a lock (a dead mirror) is not
// blamed on another process. One that did report a lock still is.
func TestHangingRepositoryIsNotCalledLocked(t *testing.T) {
	hang := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	eng := Engine{}
	err := eng.retryLocked(t.Context(), time.Now().Add(15*time.Millisecond), hang)
	if lockReason(err) != ReasonTimeout || !isLockError(err) {
		t.Fatal(err)
	}
	if got := ErrorText("en", err); strings.Contains(got, "stayed locked") || !strings.Contains(got, "did not finish in time") {
		t.Fatal(got)
	}
	eng.Sleep = func(context.Context, time.Duration) error { return nil }
	calls := 0
	err = eng.retryLocked(t.Context(), time.Now().Add(200*time.Millisecond), func(ctx context.Context) error {
		if calls++; calls == 1 {
			return ErrDBLocked
		}
		return hang(ctx)
	})
	if calls != 2 || lockReason(err) != ReasonDBLocked {
		t.Fatal(calls, err)
	}
}

func TestBackendDownloadSize(t *testing.T) {
	for _, yum := range []bool{true, false} {
		cmd := "dnf repoquery"
		if yum {
			cmd = "repoquery"
		}
		r := &stubRunner{out: map[string][]byte{cmd: []byte("524288000\n")}}
		d := &dnf{run: r, yum: yum, root: t.TempDir()}
		ps := []Pkg{{"bash", "x86_64", "0:5.2-1"}}
		n, err := d.DownloadSize(t.Context(), Sources{}, ps)
		if err != nil || 2*n+spaceReserve != 1200<<20 {
			t.Fatal(n, err)
		}
		r.out[cmd] = nil
		if _, err := d.DownloadSize(t.Context(), Sources{}, ps); err == nil {
			t.Fatal("unknown size accepted")
		}
	}
	for _, out := range []string{"", "'uri' file bad", "'x' one 12\n'y' two unknown"} {
		if _, err := printSize([]byte(out)); err == nil {
			t.Fatal(out)
		}
	}
}

func TestFileURIAndSourceVersions(t *testing.T) {
	offers := parseMadison([]byte("a | 2+b1 | file:/home/apt/debian stable/main amd64 Packages\nb | 2+b2 | file:/home/apt/debian stable/main amd64 Packages\n"))
	if len(offers) != 2 {
		t.Fatal(offers)
	}
	offers = sourceRecords(offers, []byte("Package: a\nSource: lib (2)\nArchitecture: amd64\nVersion: 2+b1\n\nPackage: b\nSource: lib (2)\nArchitecture: amd64\nVersion: 2+b2\n"))
	pkgs, err := DpkgInventory([]byte("Package: a\nStatus: hold ok installed\nSource: lib (1)\nArchitecture: amd64\nVersion: 1+b1\n\nPackage: b\nStatus: install ok installed\nSource: lib (1)\nArchitecture: amd64\nVersion: 1+b2\n"))
	if err != nil || len(pkgs) != 2 {
		t.Fatal(pkgs, err)
	}
	findings := []match.Finding{{Package: "a", Source: "lib", FixedVersion: "2"}}
	targets, skipped := SelectTargets("Debian:12", findings, pkgs, offers)
	if len(targets) != 2 || len(skipped) != 0 || targets[0].Pkg.Version != "2+b1" || targets[1].Pkg.Version != "2+b2" {
		t.Fatal(targets, skipped)
	}
	findings[0].FixedVersion = "2+b1"
	if got, skip := SelectTargets("Debian:12", findings, pkgs, offers); len(got) != 0 || len(skip) != 1 {
		t.Fatal(got, skip)
	}
}

func TestJournalSyncErrors(t *testing.T) {
	root := t.TempDir()
	fail := errors.New("sync failed")
	dir := filepath.Join(root, "tx", "x")
	var dirs []string
	err := makeDurable(dir, func(p string) error {
		dirs = append(dirs, p)
		if p != root {
			return fail
		}
		return nil
	})
	if !errors.Is(err, fail) || !slices.Equal(dirs, []string{root, filepath.Dir(dir)}) {
		t.Fatal(dirs, err)
	}
	err = writeAtomic(filepath.Join(dir, "tx.json"), []byte("{}"), func(p string) error {
		if p != dir {
			t.Fatal(p)
		}
		return fail
	})
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
}

func TestJournalIDProtectsRetention(t *testing.T) {
	eng := Engine{StateDir: t.TempDir()}
	if err := eng.save(&Tx{ID: "live", State: StateInstalling}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(eng.oldDir("live"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := eng.save(&Tx{ID: "fake", State: StateDone}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(eng.journal("fake"), []byte("{\"id\":\"live\",\"state\":\"done\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if err := eng.save(&Tx{ID: id, State: StateDone, Events: []Event{{Time: time.Now()}}}); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(eng.oldDir(id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	eng.retention()
	if !fileExists(eng.oldDir("live")) {
		t.Fatal("active files removed")
	}
	if _, err := eng.Get("fake"); err == nil || !strings.Contains(err.Error(), eng.journal("fake")) {
		t.Fatal(err)
	}
	if _, err := eng.Recover(t.Context()); err == nil {
		t.Fatal("bad id ignored")
	}
}

func TestPatchOutputAndCodes(t *testing.T) {
	if ExitCode(Tx{State: StateRolledBack}, nil) != 4 || ExitCode(Tx{State: StateDone}, os.ErrInvalid) != 1 || ExitCode(Tx{State: StateRefused}, ErrRefused) != 3 {
		t.Fatal("exit code")
	}
	for _, state := range []string{StateRollbackFailed, StateFailedNeedsHuman} {
		if RecoveryCode([]Tx{{State: state}}, nil) != 5 {
			t.Fatal(state)
		}
	}
	units := PlannedUnits([]Change{{Name: "nginx"}}, []Check{{Kind: "unit", Local: true, Unit: "nginx.service"}, {Kind: "unit", Local: true, Unit: "postgresql.service"}})
	if !slices.Equal(units, []string{"nginx.service"}) {
		t.Fatal(units)
	}
	src := HostSources([]repo.Repo{{Location: "external", Enabled: true}}, true, false)
	if !src.InternalOnly || len(src.Repos) > 0 {
		t.Fatal(src)
	}
	var b bytes.Buffer
	doc := Document{Value: Tx{State: StatePlanned}}
	doc.Value = Tx{State: StateDone}
	if err := doc.Write(&b, 0); err != nil || !json.Valid(b.Bytes()) || strings.Contains(b.String(), "planned") {
		t.Fatal(err, b.String())
	}
}

func TestInvalidArchive(t *testing.T) {
	a := &apt{run: &stubRunner{out: map[string][]byte{"dpkg-deb": []byte("Package: a\nArchitecture: amd64\nVersion: 1\n")}}}
	for _, name := range []string{"a_1_amd64.deb", "a_1_amd64.deb.partial"} {
		got, err := saveArchive(t.Context(), a, t.TempDir(), Pkg{"a", "amd64", "1"}, "", func(dir string) error { return os.WriteFile(filepath.Join(dir, name), nil, 0600) })
		if err != nil || got != "" {
			t.Fatal(got, err)
		}
	}
	got, err := saveArchive(t.Context(), a, t.TempDir(), Pkg{"a", "amd64", "1"}, "", func(dir string) error {
		if err := os.WriteFile(filepath.Join(dir, "a_1_amd64.deb"), []byte("truncated"), 0600); err != nil {
			t.Fatal(err)
		}
		return errors.New("download failed")
	})
	if err != nil || got != "" {
		t.Fatal(got, err)
	}
}

func TestPolicyOnFetchAndRestore(t *testing.T) {
	for _, name := range []string{"apt", "dnf", "yum"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			// yum validates the effective view as well (fourth review, finding 73).
			effective := []byte("[corp]\nenabled = 1\nbaseurl = http://mirror.corp/repo\n")
			r := &stubRunner{out: map[string][]byte{"dnf config-manager": effective, "yum config-manager": effective}}
			var pm PackageManager
			spec := "--enablerepo=corp"
			p := Pkg{"foo", "x86_64", "0:1-1"}
			config := "etc/yum.repos.d/x.repo"
			data := "[corp]\nbaseurl=http://mirror.corp/repo\n[other]\nbaseurl=https://evil.example/repo\n"
			if name == "apt" {
				pm = &apt{root: root, run: r}
				p = Pkg{"foo", "amd64", "1"}
				config = "etc/apt/sources.list"
				data = "deb http://mirror.corp/repo stable main\ndeb https://evil.example/repo stable main\n"
				spec = "Dir::Etc::SourceList="
			} else {
				pm = &dnf{root: root, run: r, yum: name == "yum"}
			}
			config = filepath.Join(root, config)
			if err := os.MkdirAll(filepath.Dir(config), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(config, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			tx := Tx{ID: "restricted", Request: Request{Sources: Sources{InternalOnly: true}}}
			e := Engine{PM: pm, StateDir: root}
			if _, _, err := e.fetch(t.Context(), &tx, []Pkg{p}); err != nil {
				t.Fatal(err)
			}
			if err := pm.Restore(withPolicy(t.Context(), tx.Request.Sources), nil, []Pkg{p}); err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, call := range r.calls {
				if call.args[0] == "config-manager" {
					if !slices.Contains(call.args, "--cacheonly") {
						t.Fatal("repository inspection must stay offline")
					}
					continue
				}
				if call.args[0] == "--version" {
					continue
				}
				args := strings.Join(call.args, " ")
				if !strings.Contains(args, spec) || strings.Contains(args, "other") {
					t.Fatalf("%s %s", call.name, args)
				}
				if name != "apt" && !slices.Contains(call.args, "--disablerepo=*") {
					t.Fatal(args)
				}
				count++
			}
			if count != 2 {
				t.Fatal(count)
			}
		})
	}
}
func TestManualJournalFailureStopsRestore(t *testing.T) {
	e := Engine{StateDir: t.TempDir()}
	tx := Tx{ID: "rollback", ManualRollback: true, State: StateDone, Diff: []Change{{Name: "new", Arch: "amd64", To: "1"}}}
	if err := os.MkdirAll(e.journal(tx.ID), 0700); err != nil {
		t.Fatal(err)
	}
	// PM is nil. Any package query or change would panic.
	if err := e.rollback(t.Context(), &tx, "patch.event.manual"); err == nil {
		t.Fatal("journal write reported success")
	}
}
func TestRestoreOperation(t *testing.T) {
	p := Pkg{"lib", "x86_64", "1:2-1"}
	for _, tc := range []struct{ v, verb string }{{"", "install"}, {"0:4-9", "upgrade"}, {"2:1-1", "downgrade"}, {"1:2-1", "reinstall"}} {
		var installed []string
		if tc.v != "" {
			installed = []string{tc.v}
		}
		if got, err := restoreAction(p, installed); err != nil || got != tc.verb {
			t.Fatal(got, err)
		}
	}
}

func TestEngineBusy(t *testing.T) {
	e := &Engine{StateDir: t.TempDir()}
	if e.Busy() {
		t.Fatal("no transaction runs")
	}
	release, err := e.lock()
	if err != nil {
		t.Fatal(err)
	}
	other := &Engine{StateDir: e.StateDir}
	if !other.Busy() {
		t.Fatal("a running transaction was missed")
	}
	release()
	if other.Busy() {
		t.Fatal("the transaction has ended")
	}
}
