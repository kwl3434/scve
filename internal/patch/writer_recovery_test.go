package patch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/repo"
)

func TestReview3_13_Dnf5LockPaths(t *testing.T) {
	root := t.TempDir()
	paths := repoLockPaths(root, []byte("persistdir = /custom/db\nsystem_state_dir = /custom/state\n"))
	for _, dir := range []string{"usr/lib/sysimage/libdnf5", "var/lib/dnf", "custom/db", "custom/state"} {
		if !slices.Contains(paths, filepath.Join(root, dir, "system-repo.lock")) {
			t.Fatal("unprobed lock directory", dir)
		}
	}
}

func TestReview3_30_ReadOnlyLockOption(t *testing.T) {
	d := &dnf{root: t.TempDir(), run: testRun(func(_ context.Context, _ string, args []string) ([]byte, []byte, int, error) {
		switch args[0] {
		case "--version":
			return []byte("dnf5 version 5.4.2.0"), nil, 0, nil
		case "--dump-main-config":
			return []byte("skip_system_repo_lock = 0\n"), nil, 0, nil
		}
		t.Fatal(args)
		return nil, nil, 0, nil
	})}
	opts, cleanup, err := d.queryOptions(t.Context(), true)
	defer cleanup()
	if err != nil || !slices.Contains(opts, "--setopt=skip_system_repo_lock=true") {
		t.Fatal("read-only query could take system lock", err)
	}
}

func TestReview3_58_RecoveryCannotRecreateLostBaseline(t *testing.T) {
	for _, mode := range []string{"active", "collected"} {
		t.Run(mode, func(t *testing.T) {
			polls := 0
			r := testRun(func(_ context.Context, name string, args []string) ([]byte, []byte, int, error) {
				if name != "systemctl" || !slices.Equal(args, []string{"is-active", "scve-tx-test-rolling-back.service"}) {
					t.Fatal("unexpected inventory or rollback", name)
				}
				polls++
				if mode == "active" && polls == 1 {
					return []byte("active\n"), nil, 0, nil
				}
				return []byte("inactive\n"), nil, 4, nil
			})
			e := Engine{StateDir: t.TempDir(), PM: NewApt(r), Svc: NewSystemd(r),
				Sleep: func(context.Context, time.Duration) error { return nil }}
			tx := Tx{ID: "test", State: StateChecking,
				Request:  Request{Targets: []Pkg{{"foo", "amd64", "2"}}},
				Snapshot: []Pkg{{"foo", "amd64", "1"}}, Diff: []Change{{"foo", "amd64", "1", "2"}}}
			if err := e.save(&tx); err != nil {
				t.Fatal(err)
			}
			if mode == "collected" {
				attempt, err := os.MkdirTemp(e.txDir(tx.ID), "scve-tx-test-rolling-back.service-*")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(attempt, "package.log"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := e.Recover(t.Context())
			if err != nil || len(got) != 1 || got[0].State != StateRollbackFailed || !got[0].ScopeUnknown ||
				RecoveryCode(got, err) != 5 || polls == 0 || mode == "active" && polls != 2 {
				t.Fatal("unrecorded restore must wait and remain unverified", polls, err)
			}
			saved, err := e.Get(tx.ID)
			if err != nil || saved.State != StateRollbackFailed || saved.BeforeRestore != nil || saved.Reason != ReasonJournal {
				t.Fatal("lost baseline must not be replaced", err)
			}
		})
	}
}

func TestReview3_59_InterruptedPreparation(t *testing.T) {
	r := testRun(func(_ context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "systemctl" || args[0] != "is-active" {
			t.Fatal("unexpected inventory or rollback", name)
		}
		return []byte("inactive\n"), nil, 4, nil
	})
	e := Engine{StateDir: t.TempDir(), PM: NewDnf(r, false), Svc: NewSystemd(r)}
	tx := Tx{ID: "test", State: StateInstalling, PreparingInstall: true,
		Request:  Request{Targets: []Pkg{{"foo", "x86_64", "0:2-1"}}},
		Snapshot: []Pkg{{"foo", "x86_64", "0:1-1"}}}
	if err := e.save(&tx); err != nil {
		t.Fatal(err)
	}
	got, err := e.Recover(t.Context())
	if err != nil || len(got) != 1 || got[0].State != StateAborted || len(got[0].Diff) != 0 {
		t.Fatal("recovery treated a preflight crash as an install", err)
	}
}

func TestReview3_59_CrashDuringLockWait(t *testing.T) {
	for _, mode := range []string{"dnf5-probe", "dnf4-exit200", "apt-lock"} {
		t.Run(mode, func(t *testing.T) {
			e := Engine{StateDir: t.TempDir(), LockWait: 10 * time.Second}
			tx := Tx{ID: "lock-wait", State: StateInstalling, PreparingInstall: true,
				Request:  Request{Targets: []Pkg{{"foo", "x86_64", "0:2-1"}}},
				Snapshot: []Pkg{{"foo", "x86_64", "0:1-1"}}}
			if err := e.save(&tx); err != nil {
				t.Fatal(err)
			}
			check := func(want bool) {
				j, err := e.Get(tx.ID)
				if err != nil || j.PreparingInstall != want {
					t.Fatalf("preparing = %v, want %v, err %v", j.PreparingInstall, want, err)
				}
			}
			waiting := false
			writes := 0
			r := testRun(func(_ context.Context, name string, args []string) ([]byte, []byte, int, error) {
				if name == "systemctl" {
					return []byte("inactive\n"), nil, 4, nil
				}
				if waiting {
					t.Fatal("read inventory or attempted rollback after pre-install crash", name)
				}
				switch args[0] {
				case "--version":
					return []byte(mode), nil, 0, nil
				case "--dump-main-config":
					check(true)
					return nil, nil, 200, nil
				case "-qa":
					check(writes == 0)
					return []byte("foo\t0:1-1\tx86_64\n"), nil, 0, nil
				case "--verifydb":
					check(writes == 0)
					return nil, nil, 0, nil
				case "-W":
					// After a lock error, PreparingInstall must stay false until
					// inventory and database health are proven unchanged (finding 69).
					check(writes == 0)
					return []byte("foo\t0:1-1\tii \tx86_64\n"), nil, 0, nil
				case "install":
					check(false)
					writes++
					if name == "apt-get" && slices.Contains(args, "DPkg::Lock::Timeout=0") {
						return nil, []byte("Could not get lock /var/lib/dpkg/lock-frontend"), 100, nil
					}
					if mode == "dnf4-exit200" {
						return nil, nil, 200, nil
					}
				}
				t.Fatal("unexpected command", name, args)
				return nil, nil, 1, nil
			})
			e.PM, e.Svc = &dnf{run: r, root: t.TempDir()}, NewSystemd(r)
			if mode == "apt-lock" {
				e.PM = NewApt(r)
			}
			e.Sleep = func(ctx context.Context, _ time.Duration) error {
				check(true)
				waiting = true
				// Simulate a new process with only the on-disk journal.
				restarted := Engine{StateDir: e.StateDir, PM: e.PM, Svc: e.Svc}
				got, err := restarted.Recover(ctx)
				if err != nil || len(got) != 1 || got[0].State != StateAborted || len(got[0].Diff) != 0 {
					t.Fatal("recovered another job's changes", err)
				}
				return context.Canceled
			}
			ctx := e.writerContext(t.Context(), &tx, tx.Snapshot)
			err := e.retryWrite(ctx, func(c context.Context) error {
				return e.PM.Install(c, Sources{}, tx.Request.Targets)
			})
			if !waiting || !errors.Is(err, context.Canceled) || (mode == "dnf5-probe") != (writes == 0) {
				t.Fatal("failed to exercise the intended lock wait", err, writes)
			}
		})
	}
}

func TestReview3_64_CLIUsesEffectiveInternalDefault(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "yum.repos.d")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := "[corp]\nbaseurl=https://mirror.office.example/base\nenabled=0\n[public]\nbaseurl=https://outside.example/base\nenabled=1\n"
	if err := os.WriteFile(filepath.Join(dir, "repos.repo"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	dups := "[dup]\nbaseurl=https://one.corp/test\n[dup]\nbaseurl=https://two.corp/test\n"
	if err := os.WriteFile(filepath.Join(dir, "duplicate.repo"), []byte(dups), 0600); err != nil {
		t.Fatal(err)
	}
	repos, err := repo.ParseYum(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	pm := &dnf{root: root, run: testRun(func(_ context.Context, _ string, args []string) ([]byte, []byte, int, error) {
		switch args[0] {
		case "--version":
			return []byte("dnf5 version 5.4.2.0"), nil, 0, nil
		case "--dump-repo-config=*": // every repository the tool sees (fourth review, finding 74)
			return []byte(strings.Replace(raw, "enabled=0", "enabled=1", 1)), nil, 0, nil
		}
		t.Fatal(args)
		return nil, nil, 0, nil
	})}
	suffixes := []string{"office.example"}
	_, src, err := SourcesForFix(t.Context(), pm, repos, suffixes, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !src.InternalOnly || len(src.Repos) != 1 || src.Repos[0].URL != "https://mirror.office.example/base" {
		t.Fatal(src)
	}
	_, src, err = SourcesForFix(t.Context(), pm, repos, suffixes, false, true)
	if err != nil || src.InternalOnly || len(src.Repos) != 2 {
		t.Fatal(src, err)
	}
}

func TestReview3_66_FilterOnlyDnfVariables(t *testing.T) {
	keep := []string{"PATH=/usr/bin", "LC_ALL=C", "http_proxy=http://local", "https_proxy=https://local", "no_proxy=localhost", "DNF10=a", "DNF_VAR=b", "SSL_CERT_FILE=/cert"}
	input := append(slices.Clone(keep), "DNF_VAR_KEYHOST=outside", "DNF0=a", "DNF9=b", "DNF_VAR_OTHER=value")
	if !slices.Equal(dnfEnvironment(slices.Clone(input)), keep) {
		t.Fatal("unexpected environment filtering")
	}
	args := writerArgs(writerInfo{unit: "scve-tx-test-installing.service", executable: "/opt/scve"}, "log", "dnf", []string{"install", "-y", "foo"}, rpmEnv, "")
	i := slices.Index(args, "--")
	if i < 0 || !slices.Equal(args[i+1:], []string{"/opt/scve", DNFWriterCommand, "dnf", "install", "-y", "foo"}) {
		t.Fatal("DNF could inherit unchecked variables")
	}
	// Feed the actual service argv to the helper, with a manager-only
	// override. Substitute the final exec so no package manager runs.
	called := false
	err := execDNF(args[i+3:], input, func(path string, argv, env []string) error {
		called = true
		if path != "/usr/bin/dnf" || !slices.Equal(argv, []string{"dnf", "install", "-y", "foo"}) || !slices.Equal(env, keep) {
			t.Fatal("wrong service argv or environment")
		}
		return nil
	})
	if err != nil || !called {
		t.Fatal("service helper failed", err)
	}
}

func TestReview3_66_Systemd239ProxyFile(t *testing.T) {
	for _, op := range []string{"install", "do", "shell"} {
		t.Run(op, func(t *testing.T) {
			w := writerInfo{dir: t.TempDir(), executable: "/opt/scve", unit: "scve-tx-test-rolling-back.service"}
			path, err := w.writeProxyFile(func(key string) (string, bool) {
				return `proxy-marker$"\`, key == "https_proxy" || key == "NO_PROXY"
			})
			if err != nil {
				t.Fatal(err)
			}
			w.proxyFile = path
			args := writerArgs(w, "log", "dnf", []string{op, "-y", "foo"}, rpmEnv, "")
			if !slices.Contains(args, "--property=EnvironmentFile="+path) || strings.Contains(strings.Join(args, " "), "proxy-marker") {
				t.Fatal("proxy was dropped or exposed in argv")
			}
			for _, arg := range args {
				if v, ok := strings.CutPrefix(arg, "--setenv="); ok && !strings.Contains(v, "=") {
					t.Fatal("systemd 239 requires an assignment")
				}
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != `https_proxy="proxy-marker$\"\\"
NO_PROXY="proxy-marker$\"\\"
` {
				t.Fatal("invalid proxy file", err)
			}
			if path, err := w.writeProxyFile(func(string) (string, bool) { return "bad\nDNF_VAR_X=bad", true }); path != "" || err == nil {
				t.Fatal("accepted an extra assignment")
			}
			var pending error = &writerPending{os.ErrPermission}
			cleanupWriterInput(&pending, func() { t.Fatal("proxy file removed before service exit") })
		})
	}
}

// The transient service has a clean environment; APT also needs the proxy.
func TestReview3_66_AptWriterGetsProxyFile(t *testing.T) {
	w := writerInfo{unit: "scve-tx-test-rolling-back.service", proxyFile: "/state/tx/test/writer-input/proxy-1.env"}
	args := writerArgs(w, "log", "apt-get", []string{"install", "-y", "foo=1"}, aptEnv, "")
	i := slices.Index(args, "--")
	if i < 0 || !slices.Contains(args[:i], "--property=EnvironmentFile="+w.proxyFile) ||
		!slices.Equal(args[i:], []string{"--", "apt-get", "install", "-y", "foo=1"}) {
		t.Fatal("APT writer lost the proxy file", args)
	}
	for _, arg := range args {
		if v, ok := strings.CutPrefix(arg, "--setenv="); ok && !strings.Contains(v, "=") {
			t.Fatal("systemd 239 requires an assignment", arg)
		}
	}
}

func TestReview3_66_ManualRefusalKeepsFinishedJournal(t *testing.T) {
	t.Setenv("DNF_VAR_KEYHOST", "private-marker")
	run := testRun(func(context.Context, string, []string) ([]byte, []byte, int, error) {
		t.Fatal("unexpected command before refusal")
		return nil, nil, 0, nil
	})
	e := Engine{StateDir: t.TempDir(), PM: NewDnf(run, false)}
	tx := Tx{ID: "test", State: StateDone,
		Request:  Request{Targets: []Pkg{{"foo", "x86_64", "0:2-1"}}, Sources: Sources{InternalOnly: true}},
		Snapshot: []Pkg{{"base", "x86_64", "0:1-1"}}, Diff: []Change{{"foo", "x86_64", "", "0:2-1"}}}
	if err := e.save(&tx); err != nil {
		t.Fatal(err)
	}
	got, err := e.Rollback(t.Context(), tx.ID)
	if got.State != StateRefused || !errors.Is(err, ErrRefused) || ExitCode(got, err) != 3 ||
		len(got.Events) != 1 || got.Events[0].CauseKey != "patch.dnfVariables" {
		t.Fatal("expected a translated preflight refusal")
	}
	saved, err := e.Get(tx.ID)
	if err != nil || saved.State != StateDone || saved.ManualRollback || len(saved.Events) != 0 {
		t.Fatal("refusal changed the finished journal", err)
	}
}

func TestReview3_66_InterruptedRollbackStaysResumable(t *testing.T) {
	t.Setenv("DNF_VAR_KEYHOST", "private-marker")
	waited := false
	run := testRun(func(_ context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "systemctl" || !slices.Equal(args, []string{"is-active", "scve-tx-test-rolling-back.service"}) {
			t.Fatal("unexpected package command")
		}
		waited = true
		return []byte("inactive\n"), nil, 4, nil
	})
	e := Engine{StateDir: t.TempDir(), PM: NewDnf(run, false), Svc: NewSystemd(run)}
	tx := Tx{ID: "test", State: StateRollingBack, ManualRollback: true,
		Request:  Request{Targets: []Pkg{{"foo", "x86_64", "0:2-1"}}, Sources: Sources{InternalOnly: true}},
		Snapshot: []Pkg{{"base", "x86_64", "0:1-1"}}, Diff: []Change{{"foo", "x86_64", "", "0:2-1"}},
		BeforeRestore: []Pkg{{"base", "x86_64", "0:1-1"}, {"foo", "x86_64", "0:2-1"}}}
	if err := e.save(&tx); err != nil {
		t.Fatal(err)
	}
	got, err := e.Recover(t.Context())
	if !waited || len(got) != 0 || !errors.Is(err, ErrRefused) || RecoveryCode(got, err) != 3 {
		t.Fatal("recovery did not wait and refuse safely")
	}
	saved, err := e.Get(tx.ID)
	if err != nil || saved.State != StateRollingBack || !slices.Equal(saved.BeforeRestore, tx.BeforeRestore) || len(saved.Events) != 0 {
		t.Fatal("refusal changed the interrupted journal", err)
	}
}

func TestReview3_66_TranslatedVariableRefusal(t *testing.T) {
	for _, k := range []string{"DNF_VAR_KEYHOST", "DNF0", "DNF9"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, "private-marker")
			d := &dnf{root: t.TempDir()}
			_, _, cliErr := SourcesForFix(t.Context(), d, nil, nil, false, false)
			installErr := d.Install(t.Context(), Sources{InternalOnly: true}, []Pkg{{"foo", "x86_64", "0:1-1"}})
			for _, err := range []error{cliErr, installErr} {
				key, _ := errorDetail(err)
				if key != "patch.dnfVariables" {
					t.Fatal("wrong refusal key")
				}
				for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
					got := ErrorText(lang, err)
					if !strings.Contains(got, "DNF_VAR_") || strings.Contains(got, "private-marker") {
						t.Fatal("missing or unsafe diagnostic", lang)
					}
				}
			}
		})
	}
}

func TestReview3_63_AptSnapshotDisablesInternalWait(t *testing.T) {
	e := Engine{StateDir: t.TempDir()}
	ctx := e.writerContext(t.Context(), &Tx{ID: "test", State: StateInstalling}, []Pkg{{"base", "amd64", "1"}})
	if !slices.Contains(aptWriteOptions(context.WithValue(ctx, lockBudget{}, 10*time.Second)), "DPkg::Lock::Timeout=0") {
		t.Fatal("APT could wait inside a snapshot-based install")
	}
	called := false
	r := testRun(func(_ context.Context, name string, args []string) ([]byte, []byte, int, error) {
		called = name == "apt-get" && slices.Contains(args, "--no-remove")
		return nil, nil, 0, nil
	})
	if err := NewApt(r).Restore(context.WithValue(ctx, forbidRemoval{}, true), []string{"foo.deb"}, nil); err != nil || !called {
		t.Fatal("implicit package removals not blocked", err)
	}
}

func TestReview3_68_WriterInputsSurviveLostContact(t *testing.T) {
	for _, op := range []string{"apt-install", "apt-restore", "dnf4-restore"} {
		t.Run(op, func(t *testing.T) {
			root := t.TempDir()
			aptDir := filepath.Join(root, "etc", "apt")
			if err := os.MkdirAll(aptDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(aptDir, "sources.list"), []byte("deb https://mirror.corp/apt stable main\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var input string
			busDown := true
			r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
				if name == "systemctl" {
					if busDown {
						return nil, []byte("bus unavailable"), 1, nil
					}
					return []byte("inactive\n"), nil, 4, nil
				}
				if args[0] == "--version" {
					return []byte("4.14.0"), nil, 0, nil
				}
				if name == "dnf" && args[0] == "shell" {
					input = args[len(args)-1]
				} else if name == "apt-get" {
					for _, a := range args {
						if path, ok := strings.CutPrefix(a, "Dir::Etc::SourceList="); ok {
							input = path
						}
					}
				} else {
					t.Fatal(name, args)
				}
				attempt := t.TempDir()
				if err := os.WriteFile(filepath.Join(attempt, "package.log"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				return writerExit(ctx.Value(writerKey{}).(writerInfo), attempt, 1, nil)
			})
			e := Engine{StateDir: root, Svc: NewSystemd(r)}
			tx := &Tx{ID: "test", State: StateRollingBack}
			if op == "apt-install" {
				tx.State = StateInstalling
			}
			ctx := e.writerContext(t.Context(), tx, []Pkg{{"base", "amd64", "1"}})
			a := &apt{run: r, root: root}
			p := []Pkg{{"foo", "amd64", "2"}}
			s := Sources{InternalOnly: true}
			var err error
			switch op {
			case "apt-install":
				err = a.Install(ctx, s, p)
			case "apt-restore":
				err = a.Restore(withPolicy(ctx, s), nil, p)
			case "dnf4-restore":
				err = (&dnf{run: r, root: root}).Restore(ctx, nil, p)
			}
			var pending *writerPending
			if !errors.As(err, &pending) {
				t.Fatalf("expected pending writer, got %v", err)
			}
			if err := e.waitRecoveryWriters(t.Context(), tx); err == nil {
				t.Fatal("ignored bus failure")
			}
			if b, err := os.ReadFile(input); err != nil || len(b) == 0 {
				t.Fatal("lost input", err)
			}
			busDown = false
			if err := e.waitRecoveryWriters(t.Context(), tx); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(input); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stale writer input", err)
			}
		})
	}
}
