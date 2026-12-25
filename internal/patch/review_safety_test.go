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
)

func TestWriterUnitIsolation(t *testing.T) {
	for _, state := range []string{StateInstalling, StateRollingBack} {
		e := Engine{StateDir: t.TempDir()}
		tx := &Tx{ID: "tx1", State: state}
		ctx := e.writerContext(t.Context(), tx, nil)
		w := ctx.Value(writerKey{}).(writerInfo)
		log := filepath.Join(w.dir, "transaction log")
		args := writerArgs(w, log, "apt-get", []string{"install", "-y", "foo=2"}, aptEnv, "")
		for _, want := range []string{"--unit=scve-tx-tx1-" + state + ".service", "--collect", "--wait",
			"--property=StandardInput=null", "--property=StandardOutput=file:" + log,
			"--property=StandardError=inherit", "--setenv=DEBIAN_FRONTEND=noninteractive", "--setenv=NEEDRESTART_SUSPEND=1"} {
			if !slices.Contains(args, want) {
				t.Errorf("missing %s", want)
			}
		}
		for _, forbid := range []string{"--pipe", "--pty", "--scope", "--shell", "--property=Type=exec"} {
			if slices.Contains(args, forbid) {
				t.Fatal(forbid)
			}
		}
		if !slices.Equal(args[len(args)-5:], []string{"--", "apt-get", "install", "-y", "foo=2"}) {
			t.Fatal(args)
		}
	}
}

func TestWriterTransitionalStates(t *testing.T) {
	for _, state := range []string{"activating", "deactivating", "reloading", "inactive", "unknown", "unexpected"} {
		r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
			if name != "systemctl" || !slices.Equal(args, []string{"is-active", "scve-tx-test-installing.service"}) {
				t.Fatal(args)
			}
			code := 3
			if state == "unknown" {
				code = 4
			}
			return []byte(state + "\n"), nil, code, nil
		})
		active, err := NewSystemd(r).Active(t.Context(), "scve-tx-test-installing.service")
		if (err != nil) != (state == "unexpected") || active != (state == "activating" || state == "deactivating" || state == "reloading") {
			t.Fatal(state, active, err)
		}
	}
}

func TestLockProbeOrderAndBudget(t *testing.T) {
	var calls []string
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		calls = append(calls, args[0])
		switch args[0] {
		case "--version":
			return []byte("dnf5"), nil, 0, nil
		case "-qp":
			return []byte("foo\t0:1-1\tx86_64\n"), nil, 0, nil
		case "-qa":
			return []byte("foo\t0:2-1\tx86_64\n"), nil, 0, nil
		case "--dump-main-config":
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded probe")
			}
			return []byte("persistdir = /var/lib/dnf\n"), nil, 0, nil
		case "do":
			if _, ok := ctx.Deadline(); ok {
				t.Fatal("writer has deadline")
			}
		case "install":
			if !slices.Contains(args, "DPkg::Lock::Timeout=10") {
				t.Fatal(args)
			}
		default:
			t.Fatal(name, args)
		}
		return nil, nil, 0, nil
	})
	e := Engine{PM: &dnf{run: r, root: t.TempDir()}, LockWait: 10 * time.Second, Now: func() time.Time { return time.Time{} }}
	if err := e.retryWrite(t.Context(), func(ctx context.Context) error { return e.PM.Restore(ctx, []string{"foo-1-1.x86_64.rpm"}, nil) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"--version", "-qp", "-qa", "--dump-main-config", "do"}) {
		t.Fatal(calls)
	}
	e.PM = NewApt(r)
	if err := e.retryWrite(t.Context(), func(ctx context.Context) error { return e.PM.Install(ctx, Sources{}, []Pkg{{"foo", "amd64", "2"}}) }); err != nil {
		t.Fatal(err)
	}
}

func TestLockWaitRechecksDrift(t *testing.T) {
	version := "1"
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "dpkg-query" {
			t.Fatal(name)
		}
		return []byte("foo\t" + version + "\tii \tamd64\n"), nil, 0, nil
	})
	e := Engine{PM: NewApt(r), Sleep: func(context.Context, time.Duration) error { version = "3"; return nil }}
	ctx := e.writerContext(t.Context(), &Tx{ID: "test", State: StateInstalling}, []Pkg{{"foo", "amd64", "1"}})
	attempts := 0
	err := e.retryWrite(ctx, func(context.Context) error { attempts++; return ErrDBLocked })
	if !errors.Is(err, errLockDrift) || attempts != 1 {
		t.Fatal(attempts, err)
	}
}

func TestLocalConfigurationDiagnostics(t *testing.T) {
	for _, raw := range []string{`{"checks":[{"kind":"unit","unit":"bad name"}]}`, `{"hooks":{"pre_patch":[""]}}`, `{"checks":[]} {}`, `{"oops":true}`} {
		_, err := ParseLocalConfig(strings.NewReader(raw))
		if err == nil {
			t.Fatal("invalid configuration accepted")
		}
		for _, lang := range []string{"ko", "ja", "zh-TW"} {
			got := ErrorText(lang, err)
			if got == "" || strings.Contains(got, "patch.") || strings.Contains(got, "%!") || got == ErrorText("en", err) {
				t.Fatal(lang, got)
			}
		}
	}
}

func TestInternalSuffixSurvivesRestart(t *testing.T) {
	for _, manual := range []bool{true, false} {
		root := t.TempDir()
		file := filepath.Join(root, "etc", "apt", "sources.list")
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("deb https://mirror.example.com/repo stable main\n"), 0600); err != nil {
			t.Fatal(err)
		}
		restored := false
		r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
			switch name {
			case "apt-get":
				if !slices.Contains(args, "newlib:amd64-") || !slices.Contains(args, "Acquire::http::AllowRedirect=false") {
					t.Fatal(args)
				}
				restored = true
			case "dpkg-query":
				rows := "base\t1\tii \tamd64\n"
				if !restored {
					rows += "newlib\t1\tii \tamd64\n"
				}
				return []byte(rows), nil, 0, nil
			case "systemctl":
				return []byte("inactive\n"), nil, 3, nil
			case "needrestart":
			default:
				t.Fatal(name)
			}
			return nil, nil, 0, nil
		})
		pm := &apt{run: r, root: root, suffixes: []string{"example.com"}}
		eng := Engine{PM: pm, StateDir: root}
		tx := Tx{ID: "tx1", State: StateInstalling, InternalSuffixes: eng.hostSuffixes(),
			Request:  Request{Targets: []Pkg{{"newlib", "amd64", "1"}}, Sources: Sources{InternalOnly: true}},
			Snapshot: []Pkg{{"base", "amd64", "1"}}, Diff: []Change{{Name: "newlib", Arch: "amd64", To: "1"}}}
		if manual {
			tx.State = StateDone
		}
		if err := eng.save(&tx); err != nil {
			t.Fatal(err)
		}
		fresh := Engine{PM: &apt{run: r, root: root}, Svc: NewSystemd(r), StateDir: root, ConfigPath: filepath.Join(root, "checks.json")}
		if manual {
			rb, err := fresh.Rollback(t.Context(), tx.ID)
			if err != nil || rb.State != StateRolledBack {
				t.Fatal(rb.State, err)
			}
		} else {
			out, err := fresh.Recover(t.Context())
			if err != nil || len(out) != 1 || out[0].State != StateRolledBack {
				t.Fatal(err)
			}
		}
		if !restored {
			t.Fatal("restore did not use the trusted suffix")
		}
		if _, cleanup, err := fresh.PM.(*apt).sourceOpts(tx.Request.Sources); err == nil {
			cleanup()
			t.Fatal("suffix leaked to the next transaction")
		}
	}
}

func TestEffectiveRepositoryConfiguration(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "etc", "yum.repos.d", "test.repo")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const base = "https://mirror.corp/repo"
	if err := os.WriteFile(path, []byte("[corp]\nbaseurl="+base+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version, output string
		ok              bool
	}{
		{"dnf5", "======== \"corp\" repository configuration: ========\nenabled = 1\nbaseurl = " + base + "\ngpgkey = file:///etc/key\n", true},
		{"dnf5", "======== \"corp\" repository configuration: ========\nenabled = 1\nbaseurl = " + base + "\ngpgkey = https://keys.example.com/key\n", false},
		{"4.14", "[corp]\nenabled = 0\nbaseurl = " + base, false},
		{"4.14", "[corp]\nenabled = 1\nbaseurl = https://evil.example/repo", false},
		{"4.14", "[corp]\nenabled = 1\nbaseurl = " + base + "\ngpgkey = https://outside.example/key", false},
		{"4.14", "", false},
	} {
		run := &stubRunner{out: map[string][]byte{"dnf --version": []byte(tc.version), "dnf config-manager": []byte(tc.output), "dnf --dump-repo-config=*": []byte(tc.output)}}
		pm := &dnf{run: run, root: root}
		opts, err := pm.repoOpts(t.Context(), Sources{InternalOnly: true})
		if (err == nil) != tc.ok || tc.ok && !slices.Contains(opts, "--repo=corp") {
			t.Fatal(opts, err)
		}
	}
}

func TestRebootOnlyOverridesLocalUnit(t *testing.T) {
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "dnf5" {
			return nil, nil, -1, os.ErrNotExist
		}
		return []byte("other.service\n"), []byte("Warning: The following services should not be restarted but require a reboot:\n  dbus-broker.service\n"), 1, nil
	})
	e := Engine{Svc: NewSystemd(r)}
	tx := Tx{Diff: []Change{{Name: "dbus-broker", To: "2"}}}
	units, note := e.unitsFor(t.Context(), tx.Diff, []Check{{Kind: "unit", Local: true, Unit: "dbus-broker.service"}})
	units = e.excludeRebootOnly(&tx, units)
	if note != "" || !tx.RebootRequired || !slices.Equal(units, []string{"other.service"}) {
		t.Fatal(units, note)
	}
}

func TestRPMDatabaseAndTargetProof(t *testing.T) {
	pm := NewDnf(&stubRunner{code: map[string]int{"rpmdb --verifydb": 1}}, false)
	if databaseHealth(t.Context(), pm) == nil {
		t.Fatal("unverified RPM database")
	}
	for _, a := range []string{"amd64", ""} {
		if len(missingTargets([]Pkg{{"foo", "i386", "2"}}, []Pkg{{"foo", a, "2"}})) != 1 {
			t.Fatal("wrong arch accepted")
		}
	}
}

func TestSingleKernelAdditionIsNotRemoval(t *testing.T) {
	before := []Pkg{{"kernel-core", "x86_64", "0:1-1"}}
	plan := parseDnfTable([]byte("Installing:\n kernel-core x86_64 3-1 corp 10 M\nTransaction Summary\n"), before)
	if len(plan) != 1 || plan[0].From != "" || plan[0].To != "0:3-1" {
		t.Fatal(plan)
	}
	actual := diffOf(before, []Pkg{{"kernel-core", "x86_64", "0:3-1"}})
	if len(actual) != 1 || inPlan(actual[0], plan) {
		t.Fatal(actual)
	}
}

func TestWrappedRepositoryEndpoints(t *testing.T) {
	for _, s := range []yumSection{
		parseRepoFile([]byte("[corp]\nmirrorlist=\n  https://mirror.corp/list\n"), "")[0],
		effectiveSections([]byte("Repo-id : corp\nRepo-status : enabled\nRepo-baseurl : https://mirror.corp/base,\n  : https://external.example.org/base\n"), false)[0],
		effectiveSections([]byte("[corp]\nenabled = 1\nbaseurl = https://mirror.corp/base\ngpgkey = file:///etc/key,https://outside.example.org/key\n"), true)[0],
	} {
		if safeEndpoints(s, nil) {
			t.Fatal("untrusted endpoint accepted")
		}
	}
}
