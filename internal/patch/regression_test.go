package patch_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

func TestAptComponentAndSignature(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/apt/sources.list":             "deb http://mirror.corp/debian stable main\ndeb [signed-by=/etc/keyring.gpg] http://mirror.corp/debian stable contrib\n",
		"etc/apt/sources.list.d/x.sources": "Types: deb\nURIs:\n http://mirror.corp/debian\nSuites:\n stable\nComponents: main\n contrib\nSigned-By: /etc/active.gpg\n\nTypes: deb\nURIs: http://mirror.corp/debian\nSuites: stable\nComponents: contrib\nEnabled: no\nSigned-By: /etc/inactive.gpg\n",
	})
	r := &reviewRunner{}
	src := patch.Sources{InternalOnly: true, Repos: []repo.Repo{{URL: "http://mirror.corp/debian", Suite: "stable", Components: []string{"contrib"}}}}
	if err := patch.NewAptAt(r, root).Refresh(t.Context(), src); err != nil {
		t.Fatal(err)
	}
	got := r.callsOf("apt-get")[0].AptSources
	if strings.Contains(got, "main") || strings.Contains(got, "inactive") || !strings.Contains(got, "/etc/active.gpg") || !strings.Contains(got, "[signed-by=/etc/keyring.gpg]") || !strings.Contains(got, "Components: contrib") {
		t.Fatal(got)
	}
	src.Repos = []repo.Repo{{URL: "http://security.ubuntu.com/ubuntu", Suite: "jammy-security", Components: []string{"main"}, Location: "internal"}}
	if err := patch.NewAptAt(r, aptHostRoot(t)).Refresh(t.Context(), src); err == nil {
		t.Fatal("trusted request location")
	}
}

func TestMixedRPMRestore(t *testing.T) {
	for _, tool := range []string{"dnf4", "yum", "dnf5"} {
		t.Run(tool, func(t *testing.T) {
			const arch = "x86_64"
			dir := filepath.Join(t.TempDir(), "old files")
			r := &reviewRunner{dnfVersion: tool, rpms: map[string]rpmMeta{}}
			var files []string
			for _, n := range []string{"down", "up", "again", "missing"} {
				base := n + "-2-1.x86_64.rpm"
				writeTree(t, dir, map[string]string{base: "package"})
				files = append(files, filepath.Join(dir, base))
				r.rpms[base] = rpmMeta{n, "0", "2", "1", arch}
			}
			r.installedRPM = []rpmMeta{{"down", "1", "1", "1", arch}, {"up", "0", "1", "1", arch}, {"again", "0", "2", "1", arch}}
			if err := patch.NewDnfAt(r, tool == "yum", yumHostRoot(t)).Restore(t.Context(), files, []patch.Pkg{{Name: "newlib", Arch: arch, Version: "0:1-1"}}); err != nil {
				t.Fatal(err)
			}
			call := firstTransaction(t, r)
			if tool == "dnf5" {
				for i, action := range []string{"downgrade", "upgrade", "reinstall", "install"} {
					j := slices.Index(call.Args, "--action="+action)
					if j < 0 || j+1 >= len(call.Args) || call.Args[j+1] != files[i] {
						t.Fatal(call.Args)
					}
				}
				if !slices.Contains(call.Args, "--action=remove") {
					t.Fatal(call.Args)
				}
			} else {
				if len(call.Scripts) != 1 {
					t.Fatal(call)
				}
				first, rest, _ := strings.Cut(call.Scripts[0], "\n")
				for _, p := range files {
					if !quotedIn([]string{first}, p) || strings.Contains(rest, p) {
						t.Fatal(call.Scripts)
					}
				}
				if !strings.Contains(rest, "upgrade up-0:2-1.x86_64") || !strings.Contains(rest, "downgrade down-0:2-1.x86_64") || !strings.Contains(rest, "reinstall again-0:2-1.x86_64") || !strings.Contains(rest, "remove newlib-0:1-1.x86_64") {
					t.Fatal(rest)
				}
			}
		})
	}
}

func TestRunningKernelAndExtraVersion(t *testing.T) {
	for _, mode := range []string{"running", "drift", "after restore"} {
		t.Run(mode, func(t *testing.T) {
			e := newKernelEnv(t)
			tx, err := e.apply(kernelRequest())
			expectState(t, tx, err, "done")
			extra := pkg("kernel-core", "x86_64", "0:6.1-999")
			switch mode {
			case "running":
				e.eng.RunningKernel = func(context.Context) (string, error) { return strings.TrimPrefix(k611, "0:") + ".x86_64\n", nil }
			case "drift":
				e.pm.setInstalled(extra)
			case "after restore":
				e.pm.onRestore = func(context.Context) { e.pm.setInstalled(extra) }
			}
			rb, err := e.rollback(tx.ID)
			if mode == "drift" {
				expectState(t, rb, err, "refused")
			} else {
				expectState(t, rb, err, "rollback-failed")
			}
			if mode != "after restore" && e.pm.count("Restore") != 0 {
				t.Fatal("unsafe kernel removal")
			}
		})
	}
}

func TestReloadLocalChecks(t *testing.T) {
	patch.TrustTestConfigOwner(t)
	for _, manual := range []bool{true, false} {
		e := newEnv(t)
		e.eng.ConfigPath = filepath.Join(t.TempDir(), "checks.json")
		if err := os.WriteFile(e.eng.ConfigPath, []byte("{\"checks\":[{\"kind\":\"command\",\"argv\":[\"/local/check\"]}]}"), 0400); err != nil {
			t.Fatal(err)
		}
		if manual {
			r := debianRequest()
			r.Checks = []patch.Check{{Kind: "command", Local: true, Argv: []string{"/old/check"}}}
			tx, err := e.apply(r)
			expectState(t, tx, err, "done")
			rb, err := e.rollback(tx.ID)
			expectState(t, rb, err, "rolled-back")
		} else {
			e.pm.setInstalled(crashInstalled()...)
			writeCrashJournal(e, "installing", false)
			txs, err := e.recover()
			if err != nil {
				t.Fatal(err)
			}
			expectRecovered(t, e, txs, "rolled-back")
		}
		if len(e.probe.callsOf("command", "/local/check", "rollback")) != 1 || len(e.probe.callsOf("command", "/old/check", "rollback")) != 0 {
			t.Fatal("checks not reloaded")
		}
	}
}

func TestLocalizedReasons(t *testing.T) {
	e := newEnv(t)
	e.pm.holds = []string{"openssl"}
	tx, err := e.plan(debianRequest())
	expectState(t, tx, err, "refused")
	for _, lang := range []string{"ko", "ja", "zh-TW"} {
		ev := tx.Report(lang).Events[len(tx.Events)-1]
		if !strings.Contains(ev.Detail, "openssl") || strings.Contains(ev.Detail, "held") || ev.Detail == ev.Text("en") || ev.DetailKey == "" {
			t.Fatal(ev)
		}
	}
	e.pm.holds = nil
	e.failHTTPAfterInstall()
	tx, err = e.apply(debianRequest())
	expectState(t, tx, err, "rolled-back")
	for _, lang := range []string{"ko", "ja", "zh-TW"} {
		found := false
		for _, ev := range tx.Report(lang).Events {
			if ev.DetailKey == "patch.event.streak" {
				found = true
				if ev.Detail == ev.Text("en") || !strings.Contains(ev.Detail, "3") {
					t.Fatal(ev)
				}
			}
		}
		if !found {
			t.Fatal("missing health check detail")
		}
	}
}

func TestOldArchiveChanged(t *testing.T) {
	e := newEnv(t)
	tx, err := e.apply(debianRequest())
	expectState(t, tx, err, "done")
	if err := os.WriteFile(tx.OldFiles[0], []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	rb, err := e.rollback(tx.ID)
	expectState(t, rb, err, "refused")
	if e.pm.count("Restore") != 0 {
		t.Fatal("changed archive was used")
	}
}

func TestFinalJournalFailure(t *testing.T) {
	e := newEnv(t)
	r := debianRequest()
	r.Soak = e.eng.CheckInterval
	if r.Soak == 0 {
		r.Soak = 1
	}
	e.probe.onProbe = func(kind, target, phase string, n int) {
		if phase == "after" && n == 1 {
			tx := liveJournal(t, e.dir)
			if tx.State != "checking" {
				t.Error(tx.State)
			}
			breakJournal(t, journalPath(e.dir, tx.ID))
		}
	}
	tx, err := e.apply(r)
	if err == nil || tx.State != patch.StateRollbackFailed || patch.ExitCode(tx, err) != 1 {
		t.Fatal(tx.State, err)
	}
	expectInstalled(t, e.pm, debianInitial())
}
