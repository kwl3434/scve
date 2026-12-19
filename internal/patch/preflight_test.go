package patch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/repo"
)

func TestDnf4RefreshWithoutMetadata(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "yum.repos.d")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const config = "[corp]\nenabled = 1\nbaseurl = http://mirror.corp/repo\n"
	if err := os.WriteFile(filepath.Join(dir, "corp.repo"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		plugin              bool
		status, url         string
		internalOnly, allow bool
	}{
		{true, "", "", true, true},
		// The fallback cannot prove the effective GPG key policy.
		{false, "enabled", "http://mirror.corp/repo", true, false},
		{false, "enabled", "http://mirror.corp/repo", false, true},
		{false, "disabled", "http://mirror.corp/repo", false, false},
		{false, "enabled", "https://outside.example/repo", false, false},
	} {
		refreshed := false
		run := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
			switch args[0] {
			case "--version":
				return []byte("4.14.0"), nil, 0, nil
			case "config-manager":
				if !slices.Equal(args, []string{"config-manager", "--dump", "--cacheonly", "--setopt=exit_on_lock=True", "corp"}) {
					t.Fatal(args)
				}
				if !tc.plugin {
					return nil, []byte("No such command: config-manager. Please use dnf --help"), 1, nil
				}
				return []byte("============ repo: corp ============\n" + config), nil, 0, nil
			case "repolist":
				if tc.plugin || !slices.Contains(args, "--cacheonly") || !slices.Contains(args, "--all") {
					t.Fatal(args)
				}
				if !slices.Contains(args, "-v") && !slices.Contains(args, "--disablerepo=*") {
					return []byte("repo id    repo name    status\ncorp   Corp repo    " + tc.status + "\n"), nil, 0, nil
				}
				if slices.Contains(args, "-v") && slices.Contains(args, "--disablerepo=*") {
					return []byte("Repo-id : corp\nRepo-status : disabled\nRepo-baseurl : " + tc.url + "\n"), nil, 0, nil
				}
				return nil, []byte("Cache-only enabled but no cache for 'corp'"), 1, nil
			case "makecache":
				if !slices.Contains(args, "--enablerepo=corp") || !slices.Contains(args, "--disablerepo=*") {
					t.Fatal(args)
				}
				refreshed = true
			default:
				t.Fatal(name, args)
			}
			return nil, nil, 0, nil
		})
		pm := &dnf{root: root, run: run}
		src := Sources{InternalOnly: tc.internalOnly, Repos: []repo.Repo{{Kind: "yum", URL: "http://mirror.corp/repo"}}}
		err := pm.Refresh(t.Context(), src)
		if (err == nil) != tc.allow || refreshed != tc.allow {
			t.Fatal(tc, refreshed, err)
		}
	}
}

func TestLauncherFailureRefusesWithoutRollback(t *testing.T) {
	attempt := t.TempDir()
	launches := 0
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if launches != 0 {
			t.Fatalf("unexpected command after failure: %s", name)
		}
		switch name {
		case "dpkg-query":
			return []byte("base\t1\tii \tamd64\n"), nil, 0, nil
		case "apt-mark":
		case "apt-get":
			switch {
			case args[0] == "update":
			case args[0] == "-s":
				return []byte("Inst foo (2 stable [amd64])\n"), nil, 0, nil
			case slices.Contains(args, "--print-uris"):
				return []byte("'file:/foo.deb' foo_2_amd64.deb 100 MD5Sum:x"), nil, 0, nil
			case ctx.Value(packageWrite{}) == true:
				launches++
				return writerExit(ctx.Value(writerKey{}).(writerInfo), attempt, 1, []byte("Failed to connect to bus: permission denied"))
			default:
				t.Fatal(args)
			}
		default:
			t.Fatal(name, args)
		}
		return nil, nil, 0, nil
	})
	e := Engine{PM: NewApt(r), StateDir: t.TempDir(), FreeSpace: func(string) (uint64, error) { return 1 << 30, nil }}
	tx, err := e.Apply(t.Context(), Request{Targets: []Pkg{{"foo", "amd64", "2"}}})
	if err != nil || launches != 1 || tx.State != StateRefused || tx.Reason != ReasonLaunchFailed || ExitCode(tx, err) != 3 {
		t.Fatal(tx.State, launches, err)
	}
	saved, err := e.Get(tx.ID)
	if err != nil {
		t.Fatal(err)
	}
	ev := saved.Events[len(saved.Events)-1]
	if ev.CauseKey != "patch.commandExit" || !strings.Contains(ev.Text("ko"), "systemd-run") || !strings.Contains(ev.Text("ko"), "permission denied") {
		t.Fatal(ev)
	}
}

func TestWriterExitChecksStartedService(t *testing.T) {
	for _, pending := range []bool{false, true} {
		attempt := t.TempDir()
		log := filepath.Join(attempt, "package.log")
		if err := os.WriteFile(log, nil, 0600); err != nil {
			t.Fatal(err)
		}
		waited := false
		w := writerInfo{wait: func() error {
			waited = true
			if pending {
				return os.ErrPermission
			}
			return os.WriteFile(log, []byte("package error"), 0600)
		}}
		_, diag, code, err := writerExit(w, attempt, 1, []byte("launcher diagnostic"))
		var unknown *writerPending
		if !waited || code != 1 || errors.As(err, &unknown) != pending || !pending && (err != nil || string(diag) != "package error\nlauncher diagnostic") {
			t.Fatal(code, waited, err, string(diag))
		}
	}
}

func TestDatabaseErrorPreservesActualRestoreMismatches(t *testing.T) {
	// The writer completed before the crash. The target is back, an
	// unrelated app is gone, and another package is half configured.
	r := &stubRunner{out: map[string][]byte{
		"dpkg-query": []byte("base\t1\tii \tamd64\nother\t1\tiF \tamd64\n"),
	}}
	e := Engine{PM: NewApt(r), StateDir: t.TempDir()}
	tx := Tx{
		ID: "tx1", State: StateRollingBack, ManualRollback: true,
		Request:       Request{Targets: []Pkg{{"base", "amd64", "2"}}},
		Snapshot:      []Pkg{{"base", "amd64", "1"}},
		Diff:          []Change{{"base", "amd64", "1", "2"}},
		BeforeRestore: []Pkg{{"base", "amd64", "2"}, {"app", "amd64", "3"}},
	}
	if err := e.rollback(t.Context(), &tx, "patch.event.recovery"); err != nil {
		t.Fatal(err)
	}
	if tx.State != StateRollbackFailed || !slices.Equal(tx.Mismatches, []Change{{"app", "amd64", "3", ""}}) ||
		!slices.ContainsFunc(tx.Events, func(ev Event) bool { return ev.CauseKey == "patch.badDatabase" }) {
		t.Fatal(tx.State, tx.Mismatches)
	}
}

func TestUnhealthyDatabaseRefusesBeforeRefresh(t *testing.T) {
	for _, tc := range []struct{ tool, out, stderr, detail string }{
		{"dpkg-query", "base\t1\tii \tamd64\nother\t1\tiF \tamd64\n", "", "other iF"},
		{"dpkg-query", "base\t1\tii \tamd64\nother\t1\tiU \tamd64\n", "", "other iU"},
		{"rpmdb", "damaged index\n", "", "rpm"},
		{"rpmdb", "", "verification failed\n", "rpm"},
	} {
		t.Run(tc.detail, func(t *testing.T) {
			run := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
				if name != tc.tool || name == "rpmdb" && !slices.Equal(args, []string{"--verifydb"}) {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte(tc.out), []byte(tc.stderr), 0, nil
			})
			e := Engine{StateDir: t.TempDir(), PM: NewApt(run)}
			req := Request{Targets: []Pkg{{"base", "amd64", "2"}}}
			if tc.tool == "rpmdb" {
				e.PM = NewDnf(run, false)
				req.Targets = []Pkg{{"base", "x86_64", "0:2-1"}}
			}
			for _, try := range []func(context.Context, Request) (Tx, error){e.Plan, e.Apply} {
				tx, err := try(t.Context(), req)
				if err != nil || tx.State != StateRefused || ExitCode(tx, err) != 3 || tx.Reason != ReasonPackageManager || len(tx.Mismatches) != 0 {
					t.Fatal(tx.State, tx.Reason, err)
				}
				last := tx.Events[len(tx.Events)-1]
				if last.CauseKey != "patch.badDatabase" || !strings.Contains(last.Text("ko"), tc.detail) {
					t.Fatal(last)
				}
			}
		})
	}
}
