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

type testRun func(context.Context, string, []string) ([]byte, []byte, int, error)

func (f testRun) Run(ctx context.Context, name string, args, _ []string, _ string) ([]byte, []byte, int, error) {
	return f(ctx, name, args)
}

func TestWriterOutlivesLockWait(t *testing.T) {
	for _, tool := range []string{"dnf5", "dnf4", "yum", "apt"} {
		t.Run(tool, func(t *testing.T) {
			now := time.Now()
			writes := 0
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := testRun(func(attempt context.Context, name string, args []string) ([]byte, []byte, int, error) {
				switch args[0] {
				case "--version":
					return []byte(tool), nil, 0, nil
				case "--dump-main-config":
					if _, bounded := attempt.Deadline(); !bounded {
						t.Fatal("unbounded lock probe")
					}
					return nil, nil, 0, nil
				}
				if !slices.Contains(args, "-y") || attempt.Value(packageWrite{}) != true {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				writes++
				now = now.Add(15 * time.Minute)
				cancel()
				if _, bounded := attempt.Deadline(); bounded || attempt.Done() != nil || attempt.Err() != nil {
					t.Fatal("package transaction is cancellable")
				}
				return nil, nil, 0, nil
			})
			e := Engine{PM: NewDnf(r, tool == "yum"), Now: func() time.Time { return now }}
			if tool == "apt" {
				e.PM = NewApt(r)
			}
			p := []Pkg{{"foo", "x86_64", "0:2-1"}}
			if err := e.retryWrite(ctx, func(c context.Context) error { return e.PM.Install(c, Sources{}, p) }); err != nil {
				t.Fatal(err)
			}
			if err := e.retryWrite(context.WithoutCancel(ctx), func(c context.Context) error { return e.PM.Restore(c, nil, p) }); err != nil {
				t.Fatal(err)
			}
			if writes != 2 {
				t.Fatal(writes)
			}
		})
	}
}

func TestDnf5LockProbeStopsBeforeWrite(t *testing.T) {
	now := time.Now()
	end := now.Add(25 * time.Second)
	var probes int
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		switch args[0] {
		case "--version":
			return []byte("dnf5"), nil, 0, nil
		case "--dump-main-config":
			probes++
			return nil, []byte("busy"), 200, nil
		}
		t.Fatal("started a writer despite a lock")
		return nil, nil, 0, nil
	})
	e := Engine{PM: NewDnf(r, false), LockWait: end.Sub(now), Now: func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error { now = now.Add(d); return nil }}
	err := e.retryWrite(t.Context(), func(ctx context.Context) error {
		return e.PM.Install(ctx, Sources{}, []Pkg{{"foo", "x86_64", "0:2-1"}})
	})
	if !errors.Is(err, ErrDBLocked) || probes != 3 || now != end {
		t.Fatal(err, probes, now.Sub(end))
	}
}

func TestAptSizeIncludesCachedDependencies(t *testing.T) {
	cache := t.TempDir()
	for _, name := range []string{"foo_2_amd64.deb", "libfoo_2_amd64.deb"} {
		if err := os.WriteFile(filepath.Join(cache, name), []byte("cached"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var queryDir string
	r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
		if name != "apt-get" || !slices.Contains(args, "--print-uris") || !slices.Contains(args, "foo:amd64=2") {
			t.Fatal(name, args)
		}
		queryDir = cache
		for _, a := range args {
			if dir, ok := strings.CutPrefix(a, "Dir::Cache::archives="); ok {
				queryDir = dir
			}
		}
		var rows []string
		for _, line := range []string{"'file:/foo.deb' foo_2_amd64.deb 100 MD5Sum:x", "'file:/libfoo.deb' libfoo_2_amd64.deb 23 MD5Sum:y"} {
			if !fileExists(filepath.Join(queryDir, strings.Fields(line)[1])) {
				rows = append(rows, line)
			}
		}
		return []byte(strings.Join(rows, "\n")), nil, 0, nil
	})
	a := &apt{run: r, cache: cache}
	n, err := a.DownloadSize(t.Context(), Sources{}, []Pkg{{"foo", "amd64", "2"}})
	if err != nil || n != 123 || fileExists(queryDir) || !fileExists(filepath.Join(cache, "foo_2_amd64.deb")) {
		t.Fatal(n, err)
	}
}

func TestAllReasonParameters(t *testing.T) {
	for _, reason := range []string{ReasonInvalidTarget, ReasonCheckNotAllowed, ReasonPackageManager, ReasonDBLocked, ReasonJournal, ReasonSpaceUnknown, ReasonPrePatch, ReasonNotRollbackable, ReasonInterrupted, ReasonUnfinished} {
		tx := Tx{}
		(&Engine{}).reasonEvent(&tx, StateCheckingBefore, reason, "test-123")
		for _, lang := range []string{"ko", "ja", "zh-TW", "en"} {
			ev := tx.Report(lang).Events[0]
			if ev.DetailKey != reason || !slices.Equal(ev.Params, []string{"test-123"}) || !strings.Contains(ev.Detail, "test-123") || strings.HasPrefix(ev.Detail, "patch.") {
				t.Fatal(reason, lang, ev)
			}
		}
	}
}

func TestVersionlockHyphenatedName(t *testing.T) {
	rules := parseVersionlock([]byte("bash-completion-0:2.11-4.el9.*"))
	if rpmHeld(Pkg{"bash", "x86_64", "0:5.2-1"}, rules) || !rpmHeld(Pkg{"bash-completion", "x86_64", "0:2.12-1.el9"}, rules) {
		t.Fatal("matched only the first part of a hyphenated package name")
	}
}

func TestRepositoryDisabledWithComment(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "yum.repos.d")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data := "[on]\nbaseurl=http://mirror.corp/pkgs\n[off]\nbaseurl=http://mirror.corp/pkgs\nenabled=0 # disabled\n"
	if err := os.WriteFile(filepath.Join(dir, "corp.repo"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	secs, err := yumSections(root)
	if err != nil || len(secs) != 2 || secs[0].id != "on" || !secs[0].enabled || secs[1].id != "off" || secs[1].enabled {
		t.Fatal(secs, err)
	}
	dump := "[on]\nenabled = 1\nbaseurl = http://mirror.corp/pkgs\n[off]\nenabled = 0 # disabled\nbaseurl = http://mirror.corp/pkgs\n"
	run := &stubRunner{out: map[string][]byte{"dnf config-manager": []byte(dump)}}
	got, _, err := (&dnf{run: run, root: root}).effectiveIDs(t.Context(), Sources{InternalOnly: true}, nil)
	if err != nil || !slices.Equal(got, []string{"on"}) {
		t.Fatal(got, err)
	}
}

func TestPendingRefusalKeepsJournalPath(t *testing.T) {
	e := Engine{StateDir: t.TempDir()}
	if err := e.save(&Tx{ID: "broken", State: StateInstalling}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.journal("broken"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	tx, blocked := e.PendingRefusal()
	if !blocked || tx.Reason != ReasonJournal || len(tx.Events) != 1 {
		t.Fatal("missing refusal")
	}
	ev := tx.Report("ko").Events[0]
	if ev.DetailKey != ReasonJournal || !strings.Contains(ev.Detail, e.journal("broken")) || len(ev.Params) == 0 {
		t.Fatal("journal path missing from refusal")
	}
}
