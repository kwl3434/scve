package patch_test

// Regression tests for the fourth cross review of M3a (engine side, including
// engine flows on top of the real APT backend with a fake Runner), named after
// the finding numbers (69-71; 72-74 are in review4_backend_test.go).
//
// Expectations come from review-input/m3-patch.md ("Rules added after the
// second review" and "Rules added after the first review" override older text)
// and from the expected results stated in review-input/m3a-review4-findings.md,
// not from the implementation. Nothing runs apt, dpkg, rpm, dnf, yum or
// systemctl, and nothing uses the network.

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// ---------------------------------------------------------------- fake APT host

// r4AptHost imitates an APT/dpkg host through patch.Runner for a full
// Engine.Apply / Engine.Recover flow on foo 1 -> 2.
type r4AptHost struct {
	mu  sync.Mutex
	clk *fakeClock

	dpkg []dpkgRec

	onInstall         func(h *r4AptHost) (stdout, stderr string, code int)
	onRestore         func(h *r4AptHost, attempt int) (stdout, stderr string, code int)
	failDpkgAfterInst bool
	crashDpkgOnce     bool

	installDone bool
	restores    int
}

func newR4AptHost(clk *fakeClock) *r4AptHost {
	return &r4AptHost{
		clk:  clk,
		dpkg: append(dpkgRows(debianInitial(), "ii"), dpkgRow("foo", "amd64", "1", "ii", true)),
	}
}

func (h *r4AptHost) setPkgLocked(name, arch, version, status string) {
	row := dpkgRow(name, arch, version, status, true)
	for i, r := range h.dpkg {
		if r.Package == name && r.Arch == arch {
			h.dpkg[i] = row
			return
		}
	}
	h.dpkg = append(h.dpkg, row)
}

func (h *r4AptHost) hasPkg(p patch.Pkg, status string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.dpkg {
		if r.Package == p.Name && r.Arch == p.Arch && r.Version == p.Version && r.Status == status {
			return true
		}
	}
	return false
}

func (h *r4AptHost) restoreAttempts() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.restores
}

func (h *r4AptHost) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	base := path.Base(filepath.ToSlash(name))
	switch base {
	case "dpkg-query":
		h.mu.Lock()
		if h.installDone && h.crashDpkgOnce {
			h.crashDpkgOnce = false
			h.mu.Unlock()
			panic(simulatedCrash{})
		}
		if h.installDone && h.failDpkgAfterInst {
			h.mu.Unlock()
			return nil, []byte("dpkg-query: error: failed to open package info file '/var/lib/dpkg/status' for reading: Permission denied\n"), 2, nil
		}
		rows := slices.Clone(h.dpkg)
		h.mu.Unlock()
		format, ok := dpkgFormat(args)
		if !ok {
			format = `${binary:Package}\t${Version}\n`
		}
		return []byte(renderDpkgQuery(format, rows, false)), nil, 0, nil

	case "apt-mark":
		return nil, nil, 0, nil

	case "dpkg-deb":
		if slices.Contains(args, "--fsys-tarfile") {
			return nil, nil, 0, nil
		}
		if slices.Contains(args, "-f") || slices.Contains(args, "--field") {
			return []byte("Package: foo\nArchitecture: amd64\nVersion: 1\n"), nil, 0, nil
		}
		return nil, nil, 0, nil

	case "apt-get":
		switch {
		case slices.Contains(args, "update"):
			return nil, nil, 0, nil
		case slices.Contains(args, "-s") && slices.Contains(args, "install"):
			return []byte("Inst foo [1] (2 corp [amd64])\nConf foo (2 corp [amd64])\n"), nil, 0, nil
		case slices.Contains(args, "--print-uris"):
			return []byte("'http://mirror.corp/ubuntu/pool/main/f/foo/foo_2_amd64.deb' foo_2_amd64.deb 4096 SHA256:00\n"), nil, 0, nil
		case slices.Contains(args, "download"):
			if dir != "" {
				if err := os.WriteFile(filepath.Join(dir, "foo_1_amd64.deb"), []byte("fake deb foo 1\n"), 0o644); err != nil {
					return nil, []byte(err.Error()), 1, nil
				}
			}
			return nil, nil, 0, nil
		case slices.Contains(args, "install") && slices.Contains(args, "-y"):
			isRestore := slices.ContainsFunc(args, func(a string) bool { return strings.HasSuffix(a, ".deb") })
			h.mu.Lock()
			defer h.mu.Unlock()
			if isRestore {
				h.restores++
				if h.onRestore != nil {
					out, stderr, code := h.onRestore(h, h.restores)
					return []byte(out), []byte(stderr), code, nil
				}
				h.setPkgLocked("foo", "amd64", "1", "ii")
				return nil, nil, 0, nil
			}
			h.installDone = true
			if h.onInstall != nil {
				out, stderr, code := h.onInstall(h)
				return []byte(out), []byte(stderr), code, nil
			}
			h.setPkgLocked("foo", "amd64", "2", "ii")
			return nil, nil, 0, nil
		}
	}
	return nil, nil, 0, nil
}

func r4AptRequest() patch.Request {
	return patch.Request{
		Targets: []patch.Pkg{pkg("foo", "amd64", "2")},
		Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt}},
		Checks:  []patch.Check{{Kind: "http", URL: healthURL}},
		Origin:  "cli",
	}
}

// ------------------------------------------------- 69: APT lock message after change

// Finding 69: runWriter merges apt-get stdout and stderr (including maintainer
// scripts and DPkg::Post-Invoke hooks) into one log. retryWrite treated any
// apt-get error containing "Could not get lock" as a pre-execution lock
// failure, writing PreparingInstall=true BEFORE checking Installed or
// databaseHealth, and returning errLockDrift even when packages changed, dpkg
// was left half-configured, or dpkg-query failed. change() then ended the tx
// as StateRefused ("nothing changed") and deleted StateDir/tx/<id>/old/.
//
// Expected (finding): never persist PreparingInstall=true or return refused
// before proving the package list and dpkg database are unchanged. When
// packages changed, dpkg is unhealthy, or the inventory cannot be read,
// StateRefused and deletion of old/ are forbidden.
func TestReview4_69_LockMessageAfterChangeIsNotRefused(t *testing.T) {
	foo1 := pkg("foo", "amd64", "1")
	const lockStderr = "Setting up foo (2) ...\nE: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 9999 (apt-get)\n"

	t.Run("upgraded before lock message", func(t *testing.T) {
		e := backendEnv(t, nil)
		host := newR4AptHost(e.clk)
		host.onInstall = func(h *r4AptHost) (string, string, int) {
			h.setPkgLocked("foo", "amd64", "2", "ii")
			return "", lockStderr, 100
		}
		e.eng.PM = patch.NewAptAt(host, aptHostRoot(t))

		tx, err := e.apply(r4AptRequest())
		if tx.State == "refused" {
			t.Fatalf("Apply returned refused although foo was upgraded 1 -> 2 before the lock message (reason %q, err %v)\n%s", tx.Reason, err, eventsText(tx))
		}
		expectState(t, tx, err, "rolled-back")
		if !host.hasPkg(foo1, "ii") {
			t.Errorf("foo was not rolled back to 1 (ii)")
		}
		oldDeb := filepath.Join(e.dir, "tx", tx.ID, "old", "foo_1_amd64.deb")
		if !fileExists(oldDeb) {
			t.Errorf("saved previous package %s was deleted", oldDeb)
		}
	})

	t.Run("half-configured before lock message", func(t *testing.T) {
		e := backendEnv(t, nil)
		host := newR4AptHost(e.clk)
		host.onInstall = func(h *r4AptHost) (string, string, int) {
			h.setPkgLocked("foo", "amd64", "2", "iF")
			return "", lockStderr, 100
		}
		e.eng.PM = patch.NewAptAt(host, aptHostRoot(t))

		tx, err := e.apply(r4AptRequest())
		if tx.State == "refused" {
			t.Fatalf("Apply returned refused although foo was left half-configured (iF) before the lock message (reason %q, err %v)\n%s", tx.Reason, err, eventsText(tx))
		}
		expectState(t, tx, err, "rolled-back")
		if !host.hasPkg(foo1, "ii") {
			t.Errorf("foo was not restored from iF back to 1 (ii)")
		}
		oldDeb := filepath.Join(e.dir, "tx", tx.ID, "old", "foo_1_amd64.deb")
		if !fileExists(oldDeb) {
			t.Errorf("saved previous package %s was deleted", oldDeb)
		}
	})

	t.Run("dpkg-query fails after lock message", func(t *testing.T) {
		e := backendEnv(t, nil)
		host := newR4AptHost(e.clk)
		host.failDpkgAfterInst = true
		host.onInstall = func(h *r4AptHost) (string, string, int) {
			return "", lockStderr, 100
		}
		e.eng.PM = patch.NewAptAt(host, aptHostRoot(t))

		tx, err := e.apply(r4AptRequest())
		if tx.State == "refused" {
			t.Fatalf("Apply returned refused although dpkg-query failed and could not prove the host is unchanged (reason %q, err %v)\n%s", tx.Reason, err, eventsText(tx))
		}
		if j := readJournal(t, e.dir, tx.ID); j.State == "refused" {
			t.Errorf("journal on disk says refused while unchanged state was never proven")
		}
		oldDeb := filepath.Join(e.dir, "tx", tx.ID, "old", "foo_1_amd64.deb")
		if !fileExists(oldDeb) {
			t.Errorf("saved previous package %s was deleted although unchanged state was never proven", oldDeb)
		}
	})

	t.Run("crash during inventory check after lock message", func(t *testing.T) {
		e := backendEnv(t, nil)
		host := newR4AptHost(e.clk)
		host.crashDpkgOnce = true
		host.onInstall = func(h *r4AptHost) (string, string, int) {
			h.setPkgLocked("foo", "amd64", "2", "ii")
			return "", lockStderr, 100
		}
		e.eng.PM = patch.NewAptAt(host, aptHostRoot(t))

		crashOnce(func() { _, _ = e.eng.Apply(context.Background(), r4AptRequest()) })

		j := liveJournal(t, e.dir)
		txs, err := e.recover()
		if err != nil {
			t.Fatalf("Recover after crash during post-lock inventory check: %v", err)
		}
		got, ok := findTx(txs, j.ID)
		if !ok {
			t.Fatalf("Recover did not handle tx %s", j.ID)
		}
		if got.State == "aborted" || got.State == "refused" {
			t.Fatalf("Recover ended %q although foo was already upgraded to 2 before the crash (PreparingInstall written before proof?)\n%s", got.State, eventsText(got))
		}
		if got.State != "rolled-back" {
			t.Errorf("Recover state %q, want rolled-back\n%s", got.State, eventsText(got))
		}
		if !host.hasPkg(foo1, "ii") {
			t.Errorf("foo is not back at 1 (ii) after Recover")
		}
		oldDeb := filepath.Join(e.dir, "tx", j.ID, "old", "foo_1_amd64.deb")
		if !fileExists(oldDeb) {
			t.Errorf("saved previous package %s was deleted", oldDeb)
		}
	})
}

// ------------------------------------------------- 70: APT restore lock retry with iF/iU

// Finding 70: aptWriteOptions uses DPkg::Lock::Timeout=0 whenever a snapshot
// is present, delegating lock retries to retryWrite. In Restore, retryWrite
// still aborted on databaseHealth != nil. When an install failed mid-way and
// left foo half-configured (iF) or unpacked (iU), databaseHealth was already
// failing before Restore began; a brief 2 s dpkg lock during Restore caused
// automatic rollback to give up on the very first attempt instead of waiting
// within LockWait (10 min).
//
// Expected (finding): StateRollingBack exists to repair a broken dpkg state,
// so a pre-existing databaseHealth error must not stop lock retries while the
// installed list has not drifted further within LockWait.
func TestReview4_70_AptRestoreRetriesLockWhenPackageHalfConfigured(t *testing.T) {
	foo1 := pkg("foo", "amd64", "1")
	for _, status := range []string{"iF", "iU"} {
		t.Run(status, func(t *testing.T) {
			e := backendEnv(t, nil)
			e.eng.LockWait = 10 * time.Minute
			host := newR4AptHost(e.clk)
			host.onInstall = func(h *r4AptHost) (string, string, int) {
				h.setPkgLocked("foo", "amd64", "2", status)
				return "", "dpkg: error processing package foo (--configure):\n installed foo package post-installation script subprocess returned error exit status 1\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n", 100
			}
			var lockUntil time.Time
			host.onRestore = func(h *r4AptHost, attempt int) (string, string, int) {
				if attempt == 1 {
					lockUntil = h.clk.Now().Add(2 * time.Second)
				}
				if h.clk.Now().Before(lockUntil) {
					return "", "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (apt-daily)\n", 100
				}
				h.setPkgLocked("foo", "amd64", "1", "ii")
				return "", "", 0
			}
			e.eng.PM = patch.NewAptAt(host, aptHostRoot(t))

			tx, err := e.apply(r4AptRequest())
			expectState(t, tx, err, "rolled-back")
			if !host.hasPkg(foo1, "ii") {
				t.Errorf("foo was not restored to 1 (ii) after waiting out the 2 s lock")
			}
			if n := host.restoreAttempts(); n < 2 {
				t.Errorf("Restore attempted %d times; want >= 2 (retry after 2 s lock cleared within 10 m LockWait)", n)
			}
		})
	}
}

// ------------------------------------------------- 71: partial fetchUnplanned hashes

// Finding 71: when Fetch saves pkgA into old/ and then fails on pkgB, it
// returns files=[old/pkgA.deb] with err != nil. e.fetch recorded SHA-256
// digests only when err == nil, while fetchUnplanned still appended files to
// tx.OldFiles. Because oldFile and the Restore retry check skipped verification
// whenever tx.Digests[f] == "", a later replacement of old/pkgA.deb with the
// same name, arch and version bypassed the SHA-256 check.
//
// Rule: "Saved old package files: their SHA-256 is recorded when first saved;
// a file whose hash differs is never reused". Expected (finding): every file
// retained in tx.OldFiles has its SHA-256 recorded even after a partial Fetch
// error (or unhashed files are not retained), and a tampered file is never
// accepted by oldFile or a Restore retry.
func TestReview4_71_PartialUnplannedFetchArchiveIsStillHashChecked(t *testing.T) {
	pkgA1, pkgA2 := pkg("pkgA", "amd64", "1.0-1"), pkg("pkgA", "amd64", "2.0-1")
	pkgB1, pkgB2 := pkg("pkgB", "amd64", "1.0-1"), pkg("pkgB", "amd64", "2.0-1")

	setup := func(t *testing.T) *env {
		t.Helper()
		e := newEnv(t)
		e.pm.setInstalled(pkgA1, pkgB1)
		e.pm.extra = []patch.Change{
			chg("pkgA", "amd64", pkgA1.Version, pkgA2.Version),
			chg("pkgB", "amd64", pkgB1.Version, pkgB2.Version),
		}
		e.pm.fetchErr["pkgB="+pkgB1.Version] = errors.New("I/O error writing package file")
		return e
	}

	t.Run("tampered during restore lock wait", func(t *testing.T) {
		e := setup(t)
		var lockOnce sync.Once
		e.pm.onRestore = func(context.Context) {
			lockOnce.Do(func() {
				e.pm.mu.Lock()
				e.pm.lockedUntil = e.clk.Now().Add(30 * time.Second)
				e.pm.mu.Unlock()
			})
		}
		var mu sync.Mutex
		tampered := false
		e.clk.mu.Lock()
		e.clk.onSleep = func(ctx context.Context, d time.Duration) {
			if e.pm.count("Restore") == 0 {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if tampered {
				return
			}
			j := liveJournal(t, e.dir)
			target := filepath.Join(e.dir, "tx", j.ID, "old", pkgFile("deb", pkgA1))
			if !fileExists(target) {
				t.Errorf("expected Fetch to have written %s before failing on pkgB", target)
				tampered = true
				return
			}
			if err := os.WriteFile(target, []byte("fake package pkgA "+pkgA1.Version+"\nTAMPERED\n"), 0o644); err != nil {
				t.Errorf("tamper %s: %v", target, err)
			}
			tampered = true
		}
		e.clk.mu.Unlock()

		var used []string
		e.pm.mu.Lock()
		e.pm.beforeRestore = func(files []string, _ []patch.Pkg) {
			for _, f := range files {
				if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), "TAMPERED") {
					mu.Lock()
					used = append(used, f)
					mu.Unlock()
				}
			}
		}
		e.pm.mu.Unlock()

		tx, err := e.apply(debianRequest())
		mu.Lock()
		didTamper := tampered
		bad := slices.Clone(used)
		mu.Unlock()
		if !didTamper {
			t.Fatalf("no Restore lock wait happened (state %q, err %v, Restore calls %d)", tx.State, err, e.pm.count("Restore"))
		}
		if len(bad) > 0 {
			t.Errorf("Restore retry used %q whose bytes were replaced after a partial unplanned Fetch error", bad)
		}
	})

	t.Run("tampered before manual rollback", func(t *testing.T) {
		e := setup(t)
		r := debianRequest()
		r.Stateful = true

		tx, err := e.apply(r)
		expectState(t, tx, err, "failed-needs-human")
		target := filepath.Join(e.dir, "tx", tx.ID, "old", pkgFile("deb", pkgA1))
		if !fileExists(target) {
			t.Fatalf("expected Fetch to have written %s before failing on pkgB", target)
		}
		if err := os.WriteFile(target, []byte("fake package pkgA "+pkgA1.Version+"\nTAMPERED\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var used []string
		e.pm.mu.Lock()
		e.pm.beforeRestore = func(files []string, _ []patch.Pkg) {
			for _, f := range files {
				if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), "TAMPERED") {
					mu.Lock()
					used = append(used, f)
					mu.Unlock()
				}
			}
		}
		e.pm.mu.Unlock()

		rb, rberr := e.rollback(tx.ID)
		mu.Lock()
		bad := slices.Clone(used)
		mu.Unlock()
		if len(bad) > 0 {
			t.Errorf("manual rollback passed tampered %q to Restore", bad)
		}
		if rb.State == "rolled-back" {
			t.Errorf("manual rollback succeeded although pkgA archive was tampered and pkgB was missing (err %v)", rberr)
		}
		if rb.State == "refused" {
			expectMentions(t, refusalText(rberr, rb), "pkgA")
		}
	})
}
