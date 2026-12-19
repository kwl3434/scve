package patch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// F_GETLK does not report locks held by the caller. Hold a real fcntl
// lock here and run only the fake-runner probe in another process.
func TestReview3_13_Dnf5ContendedLock(t *testing.T) {
	if root := os.Getenv("SCVE_TEST_LOCK_ROOT"); root != "" {
		r := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
			switch args[0] {
			case "--version":
				return []byte("dnf5 version 5.4.2.0"), nil, 0, nil
			case "--dump-main-config":
				return []byte("persistdir = /var/lib/dnf\n"), nil, 0, nil
			}
			t.Fatal("writer started despite contention")
			return nil, nil, 0, nil
		})
		now := time.Unix(0, 0)
		e := Engine{PM: &dnf{root: root, run: r}, LockWait: 10 * time.Second, Now: func() time.Time { return now },
			Sleep: func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }}
		err := e.retryWrite(t.Context(), func(ctx context.Context) error {
			return e.PM.Install(ctx, Sources{}, []Pkg{{"foo", "x86_64", "0:2-1"}})
		})
		if !errors.Is(err, ErrDBLocked) || now.Unix() != 10 {
			t.Fatal(err, now)
		}
		return
	}
	for _, dir := range []string{"usr/lib/sysimage/libdnf5", "var/lib/dnf"} {
		t.Run(dir, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
				t.Fatal(err)
			}
			f, err := os.Create(filepath.Join(root, dir, "system-repo.lock"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK}); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestReview3_13_Dnf5ContendedLock$")
			cmd.Env = append(os.Environ(), "SCVE_TEST_LOCK_ROOT="+root)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}
