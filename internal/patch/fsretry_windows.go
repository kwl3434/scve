package patch

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// On Windows another process (a virus scanner, the search indexer) may hold a
// file that was just written open for a moment, without FILE_SHARE_DELETE.
// Replacing it then fails with ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION
// although nothing is wrong. The Go toolchain handles this the same way
// (cmd/internal/robustio retries for up to 2 seconds). These are real waits of
// a few milliseconds on a file system operation, not steps of a transaction,
// so they do not go through Engine.Sleep.
const fsRetryFor = 2 * time.Second

func fsTransient(err error) bool {
	return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, errorSharingViolation)
}

func fsRetry(op func() error) error {
	deadline := time.Now().Add(fsRetryFor)
	wait := time.Millisecond
	for {
		err := op()
		if err == nil || !fsTransient(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(wait)
		if wait < 100*time.Millisecond {
			wait *= 2
		}
	}
}

func renameFile(from, to string) error {
	return fsRetry(func() error { return os.Rename(from, to) })
}

func readFile(path string) ([]byte, error) {
	var b []byte
	err := fsRetry(func() error {
		var err error
		b, err = os.ReadFile(path)
		return err
	})
	return b, err
}

// syncDir is a no-op: Windows cannot flush a directory handle, and holding
// one open only gets in the way of the next rename.
func syncDir(string) error { return nil }
