//go:build !windows

package patch

import (
	"errors"
	"os"
)

func renameFile(from, to string) error { return os.Rename(from, to) }

func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

// syncDir flushes the directory entry of a rename to disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
