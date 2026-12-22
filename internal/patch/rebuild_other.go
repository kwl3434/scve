//go:build !linux

package patch

import (
	"os"
	"path/filepath"
)

// Non-Linux hosts only exercise the backend with a fixture filesystem.
func openInstalled(root, rel string) (*os.File, error) {
	return os.Open(filepath.Join(root, filepath.FromSlash(rel)))
}

func lockDpkg(string, bool) (func(), error) { return func() {}, nil }
