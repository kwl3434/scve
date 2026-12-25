//go:build !windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// actAsOwner lets a command that root typed continue as the owner of the data
// folder. The manager runs as its own user: files that root creates among its
// data would lock it out, and root should not follow what that user may have
// put there. A folder that does not exist yet belongs to the owner of the
// closest one that does.
func actAsOwner(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	for {
		st, err := os.Stat(dir)
		if errors.Is(err, fs.ErrNotExist) && dir != filepath.Dir(dir) {
			dir = filepath.Dir(dir)
			continue
		}
		if err != nil {
			return err
		}
		owner := st.Sys().(*syscall.Stat_t)
		if owner.Uid == 0 {
			return nil
		}
		// The user last: the others need root.
		if err := syscall.Setgroups([]int{int(owner.Gid)}); err != nil {
			return err
		}
		if err := syscall.Setgid(int(owner.Gid)); err != nil {
			return err
		}
		return syscall.Setuid(int(owner.Uid))
	}
}
