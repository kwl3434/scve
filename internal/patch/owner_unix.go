//go:build !windows

package patch

import (
	"io/fs"
	"syscall"
)

func ownedByRoot(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// ownerCheck is ownedByRoot; tests that run as an ordinary user replace it.
var ownerCheck = ownedByRoot
