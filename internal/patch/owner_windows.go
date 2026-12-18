package patch

import "io/fs"

// Patching runs on Linux only; on Windows the owner is not checked so the
// configuration can be read in tests.
func ownedByRoot(fs.FileInfo) bool { return true }

var ownerCheck = ownedByRoot
