package patch

import "syscall"

// diskFree returns the bytes available to an unprivileged user in the file
// system that holds dir (or its nearest existing parent).
func diskFree(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(existingParent(dir), &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
