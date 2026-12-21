package patch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Pin each directory while descending. O_NOFOLLOW at every component also
// protects the interval between checking a path and opening it to copy data.
func openInstalled(root, rel string) (*os.File, error) {
	dir, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	for {
		part, rest, more := strings.Cut(rel, "/")
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		if more {
			flags |= unix.O_DIRECTORY
		}
		fd, err := unix.Openat(int(dir.Fd()), part, flags, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = os.NewFile(uintptr(fd), part)
		if !more {
			return dir, nil
		}
		rel = rest
	}
}

// dpkg and apt use POSIX record locks. Hold conflicting shared locks for
// the entire read. OFD locks survive unrelated closes in the same process.
func lockDpkg(root string, building bool) (func(), error) {
	var locks []*os.File
	release := func() {
		for _, f := range locks {
			f.Close()
		}
	}
	for _, name := range []string{"lock-frontend", "lock"} {
		flags := os.O_RDONLY | unix.O_NOFOLLOW
		if building {
			flags |= os.O_CREATE
		}
		f, err := os.OpenFile(filepath.Join(root, "var/lib/dpkg", name), flags, 0640)
		if !building && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			release()
			return nil, err
		}
		locks = append(locks, f)
		if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &unix.Flock_t{Type: unix.F_RDLCK}); err != nil {
			release()
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) {
				return nil, ErrDBLocked
			}
			return nil, err
		}
	}
	return release, nil
}
