package patch

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func isolateWriter(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// replaceProcess keeps the service PID, log and exit status.
// https://man7.org/linux/man-pages/man2/execve.2.html
func replaceProcess(path string, args, env []string) error {
	return syscall.Exec(path, args, env)
}

// https://man7.org/linux/man-pages/man2/F_GETLK.2const.html
func checkRepoLock(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lock); err != nil {
		return err
	}
	if lock.Type != unix.F_UNLCK {
		return ErrDBLocked
	}
	return nil
}
