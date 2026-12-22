package handover

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Current returns this process's program file when systemd runs it as a
// service. A command typed in a terminal is never replaced.
func Current() *Binary {
	if os.Getenv("INVOCATION_ID") == "" {
		return nil
	}
	path, err := os.Executable()
	if err != nil {
		return nil
	}
	return newBinary(path)
}

// Exec continues as the new program with the same arguments and PID. It
// returns only on failure. listener and state may be nil.
// https://man7.org/linux/man-pages/man2/execve.2.html
func (b *Binary) Exec(listener, state *os.File) error {
	env := os.Environ()
	for key, f := range map[string]*os.File{listenerEnv: listener, stateEnv: state} {
		if f == nil {
			continue
		}
		// A duplicate without close-on-exec, which Go sets on every file.
		fd, err := unix.Dup(int(f.Fd()))
		if err != nil {
			return err
		}
		env = append(env, key+"="+strconv.Itoa(fd))
	}
	return unix.Exec(b.path, os.Args, env)
}

func closeOnExec(fd int) { unix.CloseOnExec(fd) }
