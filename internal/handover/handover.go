// Package handover lets a running scve service continue as the new version
// after its package was upgraded, without a restart: the process replaces
// itself (execve) and keeps its PID, and the manager keeps its listening
// socket open meanwhile, so no connection is refused.
package handover

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// Environment of the new version: inherited file descriptors.
const (
	listenerEnv = "SCVE_HANDOVER_LISTENER"
	stateEnv    = "SCVE_HANDOVER_STATE"
)

// Binary is the program file this process was started from.
type Binary struct {
	path string
	seen os.FileInfo // the file last started or rejected
}

func newBinary(path string) *Binary {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return &Binary{path: path, seen: st}
}

// Replaced reports whether another program file, one that runs, is now at
// the path of this process. Package managers rename the complete new file
// over the old one. A file that does not run is rejected once and the old
// version keeps working. A nil Binary is never replaced.
func (b *Binary) Replaced(ctx context.Context) bool {
	if b == nil {
		return false
	}
	st, err := os.Stat(b.path)
	if err != nil || !st.Mode().IsRegular() || os.SameFile(st, b.seen) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, b.path, "version").Run(); err != nil {
		if ctx.Err() == nil {
			b.seen = st
		}
		return false
	}
	return true
}

// Listen returns the socket the previous version handed over, or a new one.
func Listen(addr string) (net.Listener, error) {
	if f := inherited(listenerEnv); f != nil {
		defer f.Close()
		return net.FileListener(f)
	}
	return net.Listen("tcp", addr)
}

// State returns what the previous version kept for this one, or nil. The
// caller closes it.
func State() *os.File { return inherited(stateEnv) }

func inherited(key string) *os.File {
	v := os.Getenv(key)
	os.Unsetenv(key)
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil
	}
	closeOnExec(fd)
	return os.NewFile(uintptr(fd), key)
}
