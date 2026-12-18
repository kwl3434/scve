package patch

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type writerKey struct{}
type writerInfo struct {
	unit, dir string
	before    []Pkg
	wait      func() error
}

func writerUnit(tx *Tx) string { return "scve-tx-" + tx.ID + "-" + tx.State + ".service" }

func (e *Engine) writerContext(ctx context.Context, tx *Tx, before []Pkg) context.Context {
	return context.WithValue(ctx, writerKey{}, writerInfo{
		unit: writerUnit(tx), dir: e.txDir(tx.ID), before: before,
		wait: func() error { return e.waitWriter(context.WithoutCancel(ctx), tx) },
	})
}

// systemd owns the process, stdin and output. Even the launcher has no
// pipe back to scve. Its log descriptor also closes the launch/recovery
// race before the service has become visible to systemctl.
// https://man7.org/linux/man-pages/man1/systemd-run.1.html
// https://man7.org/linux/man-pages/man5/systemd.exec.5.html
// https://github.com/systemd/systemd/blob/v239/src/shared/bus-unit-util.c
// https://github.com/systemd/systemd/blob/v239/src/run/run.c
func writerArgs(w writerInfo, log, name string, args, env []string, dir string) []string {
	// A fresh file per attempt and a shared offset work on systemd 239,
	// which lacks append: and Type=exec. Use the default service type.
	out := []string{"--unit=" + w.unit, "--wait", "--collect", "--quiet",
		"--property=StandardInput=null", "--property=StandardOutput=file:" + log, "--property=StandardError=inherit"}
	for _, v := range env {
		out = append(out, "--setenv="+v)
	}
	if dir != "" {
		out = append(out, "--property=WorkingDirectory="+dir)
	}
	out = append(out, "--", name)
	// Escape dollars for systemd versions predating --expand-environment=no.
	for _, arg := range args {
		out = append(out, strings.ReplaceAll(arg, "$", "$$"))
	}
	return out
}

// Only a proven failure before execution may be treated as a refusal.
type launchFailure struct{ error }

func (e *launchFailure) Unwrap() error { return e.error }

// The launcher lost contact with a possibly live service. Retain the
// nonterminal journal for Recover instead of reading a moving inventory.
type writerPending struct{ error }

func (e *writerPending) Unwrap() error { return e.error }

func runWriter(w writerInfo, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	failed := func(err error) ([]byte, []byte, int, error) {
		return nil, nil, -1, &launchFailure{err}
	}
	if runtime.GOOS != "linux" || !ValidUnit(w.unit) || w.dir == "" {
		return failed(os.ErrInvalid)
	}
	root, err := filepath.Abs(w.dir)
	if err != nil {
		return failed(err)
	}
	launcher, err := lockFile(filepath.Join(root, "launcher.log"))
	if err != nil {
		return failed(err)
	}
	defer launcher.Close()
	if err := launcher.Truncate(0); err != nil {
		return failed(err)
	}
	attempt, err := os.MkdirTemp(root, w.unit+"-*")
	if err != nil {
		return failed(err)
	}
	log := filepath.Join(attempt, "package.log")
	cmd := exec.Command("systemd-run", writerArgs(w, log, name, args, env, dir)...)
	isolateWriter(cmd)
	cmd.Stdout, cmd.Stderr = launcher, launcher
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err = cmd.Run()
	if err == nil {
		return nil, nil, 0, nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return failed(err)
	}
	diag, readErr := logTail(launcher.Name())
	if readErr != nil {
		diag = []byte(readErr.Error())
	}
	// Release the lock before asking waitWriter about the unit.
	launcher.Close()
	return writerExit(w, attempt, exit.ExitCode(), diag)
}

func writerExit(w writerInfo, attempt string, code int, diag []byte) ([]byte, []byte, int, error) {
	// systemd creates the output file before exec. Removing an empty
	// private directory atomically proves it has not opened stdout and
	// prevents even a delayed start from opening the file later.
	// https://github.com/systemd/systemd/blob/v239/src/core/execute.c
	if os.Remove(attempt) == nil {
		return nil, nil, code, &launchFailure{&cmdError{"systemd-run", code, string(diag)}}
	}
	if err := w.wait(); err != nil {
		return nil, nil, code, &writerPending{errors.Join(&cmdError{"systemd-run", code, string(diag)}, err)}
	}
	b, err := logTail(filepath.Join(attempt, "package.log"))
	if len(diag) > 0 {
		b = append(append(b, '\n'), diag...)
	}
	return nil, b, code, err
}

func logTail(path string) ([]byte, error) {
	log, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	const limit = 32 << 10
	size, readErr := log.Seek(0, io.SeekEnd)
	if readErr != nil {
		return nil, readErr
	}
	return io.ReadAll(io.NewSectionReader(log, max(0, size-limit), limit))
}

func (e *Engine) waitWriter(ctx context.Context, tx *Tx) error {
	if tx.State != StateInstalling && tx.State != StateRollingBack {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// No launcher log is present for a crash before launch.
		path := filepath.Join(e.txDir(tx.ID), "launcher.log")
		busy := false
		if _, err := os.Stat(path); err == nil {
			f, err := lockFile(path)
			if errors.Is(err, ErrBusy) {
				busy = true
			} else if err != nil {
				return err
			} else {
				f.Close()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !busy {
			if e.Svc == nil {
				return os.ErrInvalid
			}
			active, err := e.Svc.Active(ctx, writerUnit(tx))
			if err != nil || !active {
				return err
			}
		}
		if err := e.sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}
