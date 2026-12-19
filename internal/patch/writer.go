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
	unit, dir    string
	executable   string
	proxyFile    string
	before       []Pkg
	rollingBack  bool
	wait         func() error
	setPreparing func(bool) error
}

func writerUnit(tx *Tx) string { return "scve-tx-" + tx.ID + "-" + tx.State + ".service" }

func (e *Engine) writerContext(ctx context.Context, tx *Tx, before []Pkg) context.Context {
	w := writerInfo{
		unit: writerUnit(tx), dir: e.txDir(tx.ID), before: before,
		rollingBack: tx.State == StateRollingBack,
		wait: func() error {
			_, err := e.waitWriter(context.WithoutCancel(ctx), tx)
			return err
		},
	}
	if tx.State == StateInstalling && tx.PreparingInstall {
		w.setPreparing = func(preparing bool) error {
			if tx.PreparingInstall == preparing {
				return nil
			}
			tx.PreparingInstall = preparing
			if err := e.save(tx); err != nil {
				return &installJournalError{err}
			}
			return nil
		}
	}
	return context.WithValue(ctx, writerKey{}, w)
}

type installJournalError struct{ error }

func (e *installJournalError) Unwrap() error { return e.error }

// Keep preparation durable through the inventory check and DNF5 probe.
// Only the final journal write may separate a successful probe from launch.
func prepareWriter(ctx context.Context, pm PackageManager, probe func(context.Context) error) error {
	w, _ := ctx.Value(writerKey{}).(writerInfo)
	if w.setPreparing != nil {
		list, err := pm.Installed(ctx)
		if err != nil || len(diffOf(w.before, list)) != 0 || databaseHealth(ctx, pm) != nil {
			return &probeFailure{errLockDrift}
		}
	}
	if probe != nil {
		if err := probe(ctx); err != nil {
			return &probeFailure{err}
		}
	}
	if w.setPreparing != nil {
		return w.setPreparing(false)
	}
	return nil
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
	// The service starts with a clean environment. APT and DNF both read
	// proxy variables, so give every writer the caller's proxies.
	// https://manpages.debian.org/bookworm/apt/apt-transport-http.1.en.html
	// https://dnf.readthedocs.io/en/latest/conf_ref.html (proxy)
	if w.proxyFile != "" {
		out = append(out, "--property=EnvironmentFile="+w.proxyFile)
	}
	if dnfCommand(name) {
		out = append(out, "--", w.executable, DNFWriterCommand)
	} else {
		out = append(out, "--")
	}
	out = append(out, name)
	// Escape dollars for systemd versions predating --expand-environment=no.
	for _, arg := range args {
		out = append(out, strings.ReplaceAll(arg, "$", "$$"))
	}
	return out
}

// systemd 239 passes --setenv arguments directly to the manager, which
// requires NAME=VALUE. Keep proxy credentials out of argv and the journal.
// EnvironmentFile is read before exec, even if the launcher disconnects.
// https://github.com/systemd/systemd/blob/v239/src/run/run.c
// https://github.com/systemd/systemd/blob/v239/src/core/dbus-execute.c
// https://github.com/systemd/systemd/blob/v239/src/shared/bus-unit-util.c
// https://github.com/systemd/systemd/blob/v239/man/systemd.exec.xml
func (w writerInfo) writeProxyFile(lookup func(string) (string, bool)) (string, error) {
	var data strings.Builder
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for _, key := range []string{"http_proxy", "https_proxy", "no_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"} {
		if v, ok := lookup(key); ok {
			if strings.ContainsAny(v, "\r\n\x00") {
				return "", os.ErrInvalid
			}
			data.WriteString(key + "=\"" + escape.Replace(v) + "\"\n")
		}
	}
	if data.Len() == 0 {
		return "", nil
	}
	dir, err := w.inputDir()
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "proxy-*.env") // 0600, inside the private tx directory
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(data.String())
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// DNFWriterCommand is the private entry point for the transient unit.
const DNFWriterCommand = "__scve-dnf-writer"

// ExecDNFWriter replaces the service process, retaining its PID, log and
// exit status. The manager can add arbitrary DNF_VAR_* names unknown to
// the caller. Filter the actual service environment at exec time.
// https://man7.org/linux/man-pages/man5/systemd.exec.5.html
// https://man7.org/linux/man-pages/man2/execve.2.html
func ExecDNFWriter(args []string) error {
	if runtime.GOOS != "linux" || os.Getenv("INVOCATION_ID") == "" {
		return os.ErrInvalid
	}
	return execDNF(args, os.Environ(), replaceProcess)
}

func execDNF(args, env []string, replace func(string, []string, []string) error) error {
	if len(args) < 3 || (args[0] != "dnf" && args[0] != "yum") || args[2] != "-y" {
		return os.ErrInvalid
	}
	switch args[1] {
	case "install", "shell", "do":
		return replace("/usr/bin/"+args[0], args, dnfEnvironment(env))
	}
	return os.ErrInvalid
}

// Only a proven failure before execution may be treated as a refusal.
type launchFailure struct{ error }

func (e *launchFailure) Unwrap() error { return e.error }

// The launcher lost contact with a possibly live service. Retain the
// nonterminal journal for Recover instead of reading a moving inventory.
type writerPending struct{ error }

func (e *writerPending) Unwrap() error { return e.error }

func runWriter(w writerInfo, name string, args, env []string, dir string) (stdout, stderr []byte, code int, result error) {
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
	if dnfCommand(name) {
		w.executable, err = os.Executable()
		if err != nil {
			return failed(err)
		}
	}
	w.proxyFile, err = w.writeProxyFile(os.LookupEnv)
	if err != nil {
		return failed(err)
	}
	if w.proxyFile != "" {
		// Keep it while a possibly live service may still start and read it.
		// waitRecoveryWriters removes writer-input once the unit has stopped.
		defer cleanupWriterInput(&result, func() { _ = os.Remove(w.proxyFile) })
	}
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

// Inputs belong to the transaction, not to the client waiting for
// systemd-run. Recover can find these even after a process crash.
func writerInputDir(ctx context.Context) (string, error) {
	w, ok := ctx.Value(writerKey{}).(writerInfo)
	if !ok || w.dir == "" {
		return "", nil
	}
	return w.inputDir()
}

func (w writerInfo) inputDir() (string, error) {
	dir, err := filepath.Abs(filepath.Join(w.dir, "writer-input"))
	if err != nil {
		return "", err
	}
	return dir, durableDir(dir)
}

func cleanupWriterInput(result *error, cleanup func()) {
	var pending *writerPending
	if !errors.As(*result, &pending) {
		cleanup()
	}
}

var errMissingBaseline = detailError("patch.missingRestoreBaseline")

func (e *Engine) waitRecoveryWriters(ctx context.Context, tx *Tx) error {
	if tx.State == StateInstalling {
		if _, err := e.waitWriter(ctx, tx); err != nil {
			return err
		}
	}
	// A failed primary journal write can leave an earlier state visible
	// even though an emergency rollback was launched.
	rollback := Tx{ID: tx.ID, State: StateRollingBack}
	seen, err := e.waitWriter(ctx, &rollback)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(e.txDir(tx.ID), "writer-input")); err != nil {
		return err
	}
	if tx.ManualRollback || tx.BeforeRestore != nil {
		return nil
	}
	// Even a collected unit leaves its private attempt directory. When
	// neither journal recorded its baseline, today's list cannot prove
	// what was present before that restore, especially outside the diff.
	entries, err := os.ReadDir(e.txDir(tx.ID))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), writerUnit(&rollback)+"-") {
			seen = true
			break
		}
	}
	if seen {
		return errMissingBaseline
	}
	return nil
}

func (e *Engine) waitWriter(ctx context.Context, tx *Tx) (seen bool, err error) {
	if tx.State != StateInstalling && tx.State != StateRollingBack {
		return false, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return seen, err
		}
		// No launcher log is present for a crash before launch.
		path := filepath.Join(e.txDir(tx.ID), "launcher.log")
		busy := false
		if _, err := os.Stat(path); err == nil {
			f, err := lockFile(path)
			if errors.Is(err, ErrBusy) {
				busy = true
			} else if err != nil {
				return seen, err
			} else {
				f.Close()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return seen, err
		}
		if !busy {
			if e.Svc == nil {
				return seen, os.ErrInvalid
			}
			active, err := e.Svc.Active(ctx, writerUnit(tx))
			if err != nil || !active {
				return seen, err
			}
			seen = true
		}
		if err := e.sleep(ctx, time.Second); err != nil {
			return seen, err
		}
	}
}
