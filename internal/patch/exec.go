package patch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
)

func dnfCommand(name string) bool {
	switch name {
	case "dnf", "dnf5", "yum", "repoquery", "yumdownloader":
		return true
	}
	return false
}

// DNF reads DNF_VAR_* and DNF0-DNF9; yum (and DNF4 for compatibility)
// also substitutes YUM0-YUM9 into baseurl, mirrorlist and gpgkey.
// https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html#repo-variables
// https://dnf.readthedocs.io/en/latest/conf_ref.html#repo-variables
// https://man7.org/linux/man-pages/man5/yum.conf.5.html (Variables: $YUM0-$YUM9)
func dnfVariable(entry string) bool {
	key, _, _ := strings.Cut(entry, "=")
	if strings.HasPrefix(key, "DNF_VAR_") {
		return true
	}
	return len(key) == 4 && (strings.HasPrefix(key, "DNF") || strings.HasPrefix(key, "YUM")) && key[3] >= '0' && key[3] <= '9'
}

// Do not silently ignore repository overrides supplied by an operator.
// Do not include their values in diagnostics, service arguments or journals.
func checkDNFVariables() error {
	if slices.ContainsFunc(os.Environ(), dnfVariable) {
		return &diagnostic{key: "patch.dnfVariables", cause: ErrRefused}
	}
	return nil
}

// Apply the same filter in the caller and in the transient service.
// Preserve proxies, certificate paths and other non-DNF settings.
func dnfEnvironment(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), dnfVariable)
}

// ExecRunner runs commands with os/exec: an argument list, never a shell.
// env is added to the current environment.
type ExecRunner struct{}

type packageWrite struct{}

// Only ExecRunner launches systemd. Test runners receive the original argv.
func writeContext(ctx context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(ctx), packageWrite{}, true)
}

func (ExecRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	if ctx.Value(packageWrite{}) == true {
		w, ok := ctx.Value(writerKey{}).(writerInfo)
		if !ok {
			return nil, nil, -1, os.ErrInvalid
		}
		return runWriter(w, name, args, env, dir)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	if dnfCommand(name) {
		cmd.Env = dnfEnvironment(cmd.Env)
	}
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if name == "dpkg-deb" && len(args) > 0 && args[0] == "--fsys-tarfile" {
		// Drain the full uncompressed payload without buffering it in RAM.
		cmd.Stdout = io.Discard
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.Bytes(), stderr.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return stdout.Bytes(), stderr.Bytes(), -1, err
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}

// cmdError describes a failed command with the last lines of its stderr.
type cmdError struct {
	name   string
	code   int
	stderr string
}

func (c *cmdError) tail() string {
	msg := strings.TrimSpace(c.stderr)
	if lines := strings.Split(msg, "\n"); len(lines) > 5 {
		msg = strings.Join(lines[len(lines)-5:], "\n")
	}
	return msg
}
func (c *cmdError) Error() string {
	msg := c.tail()
	if msg == "" {
		return fmt.Sprintf("%s exited with code %d", c.name, c.code)
	}
	return fmt.Sprintf("%s exited with code %d: %s", c.name, c.code, msg)
}

// run executes a command; a non-zero exit becomes an error whose text
// includes stderr (so lock messages can be recognised), wrapped in
// ErrDBLocked when it reports a locked package database.
func run(ctx context.Context, r Runner, env []string, dir, name string, args ...string) ([]byte, error) {
	stdout, stderr, code, err := r.Run(ctx, name, args, env, dir)
	if err != nil {
		return stdout, fmt.Errorf("%s: %w", name, err)
	}
	if code != 0 {
		ce := &cmdError{name: name, code: code, stderr: string(stderr)}
		if code == 200 || isLockError(ce) {
			return stdout, fmt.Errorf("%w: %w", ErrDBLocked, ce)
		}
		return stdout, ce
	}
	return stdout, nil
}

func lines(b []byte) []string {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	return strings.Split(s, "\n")
}
