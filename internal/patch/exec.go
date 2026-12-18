package patch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ExecRunner runs commands with os/exec: an argument list, never a shell.
// env is added to the current environment.
type ExecRunner struct{}

type packageWrite struct{}

// A foreground terminal sends SIGINT to the entire process group. Put
// package writers in a separate group as well as detaching cancellation.
func writeContext(ctx context.Context) context.Context {
	return context.WithValue(context.WithoutCancel(ctx), packageWrite{}, true)
}

func (ExecRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	var cmd *exec.Cmd
	if ctx.Value(packageWrite{}) == true {
		cmd = exec.Command(name, args...)
		isolateWriter(cmd)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	cmd.Env = append(os.Environ(), env...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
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

func (c *cmdError) Error() string {
	msg := strings.TrimSpace(c.stderr)
	if lines := strings.Split(msg, "\n"); len(lines) > 5 {
		msg = strings.Join(lines[len(lines)-5:], "\n")
	}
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
