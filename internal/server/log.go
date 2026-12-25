package server

import (
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

// Errors that nobody expected go to the log of the service, with the request
// and the place in the code: journalctl -u scve-server. The client only learns
// that something failed. Never log a request body, a token, a password or the
// URL of a webhook.

var errInternal = errors.New("transaction failed")

func logf(format string, args ...any) {
	// One error, one line: a name from outside cannot start another entry.
	log.Print("scve server: " + strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, fmt.Sprintf(format, args...)))
}

// about names the request without its query and body.
func (q *request) about() string {
	if q.Request == nil {
		return "background work"
	}
	return fmt.Sprintf("%s %q", q.Method, q.path)
}

// panicPlace lists the functions of scve that led to the current panic, the
// innermost first. Call it from a deferred function.
func panicPlace() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var out []string
	panicked := false
	for len(out) < 4 {
		f, more := frames.Next()
		name, ours := strings.CutPrefix(f.Function, "github.com/kwl3434/scve/internal/")
		switch {
		case f.Function == "runtime.gopanic":
			panicked = true
		case panicked && ours && name != "server.check":
			out = append(out, fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line))
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < ")
}
