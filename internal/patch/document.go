package patch

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kwl3434/scve/internal/i18n"
)

// One document per command. The final result supersedes the preview.
type Document struct{ Value any }

func (d *Document) Write(w io.Writer, code int) error {
	value := d.Value
	if value == nil {
		value = map[string]int{"exit_code": code}
	}
	return json.NewEncoder(w).Encode(value)
}

func (ev Event) Text(lang string) string {
	if ev.DetailKey == "" {
		return ev.Detail
	}
	if strings.HasPrefix(ev.DetailKey, "patch.reason.") || ev.DetailKey == "patch.event.restore" || ev.DetailKey == "patch.event.verify" {
		text := i18n.T(lang, ev.DetailKey)
		if ev.CauseKey == ev.DetailKey {
			return text
		}
		if ev.CauseKey != "" {
			return text + " " + formatDetail(lang, ev.CauseKey, ev.Params)
		}
		if len(ev.Params) > 0 {
			text += " " + strings.Join(ev.Params, ", ")
		}
		return text
	}
	return formatDetail(lang, ev.DetailKey, ev.Params)
}

func formatDetail(lang, key string, params []string) string {
	if key == "patch.commandExit" && len(params) == 3 {
		return strings.TrimSpace(i18n.T(lang, key, params[0], params[1]) + " " + params[2])
	}
	args := make([]any, len(params))
	for i, p := range params {
		args[i] = p
	}
	return i18n.T(lang, key, args...)
}

// Package-manager diagnostics can echo a repository URL or option.
var diagnosticURL = regexp.MustCompile(`[[:alpha:]][[:alnum:]+.-]*://[^\s"'<>]+`)
var diagnosticSecret = regexp.MustCompile(`(?i)\b(password|passwd|token|api[-_]?key|authorization|bearer)(?:\s*[:=]\s*|\s+)(?:bearer\s+)?[^\s,;]+`)

func PublicDiagnostic(s string) string {
	s = diagnosticURL.ReplaceAllStringFunc(s, PublicURL)
	return diagnosticSecret.ReplaceAllString(s, "$1 [redacted]")
}

func (e *Engine) message(tx *Tx, step, status, key string, params ...string) {
	for i, p := range params {
		params[i] = PublicDiagnostic(p)
	}
	ev := Event{Time: e.now().UTC(), Step: step, Status: status, DetailKey: key, Params: params}
	ev.Detail = ev.Text("en")
	tx.Events = append(tx.Events, ev)
}

func PublicURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return "-"
	}
	u.User = nil
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.ForceQuery = false
	return u.String()
}

// Presentation copy only. Command arguments and repository credentials
// are never needed in a CLI report.
func (tx Tx) Report(lang string) Tx {
	tx.Events = slices.Clone(tx.Events)
	for i, ev := range tx.Events {
		tx.Events[i].Detail = ev.Text(lang)
	}
	tx.Request.Checks = slices.Clone(tx.Request.Checks)
	for i, c := range tx.Request.Checks {
		tx.Request.Checks[i].Argv = nil
		tx.Request.Checks[i].URL = PublicURL(c.URL)
	}
	tx.Request.Sources.Repos = slices.Clone(tx.Request.Sources.Repos)
	for i, r := range tx.Request.Sources.Repos {
		tx.Request.Sources.Repos[i].URL = PublicURL(r.URL)
	}
	return tx
}

type diagnostic struct {
	key    string
	params []string
	cause  error
}

func detailError(key string, params ...string) *diagnostic {
	return &diagnostic{key: key, params: params}
}
func (d *diagnostic) Error() string { return formatDetail("en", d.key, d.params) }
func (d *diagnostic) Unwrap() error { return d.cause }

func errorDetail(err error) (string, []string) {
	var d *diagnostic
	var ce *cmdError
	switch {
	case errors.As(err, &d):
		return d.key, slices.Clone(d.params)
	case errors.Is(err, ErrBusy):
		return ReasonTxRunning, nil
	case errors.Is(err, ErrUnsafeConfig):
		return "patch.configUnsafe", []string{LocalConfigPath}
	case errors.As(err, &ce):
		return "patch.commandExit", []string{ce.name, strconv.Itoa(ce.code), ce.tail()}
	case errors.Is(err, ErrDBLocked):
		return ReasonDBLocked, nil
	}
	return "", []string{err.Error()}
}

// ErrorText localizes scve diagnostics. External diagnostics are data.
func ErrorText(lang string, err error) string {
	if err == nil {
		return ""
	}
	key, p := errorDetail(err)
	if key == "" {
		return PublicDiagnostic(p[0])
	}
	return PublicDiagnostic(formatDetail(lang, key, p))
}

func (e *Engine) errorEvent(tx *Tx, step, key string, err error) {
	cause, params := errorDetail(err)
	e.message(tx, step, "failed", key, params...)
	ev := &tx.Events[len(tx.Events)-1]
	ev.CauseKey = cause
	ev.Detail = ev.Text("en")
}
