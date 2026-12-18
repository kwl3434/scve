package patch

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"slices"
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
		if len(ev.Params) > 0 {
			text += " " + strings.Join(ev.Params, ", ")
		}
		return text
	}
	args := make([]any, len(ev.Params))
	for i, p := range ev.Params {
		args[i] = p
	}
	return i18n.T(lang, ev.DetailKey, args...)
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
