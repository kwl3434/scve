package server_test

import (
	"bytes"
	"database/sql"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "modernc.org/sqlite"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	var logs syncBuffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	return &logs
}

// The reason of an unexpected error was lost: neither the answer nor the log
// had it.
func TestUnexpectedErrorsAreLogged(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	logs := captureLog(t)
	admin.want("GET", "/audit", nil, 200)
	admin.want("GET", "/hosts/999", nil, 404)
	e.anon().want("GET", "/audit", nil, 401)
	if s := logs.String(); s != "" {
		t.Errorf("expected answers are logged: %s", s)
	}

	db, err := sql.Open("sqlite", filepath.Join(e.dataDir, "scve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("ALTER TABLE audit_events RENAME TO broken"); err != nil {
		t.Fatal(err)
	}
	r := admin.want("GET", "/audit?actor=do-not-log-this", nil, 500)
	s := logs.String()
	for _, want := range []string{"scve server: ", `GET "audit"`, "no such table: audit_events", ".go:"} {
		if !strings.Contains(s, want) {
			t.Errorf("log %q does not contain %q", s, want)
		}
	}
	if strings.Contains(s, "do-not-log-this") || strings.Count(s, "\n") != 1 {
		t.Errorf("log %q: want one line without the query", s)
	}
	if strings.Contains(string(r.body), "audit_events") {
		t.Errorf("the answer tells internals: %s", r.body)
	}
}
