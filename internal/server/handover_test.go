package server

import (
	"runtime"
	"testing"
	"time"
)

func TestSessionsPassToNewVersion(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	old := &Server{Config: Config{DataDir: t.TempDir()}, sessions: map[string]session{"h": {7, "c", until, "p"}}}
	f, err := old.SaveSessions()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := &Server{sessions: map[string]session{}}
	if err := s.LoadSessions(f); err != nil {
		t.Fatal(err)
	}
	if got := s.sessions["h"]; got != (session{7, "c", until, "p"}) {
		t.Fatal(got)
	}
}
