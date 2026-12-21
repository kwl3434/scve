package server_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/kwl3434/scve/internal/server"
	"github.com/kwl3434/scve/internal/store"
)

func TestValidUserName(t *testing.T) {
	for _, name := range []string{"admin", "김 관리자", "山田　太郎", "ㅁadmin", "jo@example.com"} {
		if !server.ValidUserName(name) {
			t.Errorf("%q refused", name)
		}
	}
	// The first name is what a terminal stored after switching a Korean IME.
	for _, name := range []string{"\xe3\x85admin", "�admin", "ad\bmin", "\x1b[Dadmin", "ad\nmin", "ad​min", "‮admin", "", " \t"} {
		if server.ValidUserName(name) {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestInitAdminReasons(t *testing.T) {
	dir, pw := t.TempDir(), secret(t)
	hasUsers := func(want bool) {
		t.Helper()
		if got, err := server.HasUsers(dir); err != nil || got != want {
			t.Fatalf("HasUsers = %v, %v; want %v", got, err, want)
		}
	}
	hasUsers(false)
	if err := server.InitAdmin(dir, "\xe3\x85admin", pw); !errors.Is(err, server.ErrUserName) {
		t.Errorf("broken name: %v", err)
	}
	if err := server.InitAdmin(dir, "admin", ""); !errors.Is(err, server.ErrEmptyPassword) {
		t.Errorf("empty password: %v", err)
	}
	hasUsers(false)
	if err := server.InitAdmin(dir, "admin", pw); err != nil {
		t.Fatal(err)
	}
	hasUsers(true)
	if err := server.InitAdmin(dir, "other", pw); !errors.Is(err, server.ErrAdminExists) {
		t.Errorf("second administrator: %v", err)
	}
}

func TestUserNameAPI(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := secret(t)
	for _, name := range []string{"ad\bmin", "�admin", "ad​min"} {
		admin.want("POST", "/users", map[string]any{"name": name, "password": pw, "role": "auditor"}, http.StatusBadRequest)
	}
	r := admin.want("POST", "/users", map[string]any{"name": "dave", "password": pw, "role": "auditor"}, http.StatusCreated)
	path := "/users/" + str(asMap(t, r.body), "id")
	admin.want("PATCH", path, map[string]any{"name": "da\bve"}, http.StatusBadRequest)
	e.login("dave", pw)
	admin.want("PATCH", path, map[string]any{"name": "김 대리"}, http.StatusOK)
	e.login("김 대리", pw)

	// An account an older version stored with a broken name stays manageable.
	db, err := store.Open(e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("UPDATE users SET name=? WHERE name=?", "\xe3\x85dave", "김 대리")
	if cerr := db.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	admin.want("PATCH", path, map[string]any{"disabled": true}, http.StatusOK)
	admin.want("PATCH", path, map[string]any{"name": "dave", "disabled": false}, http.StatusOK)
	e.login("dave", pw)
}
