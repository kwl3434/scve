package server_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/server"
)

func TestPasswordRules(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	long := secret(t)
	for i, tc := range []struct {
		password string
		ok       bool
	}{
		{"1", false}, {"elevenchars", false}, {"aaaaaaaaaaaaaaaa", false}, {"123412341234", false},
		{"daveDAVEdave", false}, {"dave-dave-1234", false}, {strings.Repeat("ab1!", 300), false},
		{"twelve chars", true}, {"비밀번호는열두글자이상이다", true}, {"correct horse battery", true}, {long, true},
	} {
		want := http.StatusBadRequest
		if tc.ok {
			want = http.StatusCreated
		}
		name := "dave" + strings.Repeat("x", i)
		if !tc.ok {
			name = "dave"
		}
		r := admin.want("POST", "/users", map[string]any{"name": name, "password": tc.password, "role": "auditor"}, want)
		if !tc.ok && str(asMap(t, r.body), "error") != "weak_password" {
			t.Errorf("%q: %s", tc.password, r.body)
		}
	}
	if err := server.InitAdmin(t.TempDir(), "admin", "short"); !errors.Is(err, server.ErrWeakPassword) {
		t.Errorf("first administrator: %v", err)
	}
}

func TestChangeOwnPassword(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	for _, role := range []string{"remediator", "auditor", "admin"} {
		old, next := admin.createUser(role+"-user", role), secret(t)
		me, other := e.login(role+"-user", old), e.login(role+"-user", old)
		change := func(current, new string) resp {
			return me.do("POST", "/me/password", map[string]any{"current": current, "new": new})
		}
		if r := change("wrong", next); r.status != 403 || str(asMap(t, r.body), "error") != "wrong_password" {
			t.Errorf("%s, wrong password: %d %s", role, r.status, r.body)
		}
		for _, weak := range []string{"", "short", old} {
			if r := change(old, weak); r.status != 400 || str(asMap(t, r.body), "error") != "weak_password" {
				t.Errorf("%s, new password %q: %d %s", role, weak, r.status, r.body)
			}
		}
		csrf := me.csrf
		me.csrf = ""
		if r := change(old, next); r.status != 403 {
			t.Errorf("%s, without the CSRF token: %d", role, r.status)
		}
		me.csrf = csrf
		r := me.want("POST", "/me/password", map[string]any{"current": old, "new": next}, 200)
		me.csrf = str(asMap(t, r.body), "csrf_token")
		if strings.Contains(string(r.body), "password") {
			t.Errorf("answer: %s", r.body)
		}
		if got := str(me.getMap("/me"), "name"); got != role+"-user" {
			t.Errorf("%s is signed out by the own change", role)
		}
		other.want("GET", "/me", nil, 401)
		e.anon().want("POST", "/session", map[string]any{"name": role + "-user", "password": old}, 401)
		e.login(role+"-user", next)
	}
}

// Somebody at an open screen must not try passwords without a limit, and an
// API token must not take the account over.
func TestChangePasswordIsLimited(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := admin.createUser("bob", "remediator")
	bob := e.login("bob", pw)
	for range 5 {
		bob.want("POST", "/me/password", map[string]any{"current": "wrong", "new": secret(t)}, 403)
	}
	bob.want("POST", "/me/password", map[string]any{"current": pw, "new": secret(t)}, 429)
	bob.want("GET", "/me", nil, 200)
	token := e.withToken(admin.apiToken("act"))
	if r := token.do("POST", "/me/password", map[string]any{"current": e.adminPass, "new": secret(t)}); r.status < 400 {
		t.Errorf("with an API token: %d", r.status)
	}
}

func TestResetPasswordWhileRunning(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	old, next := admin.createUser("bob", "admin"), secret(t)
	bob := e.login("bob", old)
	token := e.withToken(bob.apiToken("read"))
	token.want("GET", "/hosts", nil, 200)
	admin.want("PATCH", "/users/2", map[string]any{"disabled": true}, 200)
	if err := server.ResetPassword(e.dataDir, "nobody", next); !errors.Is(err, server.ErrNoUser) {
		t.Errorf("unknown user: %v", err)
	}
	if err := server.ResetPassword(e.dataDir, "admin", "short"); !errors.Is(err, server.ErrWeakPassword) {
		t.Errorf("weak password: %v", err)
	}
	if err := server.ResetPassword(e.dataDir, "bob", next); err != nil {
		t.Fatal(err)
	}
	e.login("bob", next)
	bob.want("GET", "/me", nil, 401)
	token.want("GET", "/hosts", nil, 401)
	admin.want("GET", "/me", nil, 200)

	// A sign-in that is open while its password is reset from outside.
	if err := server.ResetPassword(e.dataDir, "admin", next); err != nil {
		t.Fatal(err)
	}
	admin.want("GET", "/me", nil, 401)
	e.login("admin", next)
}
