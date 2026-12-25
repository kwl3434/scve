package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/server"
)

// phone is the authenticator app of a user.
type phone struct {
	e      *env
	secret string
}

// code waits for the next code, because each one works only once.
func (p phone) code() string {
	p.e.clock.Set(p.e.clock.Now().Add(30 * time.Second))
	return auth.TOTPCode(p.secret, p.e.clock.Now().Unix()/30)
}

func (c *apiClient) enableTwoFactor(password string) (phone, []string) {
	c.e.t.Helper()
	p := phone{c.e, str(asMap(c.e.t, c.want("POST", "/me/two-factor", map[string]any{"current": password}, 200).body), "secret")}
	var out struct {
		Codes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(c.want("PUT", "/me/two-factor", map[string]any{"code": p.code()}, 200).body, &out); err != nil {
		c.e.t.Fatal(err)
	}
	return p, out.Codes
}

func (e *env) wantCode(what, name, password, code string, status int, reason string) {
	e.t.Helper()
	r := e.anon().do("POST", "/session", map[string]any{"name": name, "password": password, "code": code})
	if r.status != status || reason != "" && str(asMap(e.t, r.body), "error") != reason {
		e.t.Errorf("%s: %d %s, want %d %s", what, r.status, r.body, status, reason)
	}
}

func TestTwoFactorSignIn(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	for _, role := range []string{"remediator", "auditor", "admin"} {
		name, pw := role+"-user", admin.createUser(role+"-user", role)
		me, other := e.login(name, pw), e.login(name, pw)
		if me.getMap("/me")["two_factor"] != false {
			t.Errorf("%s: on from the start", role)
		}
		p, recovery := me.enableTwoFactor(pw)
		if me.getMap("/me")["two_factor"] != true {
			t.Errorf("%s: not on", role)
		}
		other.want("GET", "/me", nil, 401) // signed in without a second step

		e.wantCode("no code", name, pw, "", 401, "code_required")
		e.wantCode("wrong password", name, "wrong", p.code(), 401, "Unauthorized")
		e.wantCode("wrong code", name, pw, "000000", 401, "wrong_code")
		code := p.code()
		e.wantCode("code", name, pw, code[:3]+" "+code[3:], 200, "")
		e.wantCode("same code again", name, pw, code, 401, "wrong_code")

		if len(recovery) != 10 {
			t.Fatalf("recovery codes: %v", recovery)
		}
		e.wantCode("recovery code", name, pw, " "+strings.ToUpper(strings.ReplaceAll(recovery[3], "-", " ")), 200, "")
		e.wantCode("recovery code again", name, pw, recovery[3], 401, "wrong_code")
		e.wantCode("misread recovery code", name, pw, strings.NewReplacer("o", "0", "l", "1").Replace(recovery[4]), 200, "")
		e.clock.Set(e.clock.Now().Add(16 * time.Minute)) // the mistakes above
	}
}

func TestTwoFactorSetup(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := admin.createUser("bob", "remediator")
	bob := e.login("bob", pw)
	if r := bob.do("POST", "/me/two-factor", map[string]any{"current": "wrong"}); r.status != 403 || str(asMap(t, r.body), "error") != "wrong_password" {
		t.Errorf("wrong password: %d %s", r.status, r.body)
	}
	bob.want("PUT", "/me/two-factor", map[string]any{"code": "000000"}, 409) // not started
	first := asMap(t, bob.want("POST", "/me/two-factor", map[string]any{"current": pw}, 200).body)
	var start struct {
		Secret, URI string
		QR          []string
	}
	if err := json.Unmarshal(bob.want("POST", "/me/two-factor", map[string]any{"current": pw}, 200).body, &start); err != nil {
		t.Fatal(err)
	}
	if start.Secret == str(first, "secret") || len(start.Secret) != 32 {
		t.Errorf("secret %q", start.Secret)
	}
	uri, err := url.Parse(start.URI)
	if err != nil || uri.Scheme != "otpauth" || uri.Host != "totp" || !strings.HasSuffix(uri.Path, ":bob") || uri.Query().Get("secret") != start.Secret {
		t.Errorf("uri %q: %v", start.URI, err)
	}
	if n := len(start.QR); n < 21 {
		t.Errorf("picture with %d lines", n)
	}
	for _, line := range start.QR {
		if len(line) != len(start.QR) || strings.Trim(line, "01") != "" {
			t.Errorf("picture line %q", line)
		}
	}
	// Until the first code from the app, nothing changes.
	step := e.clock.Now().Unix() / 30
	if r := bob.do("PUT", "/me/two-factor", map[string]any{"code": auth.TOTPCode(str(first, "secret"), step)}); r.status != 400 || str(asMap(t, r.body), "error") != "wrong_code" {
		t.Errorf("code of the replaced secret: %d %s", r.status, r.body)
	}
	e.login("bob", pw)
	bob.want("PUT", "/me/two-factor", map[string]any{"code": auth.TOTPCode(start.Secret, step)}, 200)
	e.wantCode("after the setup", "bob", pw, "", 401, "code_required")
	bob.want("POST", "/me/two-factor", map[string]any{"current": pw}, 409) // already on
	bob.want("PUT", "/me/two-factor", map[string]any{"code": auth.TOTPCode(start.Secret, step+1)}, 409)

	// The secret and the codes stay in the manager.
	for _, path := range []string{"/me", "/users", "/audit"} {
		if r := admin.do("GET", path, nil); bytes.Contains(r.body, []byte(start.Secret)) || bytes.Contains(r.body, []byte("totp")) {
			t.Errorf("%s: %s", path, r.body)
		}
	}
	token := e.withToken(admin.apiToken("act"))
	if r := token.do("POST", "/me/two-factor", map[string]any{"current": e.adminPass}); r.status < 400 {
		t.Errorf("with an API token: %d", r.status)
	}
}

func TestTwoFactorOff(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := admin.createUser("bob", "auditor")
	bob := e.login("bob", pw)
	p, recovery := bob.enableTwoFactor(pw)
	off := func(password, code string, status int, reason string) {
		t.Helper()
		r := bob.do("POST", "/me/two-factor/off", map[string]any{"current": password, "code": code})
		if r.status != status || reason != "" && str(asMap(t, r.body), "error") != reason {
			t.Errorf("off: %d %s, want %d %s", r.status, r.body, status, reason)
		}
	}
	off("wrong", p.code(), 403, "wrong_password")
	off(pw, "", 403, "code_required")
	off(pw, "000000", 403, "wrong_code")
	bob.want("GET", "/me", nil, 200)

	// A new password keeps the second step.
	next := secret(t)
	r := bob.want("POST", "/me/password", map[string]any{"current": pw, "new": next}, 200)
	bob.csrf = str(asMap(t, r.body), "csrf_token")
	e.wantCode("after a new password", "bob", next, "", 401, "code_required")

	off(next, p.code(), 204, "")
	bob.want("GET", "/me", nil, 200)
	e.login("bob", next)
	off(next, p.code(), 409, "")

	// The old recovery codes are gone, and a new setup makes others.
	_, again := bob.enableTwoFactor(next)
	e.wantCode("recovery code of the first setup", "bob", next, recovery[0], 401, "wrong_code")
	e.wantCode("recovery code", "bob", next, again[0], 200, "")
}

// A lost phone: another administrator, or the administrator of the host.
func TestTwoFactorLostPhone(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := admin.createUser("bob", "admin")
	bob := e.login("bob", pw)
	bob.enableTwoFactor(pw)
	admin.want("PATCH", "/users/2", map[string]any{"two_factor": true}, 400)
	bob.want("PATCH", "/users/2", map[string]any{"two_factor": false}, 403) // needs the own code
	admin.want("PATCH", "/users/2", map[string]any{"language": "ko"}, 200)
	e.wantCode("after another change", "bob", pw, "", 401, "code_required")
	remediator := e.login("eve", admin.createUser("eve", "remediator"))
	remediator.want("PATCH", "/users/2", map[string]any{"two_factor": false}, 403)
	listed := func() any {
		var users []map[string]any
		if err := json.Unmarshal(admin.want("GET", "/users", nil, 200).body, &users); err != nil {
			t.Fatal(err)
		}
		return users[1]["two_factor"]
	}
	if listed() != true {
		t.Error("the list does not show the second step")
	}
	admin.want("PATCH", "/users/2", map[string]any{"two_factor": false}, 200)
	if listed() != false {
		t.Error("still listed as on")
	}
	bob.want("GET", "/me", nil, 401)
	bob = e.login("bob", pw)

	bob.enableTwoFactor(pw)
	next := secret(t)
	if err := server.ResetPassword(e.dataDir, "bob", next); err != nil {
		t.Fatal(err)
	}
	e.login("bob", next)
}

// Somebody who knows the password must not try codes without a limit, also not
// from many addresses. The browser of the user goes on.
func TestTwoFactorIsLimited(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	pw := admin.createUser("bob", "remediator")
	p, _ := e.login("bob", pw).enableTwoFactor(pw)
	try := func(addr, code string, cookies ...*http.Cookie) (int, []*http.Cookie) {
		b, _ := json.Marshal(map[string]string{"name": "bob", "password": pw, "code": code})
		r := httptest.NewRequest("POST", "https://scve.example.test/api/v1/session", bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = addr
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Result().Cookies()
	}
	status, set := try("192.0.2.1:1", p.code())
	if status != 200 {
		t.Fatalf("sign-in: %d", status)
	}
	known := browserCookie(t, set)
	for i := range 10 {
		if status, _ := try(fmt.Sprintf("198.51.100.%d:1", i), "000000"); status != 401 {
			t.Errorf("wrong code %d: %d", i, status)
		}
	}
	if status, _ := try("203.0.113.9:1", p.code()); status != 429 {
		t.Errorf("another address after 10 wrong codes: %d", status)
	}
	if status, _ := try("203.0.113.9:1", p.code(), known); status != 200 {
		t.Errorf("the browser of the user: %d", status)
	}
	for range 5 {
		try("203.0.113.9:1", "000000", known)
	}
	if status, _ := try("203.0.113.9:1", p.code(), known); status != 429 {
		t.Errorf("the same browser after 5 wrong codes: %d", status)
	}
	e.clock.Set(e.clock.Now().Add(16 * time.Minute))
	if status, _ := try("203.0.113.9:1", p.code()); status != 200 {
		t.Errorf("after the waiting time: %d", status)
	}
}
