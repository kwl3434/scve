package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// signIn sends a sign-in from an address and returns the status and cookies.
func (e *env) signIn(addr, name, password string, cookies ...*http.Cookie) (int, []*http.Cookie) {
	e.t.Helper()
	b, _ := json.Marshal(map[string]string{"name": name, "password": password})
	r := httptest.NewRequest("POST", "https://scve.example.test/api/v1/session", strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = addr
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Result().Cookies()
}

func (e *env) wantSignIn(what, addr, name, password string, want int, cookies ...*http.Cookie) []*http.Cookie {
	e.t.Helper()
	got, set := e.signIn(addr, name, password, cookies...)
	if got != want {
		e.t.Errorf("%s: %d, want %d", what, got, want)
	}
	return set
}

func (e *env) wrong(n int, addr, name string, cookies ...*http.Cookie) {
	for range n {
		e.signIn(addr, name, "wrong", cookies...)
	}
}

func browserCookie(t *testing.T, set []*http.Cookie) *http.Cookie {
	t.Helper()
	for _, c := range set {
		if c.Name == "__Host-scve-browser" {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge < 86400 {
				t.Errorf("browser cookie %+v", c)
			}
			return c
		}
	}
	t.Fatal("no browser cookie")
	return nil
}

const (
	attacker = "10.0.0.66:4000"
	office   = "10.0.0.5:4000"
)

// Anyone who reaches the manager could keep the administrator out, and so
// away from the emergency stop, with five wrong passwords.
func TestNobodyLocksOutAnother(t *testing.T) {
	e := newEnv(t)
	e.wrong(5, attacker, "admin")
	e.wantSignIn("the attacker is stopped", attacker, "admin", e.adminPass, 429)
	e.wantSignIn("the administrator from another address", office, "admin", e.adminPass, 200)
	e.wantSignIn("still stopped", "10.0.0.66:9999", "admin", e.adminPass, 429)
	e.clock.Set(T0.Add(15*time.Minute + time.Second))
	e.wantSignIn("after 15 minutes", attacker, "admin", e.adminPass, 200)
}

// Behind a proxy all requests have the same address.
func TestKnownBrowserBehindProxy(t *testing.T) {
	e := newEnv(t)
	proxy := "10.0.0.1:5000"
	known := browserCookie(t, e.wantSignIn("first sign-in", proxy, "admin", e.adminPass, 200))
	e.wrong(40, proxy, "admin")
	e.wantSignIn("unknown browser", proxy, "admin", e.adminPass, 429)
	e.wantSignIn("known browser", proxy, "admin", e.adminPass, 200, known)
	// Known is not trusted: the password is needed, and the limit applies.
	e.wantSignIn("known browser, wrong password", proxy, "admin", "wrong", 401, known)
	e.wrong(4, proxy, "admin", known)
	e.wantSignIn("known browser after five mistakes", proxy, "admin", e.adminPass, 429, known)
	// These mistakes count for this browser alone.
	e.wantSignIn("from elsewhere", office, "admin", e.adminPass, 200)
}

func TestBrowserCookieIsWorthNothingElsewhere(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	bobPw := admin.createUser("bob", "remediator")
	bob := browserCookie(t, e.wantSignIn("bob", office, "bob", bobPw, 200))
	mine := browserCookie(t, e.wantSignIn("admin", office, "admin", e.adminPass, 200))
	e.wrong(5, attacker, "admin")
	e.wrong(5, attacker, "bob")

	with := func(v string) *http.Cookie { return &http.Cookie{Name: mine.Name, Value: v} }
	parts := strings.Split(mine.Value, ".")
	for what, c := range map[string]*http.Cookie{
		"of another user": bob,
		"empty":           with(""),
		"no parts":        with("x"),
		"only dots":       with(".."),
		"later expiry":    with("99999999999." + parts[1] + "." + parts[2]),
		"other random":    with(parts[0] + ".x." + parts[2]),
		"no MAC":          with(parts[0] + "." + parts[1] + "."),
	} {
		e.wantSignIn("cookie "+what, attacker, "admin", e.adminPass, 429, c)
	}
	e.wantSignIn("the right cookie", attacker, "admin", e.adminPass, 200, mine)
	e.wantSignIn("bob with his cookie", attacker, "bob", bobPw, 200, bob)

	// A new password ends it, in case the browser is in the wrong hands.
	var id any
	for _, u := range admin.getItems("/users") {
		if str(u, "name") == "bob" {
			id = u["id"]
		}
	}
	newPw := secret(t)
	admin.want("PATCH", "/users/"+str(map[string]any{"id": id}, "id"), map[string]any{"password": newPw}, 200, 204)
	e.wrong(5, attacker, "bob")
	e.wantSignIn("cookie from before the new password", attacker, "bob", newPw, 429, bob)

	e.clock.Set(T0.Add(181 * 24 * time.Hour))
	e.wrong(5, attacker, "admin")
	e.wantSignIn("expired cookie", attacker, "admin", e.adminPass, 429, mine)
}

func TestSignInLimitsAcrossAddresses(t *testing.T) {
	e := newEnv(t)
	known := browserCookie(t, e.wantSignIn("admin", office, "admin", e.adminPass, 200))
	// One host owns a whole IPv6 /64, and an IPv4 address in two notations.
	for i := range 5 {
		e.wrong(1, "[2001:db8::"+string(rune('1'+i))+"]:1", "admin")
	}
	e.wantSignIn("same /64", "[2001:db8::ffff]:1", "admin", e.adminPass, 429)
	e.wantSignIn("another /64", "[2001:db8:0:1::1]:1", "admin", e.adminPass, 200)
	e.wrong(5, "[::ffff:10.0.0.7]:1", "admin")
	e.wantSignIn("same IPv4 address", "10.0.0.7:1", "admin", e.adminPass, 429)

	// One address that tries many names.
	for i := range 30 {
		e.wrong(1, attacker, "user"+string(rune('A'+i)))
	}
	e.wantSignIn("many names", attacker, "admin", e.adminPass, 429)

	// Many addresses that try one name: 10 mistakes so far, 40 more.
	for i := range 8 {
		e.wrong(5, "10.1.0."+string(rune('1'+i))+":1", "admin")
	}
	e.wantSignIn("many addresses", "10.2.0.1:1", "admin", e.adminPass, 429)
	e.wantSignIn("known browser meanwhile", "10.2.0.1:1", "admin", e.adminPass, 200, known)
}
