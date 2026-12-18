package server_test

// Risk cases 8–13: enrollment token lifetime and storage, CSRF and cookies, login lockout
// without user enumeration, secrets kept out of logs/storage/API, request limits and strict
// JSON, security headers.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
)

func tryEnroll(e *env, token string) (agent.Config, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return agent.Enroll(ctx, e.agentClient(), e.ts.URL, token, "")
}

// scanDataDir fails if any file in the data dir (outside vulndb/) contains one of the secrets.
// Call after env.close so SQLite has written everything.
func scanDataDir(t *testing.T, dir string, secrets map[string]string) {
	t.Helper()
	files := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "vulndb" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		for what, s := range secrets {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s stored in clear in %s", what, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("data dir is empty; the SQLite store should live there")
	}
}

// Case 8: enrollment tokens are one-time, expire after 24 h, can be revoked, and are stored hashed.
func TestEnrollmentTokens(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	_, e1 := admin.createToken(map[string]any{"kind": "enroll"})
	_, e2 := admin.createToken(map[string]any{"kind": "enroll"})
	_, e4 := admin.createToken(map[string]any{"kind": "enroll"})
	e3id, e3 := admin.createToken(map[string]any{"kind": "enroll"})

	e.clock.Set(T0.Add(time.Hour))
	cfg, err := tryEnroll(e, e1)
	if err != nil {
		t.Fatalf("first enroll with E1: %v", err)
	}
	hostsBefore := len(admin.hosts())
	if _, err := tryEnroll(e, e1); err == nil {
		t.Error("E1 reused: want an error (one-time token)")
	}
	if n := len(admin.hosts()); n != hostsBefore {
		t.Errorf("hosts %d -> %d after a reused token", hostsBefore, n)
	}

	// Revoked before use.
	admin.want("DELETE", "/tokens/"+e3id, nil, http.StatusOK, http.StatusNoContent)
	if _, err := tryEnroll(e, e3); err == nil {
		t.Error("revoked E3: want an error")
	}

	// Still valid just before 24 h, expired just after.
	e.clock.Set(T0.Add(24*time.Hour - time.Second))
	if _, err := tryEnroll(e, e4); err != nil {
		t.Errorf("E4 at 24h-1s: %v", err)
	}
	e.clock.Set(T0.Add(24*time.Hour + time.Second))
	if _, err := tryEnroll(e, e2); err == nil {
		t.Error("E2 at 24h+1s: want an error (expired)")
	}

	// The returned agent token works for inventories.
	e.sendInventory(cfg, debian12, mH1, nH1)

	// Raw-HTTP check: the enroll endpoint answers 401 to a used token.
	r := e.anon().do("POST", "/agent/enroll", map[string]any{"token": e1})
	if r.status != http.StatusUnauthorized && r.status != http.StatusBadRequest {
		t.Errorf("POST /agent/enroll with a used token = %s, want 401 (or 400 if the body shape differs)", r)
	}

	e.close()
	scanDataDir(t, e.dataDir, map[string]string{"enrollment token E1": e1, "enrollment token E2": e2,
		"enrollment token E4": e4, "agent token": cfg.Token, "admin password": e.adminPass})
}

// Case 9: cookie writes need the CSRF token; Bearer requests do not; cookie attributes.
func TestCSRFAndCookies(t *testing.T) {
	e := newEnv(t)
	cfg := e.enroll(e.admin(), "")
	e.sendInventory(cfg, debian12, mH1, nH1)

	c := e.anon()
	r := c.do("POST", "/session", map[string]any{"name": "admin", "password": e.adminPass})
	if r.status != http.StatusOK {
		t.Fatalf("login: %s", r)
	}
	if len(r.cookies) == 0 {
		t.Fatal("login set no cookie")
	}
	httpOnly := false
	for _, ck := range r.cookies {
		if !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
			t.Errorf("cookie %s: Secure=%v SameSite=%v, want Secure and SameSite=Strict", ck.Name, ck.Secure, ck.SameSite)
		}
		httpOnly = httpOnly || ck.HttpOnly
	}
	if !httpOnly {
		t.Error("no HttpOnly session cookie")
	}
	csrf := str(asMap(t, r.body), "csrf_token")
	if csrf == "" {
		csrf = str(c.getMap("/me"), "csrf_token")
	}
	admin := e.admin()
	h1 := admin.hostIDByMachine(mH1)

	exc := map[string]any{"cve_id": "CVE-2026-90002", "host_id": jsonID(h1), "reason": "x", "until": T0.Add(day).Format(time.RFC3339)}
	for _, token := range []string{"", "wrong-" + csrf} {
		c.csrf = token
		for _, w := range []struct {
			method, path string
			body         any
		}{
			{"POST", "/exceptions", exc},
			{"PATCH", "/hosts/" + h1, map[string]any{"group": "csrf"}},
			{"DELETE", "/session", nil},
		} {
			if rr := c.do(w.method, w.path, w.body); rr.status != http.StatusForbidden {
				t.Errorf("cookie %s %s with CSRF %q = %s, want 403", w.method, w.path, token, rr)
			}
		}
	}
	c.csrf = ""
	c.want("GET", "/me", nil, http.StatusOK) // still logged in
	if n := len(admin.getItems("/exceptions")); n != 0 {
		t.Errorf("exceptions = %d, want 0", n)
	}
	if g := str(admin.getMap("/hosts/"+h1), "group"); g == "csrf" {
		t.Error("host changed without CSRF token")
	}

	// Bearer tokens are not sent automatically by browsers: no CSRF token needed.
	act := e.withToken(admin.apiToken("act"))
	act.want("POST", "/exceptions", exc, http.StatusCreated)

	// Logout with the token works and ends the session.
	c.csrf = csrf
	c.want("DELETE", "/session", nil, http.StatusOK, http.StatusNoContent)
	c.csrf = ""
	if rr := c.do("GET", "/me", nil); rr.status != http.StatusUnauthorized {
		t.Errorf("GET /me after logout = %s, want 401", rr)
	}
	if rr := e.anon().do("GET", "/findings", nil); rr.status != http.StatusUnauthorized {
		t.Errorf("anonymous GET /findings = %s, want 401", rr)
	}
}

// Case 10: lockout after repeated failures, same answers for existing and unknown users.
// Assumes the lockout starts within 10 failures and lasts at most 1 hour (spec leaves both open).
// Each user runs on its own server so a per-address limit counts the same for both.
func TestLoginLockoutNoEnumeration(t *testing.T) {
	const attempts = 10
	ea, eb := newEnv(t), newEnv(t)
	alicePw := ea.admin().createUser("alice", "remediator")
	eb.admin().createUser("alice", "remediator") // same users on both servers

	login := func(e *env, name, pw string) resp {
		return e.anon().do("POST", "/session", map[string]any{"name": name, "password": pw})
	}
	// Both servers see the same number of requests from this address before the comparison.
	if r := login(ea, "alice", alicePw); r.status != http.StatusOK {
		t.Fatalf("alice login before failures: %s", r)
	}
	eb.admin()
	for i := 0; i < attempts; i++ {
		ra := login(ea, "alice", secret(t))
		rb := login(eb, "nobody-x", secret(t))
		if ra.status == http.StatusOK || ra.status != rb.status || !bytes.Equal(ra.body, rb.body) {
			t.Errorf("attempt %d: existing user %s, unknown user %s; want the same failure", i+1, ra, rb)
		}
	}
	// Locked: the right password fails too, and looks like the unknown user's answer.
	ra := login(ea, "alice", alicePw)
	rb := login(eb, "nobody-x", secret(t))
	if ra.status == http.StatusOK || len(ra.cookies) != 0 {
		t.Errorf("locked alice with the right password = %s (cookies %d), want failure without cookie", ra, len(ra.cookies))
	}
	if ra.status != rb.status || !bytes.Equal(ra.body, rb.body) {
		t.Errorf("locked user %s vs unknown user %s; want the same answer", ra, rb)
	}
	// After the lockout time the right password works again.
	ea.clock.Set(T0.Add(time.Hour + time.Second))
	if r := login(ea, "alice", alicePw); r.status != http.StatusOK {
		t.Errorf("alice after lockout = %s, want 200", r)
	}
}

// Case 11: passwords and tokens never appear in logs, the audit log, token lists or storage.
func TestSecretsNotLeaked(t *testing.T) {
	var logs bytes.Buffer
	oldW, oldS := log.Writer(), slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer func() { log.SetOutput(oldW); slog.SetDefault(oldS) }()

	e := newEnv(t)
	admin := e.admin()
	userPw := admin.createUser("carol", "remediator")
	wrongPw := secret(t)
	e.anon().do("POST", "/session", map[string]any{"name": "carol", "password": wrongPw})
	e.login("carol", userPw)
	apiID, apiTok := admin.createToken(map[string]any{"kind": "api", "scope": "read"})
	_, enrollTok := admin.createToken(map[string]any{"kind": "enroll"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cfg, err := agent.Enroll(ctx, e.agentClient(), e.ts.URL, enrollTok, "")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	e.sendInventory(cfg, debian12, mH1, nH1)
	e.withToken(apiTok).want("GET", "/findings", nil, http.StatusOK)
	e.withToken("scve-invalid-"+secret(t)).do("GET", "/findings", nil)

	secrets := map[string]string{"admin password": e.adminPass, "user password": userPw, "wrong password": wrongPw,
		"api token": apiTok, "enrollment token": enrollTok, "agent token": cfg.Token}
	for _, p := range []string{"/audit", "/tokens", "/users", "/settings"} {
		body := admin.want("GET", p, nil, http.StatusOK).body
		for what, s := range secrets {
			if strings.Contains(string(body), s) {
				t.Errorf("GET %s shows the %s", p, what)
			}
		}
	}
	listed := false
	for _, tk := range admin.getItems("/tokens") {
		listed = listed || str(tk, "id") == apiID
	}
	if !listed {
		t.Errorf("GET /tokens does not list token %s", apiID)
	}
	if len(admin.getItems("/audit")) == 0 {
		t.Error("audit log is empty after writes")
	}
	e.close()
	for what, s := range secrets {
		if strings.Contains(logs.String(), s) {
			t.Errorf("log contains the %s", what)
		}
	}
	scanDataDir(t, e.dataDir, secrets)
}

// Case 12: inventory size limit applies to the gzip-decoded body (32 MiB); strict JSON decoding.
func TestRequestLimitsAndStrictJSON(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "")
	e.sendInventory(cfg, debian12, mH1, nH1)
	h1 := admin.hostIDByMachine(mH1)
	ag := e.withToken(cfg.Token)

	// A valid inventory padded with 33 MiB of JSON whitespace: about 33 KiB compressed.
	e.clock.Set(T0.Add(time.Hour))
	b := mustJSON(t, payloadMap(t, debian12, mH1, nH1))
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write([]byte("{"))
	pad := bytes.Repeat([]byte(" "), 1<<20)
	for i := 0; i < 33; i++ {
		zw.Write(pad)
	}
	zw.Write(b[1:])
	zw.Close()
	if buf.Len() > 1<<20 {
		t.Fatalf("compressed body is %d bytes; the test expects a small body", buf.Len())
	}
	r := ag.doRaw("POST", "/api/v1/agent/inventory", buf.Bytes(), http.Header{"Content-Encoding": {"gzip"}})
	if r.status != http.StatusRequestEntityTooLarge && r.status != http.StatusBadRequest {
		t.Errorf("33 MiB decoded inventory = %s, want 413 (or 400)", r)
	}
	if ls := tm(t, admin.getMap("/hosts/"+h1), "last_seen"); !ls.Equal(T0) {
		t.Errorf("H1 last_seen = %v after a rejected inventory, want %v", ls, T0)
	}

	// Unknown fields are rejected.
	m := payloadMap(t, debian12, mH1, nH1)
	m["unexpected_field"] = true
	if r := ag.rawInventory(m); r.status != http.StatusBadRequest {
		t.Errorf("inventory with an unknown field = %s, want 400", r)
	}
	m = payloadMap(t, debian12, mH1, nH1)
	m["schema"] = "scve.inventory/v99"
	if r := ag.rawInventory(m); r.status != http.StatusBadRequest {
		t.Errorf("inventory with schema v99 = %s, want 400", r)
	}
	if r := ag.doRaw("POST", "/api/v1/agent/inventory", gz(t, []byte("{not json")), http.Header{"Content-Encoding": {"gzip"}}); r.status != http.StatusBadRequest {
		t.Errorf("broken JSON = %s, want 400", r)
	}
	exc := map[string]any{"cve_id": "CVE-2026-90002", "host_id": jsonID(h1), "reason": "x",
		"until": T0.Add(day).Format(time.RFC3339), "bogus": 1}
	if r := admin.do("POST", "/exceptions", exc); r.status != http.StatusBadRequest {
		t.Errorf("POST /exceptions with an unknown field = %s, want 400", r)
	}
	if r := e.anon().do("POST", "/session", map[string]any{"name": "admin", "password": e.adminPass, "remember": true}); r.status != http.StatusBadRequest {
		t.Errorf("POST /session with an unknown field = %s, want 400", r)
	}
	// SQL-looking input is data, not SQL.
	if r := admin.do("GET", "/findings?cve="+url.QueryEscape("x' OR '1'='1"), nil); r.status == http.StatusOK && len(items(t, r.body)) != 0 {
		t.Errorf("injected cve filter returned findings: %s", r)
	}
	if n := len(admin.findings("status=open")); n != 10 {
		t.Errorf("open findings = %d, want 10 (nothing changed)", n)
	}
}

// Case 13: security headers on API and manager responses.
func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	for _, r := range []resp{admin.do("GET", "/me", nil), e.anon().doRaw("GET", "/", nil, nil), e.anon().do("GET", "/findings", nil)} {
		csp := r.header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("CSP %q lacks frame-ancestors 'none'", csp)
		}
		script := directive(csp, "script-src")
		if script == "" {
			script = directive(csp, "default-src")
		}
		if script == "" || strings.Contains(script, "'unsafe-inline'") || strings.Contains(script, "'unsafe-eval'") || strings.Contains(script, "*") {
			t.Errorf("CSP script policy %q is not strict", script)
		}
		if got := r.header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
		if got := r.header.Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=") {
			t.Errorf("Strict-Transport-Security = %q", got)
		}
	}
	// The manager is served and has no inline script.
	r := e.anon().doRaw("GET", "/", nil, nil)
	if r.status != http.StatusOK || !strings.Contains(strings.ToLower(string(r.body)), "<html") {
		t.Errorf("GET / = %s, want the manager's index.html", r)
	}
}

func directive(csp, name string) string {
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		if d == name || strings.HasPrefix(d, name+" ") {
			return d
		}
	}
	return ""
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
