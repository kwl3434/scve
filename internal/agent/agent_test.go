package agent_test

// Agent tests: inventory payload shape and size, gzip transport, retry with backoff,
// TLS fingerprint pinning with a generated test certificate, and enrollment against the
// real server. Wire details are listed in internal/server/testdata/api-contract.md.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/server"
)

var hostsDir = filepath.Join("..", "..", "testdata", "hosts")

const machineID = "5f3c1e7a9b2d4f6081a3c5e7f9b1d3e5"

// ---------------------------------------------------------------- helpers

func copyHost(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join(hostsDir, name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "etc", "machine-id"), []byte(machineID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

func toMap(t *testing.T, p agent.Payload) (map[string]any, []byte) {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m, b
}

func list(t *testing.T, m map[string]any, key string) []map[string]any {
	t.Helper()
	arr, ok := m[key].([]any)
	if !ok {
		t.Fatalf("payload %q is %T, want a list", key, m[key])
	}
	out := make([]map[string]any, len(arr))
	for i, x := range arr {
		out[i], ok = x.(map[string]any)
		if !ok {
			t.Fatalf("%s[%d] is %T", key, i, x)
		}
	}
	return out
}

func s(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func versions(m map[string]any) string {
	arr, _ := m["versions"].([]any)
	var out []string
	for _, v := range arr {
		out = append(out, fmt.Sprint(v))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// offerKeys returns "location|name|versions|source" for each offer; source is "" when equal to name.
func offerKeys(t *testing.T, m map[string]any) []string {
	t.Helper()
	repos := list(t, m, "repos")
	var out []string
	for _, o := range list(t, m, "offers") {
		idx, ok := o["repo"].(float64)
		if !ok || int(idx) < 0 || int(idx) >= len(repos) || idx != float64(int(idx)) {
			t.Fatalf("offer %v: repo is not an index into repos (%d)", o, len(repos))
		}
		src := s(o, "source")
		if src == s(o, "name") {
			src = ""
		}
		out = append(out, strings.Join([]string{s(repos[int(idx)], "location"), s(o, "name"), versions(o), src}, "|"))
	}
	sort.Strings(out)
	return out
}

func debianPayload(t *testing.T) agent.Payload {
	t.Helper()
	p, err := agent.Inventory(agent.Collector{Root: copyHost(t, "debian12")})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// testCert makes a self-signed certificate for 127.0.0.1 and returns it with its SHA-256 fingerprint.
func testCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "scve test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

func tlsServer(t *testing.T, h http.Handler) (*httptest.Server, string) {
	t.Helper()
	cert, fp := testCert(t)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, fp
}

type received struct {
	method, path, auth, encoding string
	body                         []byte // gunzipped
	err                          error
}

// inventorySink records inventory requests; status(n) chooses the answer to the n-th call (1-based).
type inventorySink struct {
	mu     sync.Mutex
	calls  []received
	status func(n int) int
}

func (k *inventorySink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := received{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), encoding: r.Header.Get("Content-Encoding")}
	zr, err := gzip.NewReader(r.Body)
	if err == nil {
		rec.body, err = io.ReadAll(zr)
	}
	rec.err = err
	k.mu.Lock()
	k.calls = append(k.calls, rec)
	n := len(k.calls)
	k.mu.Unlock()
	code := http.StatusOK
	if k.status != nil {
		code = k.status(n)
	}
	w.WriteHeader(code)
}

func (k *inventorySink) got() []received {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]received(nil), k.calls...)
}

func randomToken(t *testing.T) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- inventory payload

func TestInventoryDebian12(t *testing.T) {
	m, _ := toMap(t, debianPayload(t))
	if s(m, "schema") != "scve.inventory/v1" {
		t.Errorf("schema = %q", s(m, "schema"))
	}
	host, ok := m["host"].(map[string]any)
	if !ok {
		t.Fatalf("host = %T", m["host"])
	}
	if s(host, "machine_id") != machineID {
		t.Errorf("machine_id = %q, want %q from Root/etc/machine-id", s(host, "machine_id"), machineID)
	}
	if _, ok := host["hostname"].(string); !ok {
		t.Errorf("host.hostname missing: %v", host)
	}
	hb, _ := json.Marshal(host)
	for _, want := range []string{`"debian"`, `"12"`, "bookworm"} {
		if !strings.Contains(string(hb), want) {
			t.Errorf("host %s lacks the os field %s", hb, want)
		}
	}

	var names []string
	for _, p := range list(t, m, "packages") {
		names = append(names, s(p, "name"))
		if s(p, "name") == "libc6" {
			if s(p, "version") != "2.36-9+deb12u7" || s(p, "source") != "glibc" || s(p, "source_version") != "2.36-9+deb12u7" ||
				s(p, "arch") != "amd64" || s(p, "manager") != "dpkg" {
				t.Errorf("libc6 = %v", p)
			}
		}
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "bash,curl,libc-bin,libc6,libcurl4,libfoo1,libssl3,openssl,tar,zlib1g" {
		t.Errorf("packages = %s", got)
	}

	repos := list(t, m, "repos")
	locs := map[string]string{}
	for _, r := range repos {
		locs[s(r, "location")] = s(r, "url")
		if s(r, "kind") != "apt" || r["enabled"] != true {
			t.Errorf("repo %v", r)
		}
	}
	if len(repos) != 2 || !strings.Contains(locs["internal"], "apt.example.internal") || !strings.Contains(locs["external"], "deb.debian.org") {
		t.Errorf("repos = %v", repos)
	}

	// Offers from the two apt caches; every listed name is installed.
	want := []string{
		"external|curl|7.88.1-10+deb12u6|",
		"external|libc6|2.36-9+deb12u8|glibc",
		"external|libcurl4|7.88.1-10+deb12u6|curl",
		"external|tar|1.34+dfsg-1.2+deb12u1|",
		"internal|curl|7.88.1-10+deb12u5|",
		"internal|libc-bin|2.36-9+deb12u10|glibc",
		"internal|libc6|2.36-9+deb12u7|glibc",
		"internal|libssl3|3.0.13-1~deb12u1|openssl",
		"internal|openssl|3.0.13-1~deb12u1|",
	}
	if got := offerKeys(t, m); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("offers:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestInventoryOffersOnlyInstalledNames(t *testing.T) {
	root := copyHost(t, "debian12")
	lists := filepath.Join(root, "var", "lib", "apt", "lists")
	ext := filepath.Join(lists, "deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages")
	var b strings.Builder
	b.WriteString("\nPackage: libc-dev-bin\nSource: glibc\nVersion: 2.36-9+deb12u8\nArchitecture: amd64\n\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "Package: unrelated-%d\nVersion: 1.0-%d\nArchitecture: amd64\nDescription: not installed\n\n", i, i)
	}
	f, err := os.OpenFile(ext, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(b.String()); err != nil {
		t.Fatal(err)
	}
	f.Close()

	p, err := agent.Inventory(agent.Collector{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	m, raw := toMap(t, p)
	keys := offerKeys(t, m)
	if !contains(keys, "external|libc-dev-bin|2.36-9+deb12u8|glibc") {
		t.Errorf("offers miss libc-dev-bin, whose source glibc is installed: %v", keys)
	}
	for _, k := range keys {
		if strings.Contains(k, "unrelated-") {
			t.Fatalf("offers list a package that is neither installed nor from an installed source: %s", k)
		}
	}
	if len(keys) != 10 {
		t.Errorf("offers = %d, want 10", len(keys))
	}
	if len(raw) > 64<<10 {
		t.Errorf("payload is %d bytes; offers must stay small", len(raw))
	}
}

func TestInventoryRocky9(t *testing.T) {
	root := copyHost(t, "rocky9")
	f, err := os.Open(filepath.Join(root, "rpm-qa.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := agent.Inventory(agent.Collector{Root: root, RPMList: f})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := toMap(t, p)
	var names []string
	for _, pk := range list(t, m, "packages") {
		names = append(names, s(pk, "name"))
		if s(pk, "name") == "openssl-libs" && (s(pk, "version") != "1:3.0.7-27.el9" || s(pk, "source") != "openssl" || s(pk, "manager") != "rpm") {
			t.Errorf("openssl-libs = %v", pk)
		}
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "glibc,glibc-common,gpg-pubkey,openssl,openssl-libs,python3.9,rocky-release,sudo" {
		t.Errorf("packages = %s", got)
	}
	var offered []string
	for _, o := range list(t, m, "offers") {
		offered = append(offered, s(o, "name"))
	}
	sort.Strings(offered)
	// baseos (external): glibc, glibc-common, python3.9; corp-baseos (internal): glibc, openssl, openssl-libs, sudo.
	if got := strings.Join(offered, ","); got != "glibc,glibc,glibc-common,openssl,openssl-libs,python3.9,sudo" {
		t.Errorf("offer names = %s", got)
	}
	host := m["host"].(map[string]any)
	if s(host, "machine_id") != machineID {
		t.Errorf("machine_id = %q", s(host, "machine_id"))
	}
}

func contains(list []string, x string) bool {
	for _, v := range list {
		if v == x {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- TLS pinning

func TestHTTPClientPinsFingerprint(t *testing.T) {
	var hits atomic.Int32
	srv, fp := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	_, otherFP := testCert(t)

	get := func(c *http.Client) error {
		res, err := c.Get(srv.URL + "/ping")
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := get(agent.HTTPClient(otherFP)); err == nil {
		t.Error("wrong fingerprint: want a TLS error")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("handler reached %d times with a wrong fingerprint", n)
	}
	if err := get(agent.HTTPClient("")); err == nil {
		t.Error("no fingerprint and a self-signed certificate: want a verification error")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("handler reached %d times without trust", n)
	}
	if err := get(agent.HTTPClient(fp)); err != nil {
		t.Errorf("right fingerprint: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("handler hits = %d, want 1", n)
	}

	// Send and Enroll fail on a wrong fingerprint without reaching the handler.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := agent.Config{Server: srv.URL, Token: randomToken(t), Fingerprint: otherFP}
	if err := agent.Send(ctx, agent.HTTPClient(otherFP), cfg, debianPayload(t)); err == nil {
		t.Error("Send with a wrong fingerprint: want an error")
	}
	if _, err := agent.Enroll(ctx, agent.HTTPClient(otherFP), srv.URL, randomToken(t), ""); err == nil {
		t.Error("Enroll with a wrong fingerprint: want an error")
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("handler hits = %d after wrong-fingerprint Send/Enroll, want 1", n)
	}
}

// ---------------------------------------------------------------- Send

func TestSendGzipBearer(t *testing.T) {
	sink := &inventorySink{}
	srv, fp := tlsServer(t, sink)
	tok := randomToken(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := agent.Send(ctx, agent.HTTPClient(fp), agent.Config{Server: srv.URL, Token: tok, Fingerprint: fp}, debianPayload(t)); err != nil {
		t.Fatal(err)
	}
	calls := sink.got()
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	c := calls[0]
	if c.method != "POST" || c.path != "/api/v1/agent/inventory" || c.auth != "Bearer "+tok || c.encoding != "gzip" {
		t.Errorf("request = %s %s, bearer token matches: %v, Content-Encoding %q", c.method, c.path, c.auth == "Bearer "+tok, c.encoding)
	}
	if c.err != nil {
		t.Fatalf("body is not gzip: %v", c.err)
	}
	var m map[string]any
	if err := json.Unmarshal(c.body, &m); err != nil || m["schema"] != "scve.inventory/v1" {
		t.Errorf("body = %.200s (%v)", c.body, err)
	}
}

func TestSendRetriesWithBackoff(t *testing.T) {
	sink := &inventorySink{status: func(n int) int {
		if n <= 2 {
			return http.StatusServiceUnavailable
		}
		return http.StatusOK
	}}
	srv, fp := tlsServer(t, sink)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := agent.Send(ctx, agent.HTTPClient(fp), agent.Config{Server: srv.URL, Token: randomToken(t)}, debianPayload(t)); err != nil {
		t.Fatalf("Send after two 503s: %v", err)
	}
	calls := sink.got()
	if len(calls) != 3 {
		t.Fatalf("calls = %d, want 3", len(calls))
	}
	for i, c := range calls {
		if c.err != nil || !bytes.Equal(c.body, calls[0].body) || len(c.body) == 0 {
			t.Errorf("attempt %d: body differs or is not valid gzip (%v)", i+1, c.err)
		}
	}
}

func TestSendStopsWhenContextEnds(t *testing.T) {
	srv, fp := tlsServer(t, http.NotFoundHandler())
	url := srv.URL
	srv.Close() // server down: connection refused
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	err := agent.Send(ctx, agent.HTTPClient(fp), agent.Config{Server: url, Token: randomToken(t)}, debianPayload(t))
	if err == nil {
		t.Fatal("Send to a stopped server: want an error")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("Send returned after %v; it must stop when ctx ends (2s)", d)
	}

	// Always failing with 503: retries until ctx ends, then an error.
	sink := &inventorySink{status: func(int) int { return http.StatusServiceUnavailable }}
	srv2, fp2 := tlsServer(t, sink)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := agent.Send(ctx2, agent.HTTPClient(fp2), agent.Config{Server: srv2.URL, Token: randomToken(t)}, debianPayload(t)); err == nil {
		t.Error("Send with only 503 answers: want an error")
	}
	if n := len(sink.got()); n < 2 {
		t.Errorf("attempts = %d, want retries (>= 2)", n)
	}
}

// ---------------------------------------------------------------- Enroll against the real server

func realServer(t *testing.T) (*httptest.Server, string, func(body map[string]any) string) {
	t.Helper()
	srv, err := server.New(server.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	pw := randomToken(t)
	if err := srv.CreateAdmin("admin", pw); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Transport: ts.Client().Transport, Jar: jar}
	post := func(path string, body any, csrf string) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1"+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		json.NewDecoder(res.Body).Decode(&m)
		if res.StatusCode/100 != 2 {
			t.Fatalf("POST %s: %d %v", path, res.StatusCode, m)
		}
		return m
	}
	login := post("/session", map[string]any{"name": "admin", "password": pw}, "")
	csrf, _ := login["csrf_token"].(string)
	sum := sha256.Sum256(ts.Certificate().Raw)
	return ts, hex.EncodeToString(sum[:]), func(body map[string]any) string {
		tok, _ := post("/tokens", body, csrf)["token"].(string)
		if tok == "" {
			t.Fatal("no token in POST /tokens")
		}
		return tok
	}
}

func TestEnrollWithRealServer(t *testing.T) {
	ts, fp, newToken := realServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	enrollTok := newToken(map[string]any{"kind": "enroll"})

	// A wrong fingerprint must not consume the token.
	_, otherFP := testCert(t)
	if _, err := agent.Enroll(ctx, agent.HTTPClient(otherFP), ts.URL, enrollTok, ""); err == nil {
		t.Fatal("Enroll with a wrong fingerprint: want an error")
	}
	cfg, err := agent.Enroll(ctx, agent.HTTPClient(fp), ts.URL, enrollTok, "web")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if cfg.Server != ts.URL || cfg.Token == "" || cfg.Token == enrollTok {
		t.Errorf("Config = {Server:%q, Token set:%v, same as enrollment token:%v}", cfg.Server, cfg.Token != "", cfg.Token == enrollTok)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(cfg.Token, "scve_")); err == nil && len(raw) < 32 {
		t.Errorf("agent token carries %d random bytes, want 32", len(raw))
	}
	if _, err := agent.Enroll(ctx, agent.HTTPClient(fp), ts.URL, enrollTok, ""); err == nil {
		t.Error("second Enroll with the same token: want an error (one-time)")
	}
	if _, err := agent.Enroll(ctx, agent.HTTPClient(fp), ts.URL, randomToken(t), ""); err == nil {
		t.Error("Enroll with an unknown token: want an error")
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var back agent.Config
	if err := json.Unmarshal(b, &back); err != nil || back != cfg {
		t.Errorf("Config does not round-trip through JSON: %v", err)
	}
}
