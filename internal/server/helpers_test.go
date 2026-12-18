package server_test

// Shared helpers for the black-box M2 server tests.
//
// The spec (docs/spec/m2-server.md) fixes the Go entry points but not every JSON
// field name of API v1. The names these tests rely on are listed in
// internal/server/testdata/api-contract.md; keep that file and these helpers in sync.

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/server"
	"github.com/kwl3434/scve/internal/vulndb"
)

var rootTestdata = filepath.Join("..", "..", "testdata")

// T0 is the start of every test clock.
var T0 = time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)

const (
	day       = 24 * time.Hour
	urgentDue = 24 * time.Hour
	highDue   = 7 * day
	normalDue = 30 * day
)

func dueFor(prio string) time.Duration {
	switch prio {
	case "urgent":
		return urgentDue
	case "high":
		return highDue
	}
	return normalDue
}

// ---------------------------------------------------------------- clock

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock { return &fakeClock{now: T0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// ---------------------------------------------------------------- notifications

type sentEvent struct {
	Target  notify.Target
	Event   notify.Event
	Payload string // JSON of Event.Payload
}

// recorder is the injected notify.Sender. failures > 0 makes the next calls fail.
type recorder struct {
	mu       sync.Mutex
	sent     []sentEvent
	failures int
}

var _ notify.Sender = (*recorder)(nil)

func (r *recorder) Send(ctx context.Context, target notify.Target, e notify.Event) error {
	b, _ := json.Marshal(e.Payload)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, sentEvent{Target: target, Event: e, Payload: string(b)})
	if r.failures > 0 {
		r.failures--
		return errors.New("recorder: simulated delivery failure")
	}
	return nil
}

func (r *recorder) events() []sentEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sentEvent(nil), r.sent...)
}

func (r *recorder) ofKind(kind string) []sentEvent {
	var out []sentEvent
	for _, e := range r.events() {
		if e.Event.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// eventually polls cond for up to 5 s (notifications may be sent from a goroutine).
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- vulnerability data

var testEcosystems = []string{"Debian:12", "Rocky Linux:9"}

func bucketZip(t *testing.T, bucket string) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", bucket, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no OSV fixtures for %s", bucket)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		w, err := zw.Create(filepath.Base(f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{rootTestdata}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// vulnLayout builds an import source in the documented store layout:
// osv/Debian.zip, osv/Rocky Linux.zip, kev.json, epss.csv. kev == nil uses the fixture feed.
func vulnLayout(t *testing.T, kev []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bucket := range []string{"Debian", "Rocky Linux"} {
		if err := os.WriteFile(filepath.Join(dir, "osv", bucket+".zip"), bucketZip(t, bucket), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if kev == nil {
		kev = readFixture(t, "feeds", "kev.json")
	}
	if err := os.WriteFile(filepath.Join(dir, "kev.json"), kev, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "epss.csv"), readFixture(t, "feeds", "epss.csv"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func importVulnDB(t *testing.T, storeDir string, kev []byte) {
	t.Helper()
	if err := (vulndb.Store{Dir: storeDir}).Import(vulnLayout(t, kev), testEcosystems); err != nil {
		t.Fatalf("import vulnerability data: %v", err)
	}
}

// kevWith returns the fixture KEV feed with extra CVE IDs added.
func kevWith(t *testing.T, ids ...string) []byte {
	t.Helper()
	var feed map[string]any
	if err := json.Unmarshal(readFixture(t, "feeds", "kev.json"), &feed); err != nil {
		t.Fatal(err)
	}
	vulns := feed["vulnerabilities"].([]any)
	for _, id := range ids {
		vulns = append(vulns, map[string]any{
			"cveID": id, "vendorProject": "GNU", "product": "GNU C Library",
			"vulnerabilityName": "added by test", "dateAdded": "2026-12-18",
			"shortDescription": "test", "requiredAction": "test", "dueDate": "2027-01-08",
			"knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []any{},
		})
	}
	feed["vulnerabilities"] = vulns
	feed["count"] = len(vulns)
	b, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---------------------------------------------------------------- secrets

// secret returns a fresh random value; tests never use real secrets.
func secret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Tst-" + base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- environment

type env struct {
	t           *testing.T
	srv         *server.Server
	ts          *httptest.Server
	clock       *fakeClock
	rec         *recorder
	dataDir     string
	fingerprint string // lowercase hex SHA-256 of the test server's leaf certificate
	adminPass   string
	closeOnce   sync.Once
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dataDir := t.TempDir()
	importVulnDB(t, filepath.Join(dataDir, "vulndb"), nil)
	e := &env{t: t, clock: newClock(), rec: &recorder{}, dataDir: dataDir}
	srv, err := server.New(server.Config{DataDir: dataDir, Now: e.clock.Now, Notifier: e.rec})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	e.srv = srv
	e.ts = httptest.NewTLSServer(srv.Handler())
	t.Cleanup(e.close)
	sum := sha256.Sum256(e.ts.Certificate().Raw)
	e.fingerprint = hex.EncodeToString(sum[:])
	e.adminPass = secret(t)
	if err := srv.CreateAdmin("admin", e.adminPass); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	return e
}

// close stops the HTTP server and closes the store; safe to call twice.
func (e *env) close() {
	e.closeOnce.Do(func() {
		e.ts.Close()
		if err := e.srv.Close(); err != nil {
			e.t.Errorf("Close: %v", err)
		}
	})
}

func (e *env) agentClient() *http.Client { return agent.HTTPClient(e.fingerprint) }

// ---------------------------------------------------------------- HTTP client

type apiClient struct {
	e      *env
	hc     *http.Client
	csrf   string
	bearer string
}

type resp struct {
	status  int
	body    []byte
	header  http.Header
	cookies []*http.Cookie
}

func (r resp) String() string { return fmt.Sprintf("%d %s", r.status, truncate(string(r.body), 400)) }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (e *env) anon() *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{e: e, hc: &http.Client{Transport: e.ts.Client().Transport, Jar: jar, Timeout: 30 * time.Second}}
}

func (e *env) withToken(token string) *apiClient {
	c := e.anon()
	c.bearer = token
	return c
}

// login signs in with POST /session and keeps the cookie and the CSRF token.
func (e *env) login(name, password string) *apiClient {
	e.t.Helper()
	c := e.anon()
	r := c.do("POST", "/session", map[string]any{"name": name, "password": password})
	if r.status != http.StatusOK {
		e.t.Fatalf("login %s: %s", name, r)
	}
	c.csrf = str(asMap(e.t, r.body), "csrf_token")
	if c.csrf == "" {
		me := c.do("GET", "/me", nil)
		c.csrf = str(asMap(e.t, me.body), "csrf_token")
	}
	if c.csrf == "" {
		e.t.Fatalf("login %s: no csrf_token in the login response or GET /me", name)
	}
	return c
}

func (e *env) admin() *apiClient { return e.login("admin", e.adminPass) }

// do sends a request to /api/v1+path. body: nil, []byte (sent as is) or a value encoded as JSON.
func (c *apiClient) do(method, path string, body any) resp {
	return c.doRaw(method, "/api/v1"+path, body, nil)
}

func (c *apiClient) doRaw(method, path string, body any, hdr http.Header) resp {
	c.e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			c.e.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, c.e.ts.URL+path, rd)
	if err != nil {
		c.e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" && method != "GET" && method != "HEAD" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	res, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return resp{status: res.StatusCode, body: b, header: res.Header, cookies: res.Cookies()}
}

// want calls do and fails unless the status is one of codes.
func (c *apiClient) want(method, path string, body any, codes ...int) resp {
	c.e.t.Helper()
	r := c.do(method, path, body)
	for _, code := range codes {
		if r.status == code {
			return r
		}
	}
	c.e.t.Fatalf("%s %s: got %s, want status %v", method, path, r, codes)
	return r
}

func (c *apiClient) getMap(path string) map[string]any {
	c.e.t.Helper()
	return asMap(c.e.t, c.want("GET", path, nil, http.StatusOK).body)
}

func (c *apiClient) getItems(path string) []map[string]any {
	c.e.t.Helper()
	return items(c.e.t, c.want("GET", path, nil, http.StatusOK).body)
}

// ---------------------------------------------------------------- JSON helpers

func decode(t *testing.T, b []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("invalid JSON %q: %v", truncate(string(b), 300), err)
	}
	return v
}

func asMap(t *testing.T, b []byte) map[string]any {
	t.Helper()
	m, ok := decode(t, b).(map[string]any)
	if !ok {
		t.Fatalf("want a JSON object, got %s", truncate(string(b), 300))
	}
	return m
}

// items accepts a top-level array or an object with an "items" array (paged lists).
func items(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	return toItems(t, decode(t, b))
}

func toItems(t *testing.T, v any) []map[string]any {
	t.Helper()
	if m, ok := v.(map[string]any); ok {
		v = m["items"]
	}
	if v == nil {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("want a list, got %T", v)
	}
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		m, ok := x.(map[string]any)
		if !ok {
			t.Fatalf("list element %T, want object", x)
		}
		out = append(out, m)
	}
	return out
}

func str(m map[string]any, key string) string {
	switch v := m[key].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func num(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	switch v := m[key].(type) {
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			t.Fatal(err)
		}
		return f
	case float64:
		return v
	case nil:
		t.Fatalf("missing number %q in %v", key, m)
	}
	t.Fatalf("%q is %T, want a number", key, m[key])
	return 0
}

func boolean(m map[string]any, key string) bool { b, _ := m[key].(bool); return b }

func tm(t *testing.T, m map[string]any, key string) time.Time {
	t.Helper()
	s := str(m, key)
	if s == "" {
		return time.Time{}
	}
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("%s = %q: %v", key, s, err)
	}
	return v
}

func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, fmt.Sprint(x))
	}
	sort.Strings(out)
	return out
}

// idList returns ids from a list of ids or of objects with "id" (or "host_id").
func idList(v any) []string {
	arr, _ := v.([]any)
	var out []string
	for _, x := range arr {
		switch y := x.(type) {
		case map[string]any:
			if s := str(y, "id"); s != "" {
				out = append(out, s)
			} else {
				out = append(out, str(y, "host_id"))
			}
		default:
			out = append(out, fmt.Sprint(y))
		}
	}
	sort.Strings(out)
	return out
}

// jsonID sends an id back the way it came: numbers as JSON numbers, others as strings.
func jsonID(id string) any {
	if _, err := strconv.ParseInt(id, 10, 64); err == nil {
		return json.Number(id)
	}
	return id
}

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- admin helpers

func (c *apiClient) createTeam(name string) string {
	c.e.t.Helper()
	r := c.want("POST", "/teams", map[string]any{"name": name}, http.StatusCreated, http.StatusOK)
	id := str(asMap(c.e.t, r.body), "id")
	if id == "" {
		c.e.t.Fatalf("POST /teams: no id in %s", r)
	}
	return id
}

// createUser creates a user with a random password and returns the password.
func (c *apiClient) createUser(name, role string, teamIDs ...string) string {
	c.e.t.Helper()
	pw := secret(c.e.t)
	teams := []any{}
	for _, id := range teamIDs {
		teams = append(teams, jsonID(id))
	}
	c.want("POST", "/users", map[string]any{"name": name, "password": pw, "role": role, "team_ids": teams},
		http.StatusCreated, http.StatusOK)
	return pw
}

// createToken creates an enrollment or API token and returns its id and value (shown once).
func (c *apiClient) createToken(body map[string]any) (id, token string) {
	c.e.t.Helper()
	r := c.want("POST", "/tokens", body, http.StatusCreated, http.StatusOK)
	m := asMap(c.e.t, r.body)
	id, token = str(m, "id"), str(m, "token")
	if token == "" {
		c.e.t.Fatalf("POST /tokens: no token in %s", r)
	}
	return id, token
}

func (c *apiClient) apiToken(scope string) string {
	_, tok := c.createToken(map[string]any{"kind": "api", "scope": scope})
	return tok
}

// enroll creates a one-time enrollment token and exchanges it with agent.Enroll.
func (e *env) enroll(admin *apiClient, group string) agent.Config {
	e.t.Helper()
	_, tok := admin.createToken(map[string]any{"kind": "enroll"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg, err := agent.Enroll(ctx, e.agentClient(), e.ts.URL, tok, group)
	if err != nil {
		e.t.Fatalf("agent.Enroll: %v", err)
	}
	if cfg.Token == "" || cfg.Token == tok {
		e.t.Fatalf("agent.Enroll returned token %q; want a new per-host token", cfg.Token)
	}
	return cfg
}

// ---------------------------------------------------------------- hosts and inventories

type hostFixture struct {
	root string
	rpm  string // rpm -qa list, "" for dpkg hosts
}

var (
	debian12 = hostFixture{root: filepath.Join(rootTestdata, "hosts", "debian12")}
	rocky9   = hostFixture{root: filepath.Join(rootTestdata, "hosts", "rocky9"), rpm: filepath.Join(rootTestdata, "hosts", "rocky9", "rpm-qa.txt")}
)

// payloadMap collects the fixture with the agent and sets host.machine_id and host.hostname.
// The debian12 fixture has no machine-id, so tests choose one per simulated host.
func payloadMap(t *testing.T, h hostFixture, machineID, hostname string) map[string]any {
	t.Helper()
	c := agent.Collector{Root: h.root}
	if h.rpm != "" {
		f, err := os.Open(h.rpm)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		c.RPMList = f
	}
	p, err := agent.Inventory(c)
	if err != nil {
		t.Fatalf("agent.Inventory(%s): %v", h.root, err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	host, ok := m["host"].(map[string]any)
	if !ok {
		t.Fatalf("payload has no host object: %s", truncate(string(b), 300))
	}
	host["machine_id"] = machineID
	host["hostname"] = hostname
	return m
}

func toPayload(t *testing.T, m map[string]any) agent.Payload {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var p agent.Payload
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("payload does not round-trip: %v", err)
	}
	return p
}

// sendInventory posts a fixture inventory with agent.Send (gzip, agent token).
func (e *env) sendInventory(cfg agent.Config, h hostFixture, machineID, hostname string) {
	e.t.Helper()
	if err := e.trySend(cfg, toPayload(e.t, payloadMap(e.t, h, machineID, hostname))); err != nil {
		e.t.Fatalf("agent.Send %s: %v", hostname, err)
	}
}

func (e *env) trySend(cfg agent.Config, p agent.Payload) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return agent.Send(ctx, e.agentClient(), cfg, p)
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// rawInventory posts a gzip JSON body to /api/v1/agent/inventory with the given client.
func (c *apiClient) rawInventory(m map[string]any) resp {
	c.e.t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return c.doRaw("POST", "/api/v1/agent/inventory", gz(c.e.t, b), http.Header{"Content-Encoding": {"gzip"}})
}

// copyFixture copies a fixture host into a temp dir so a test can change it.
func copyFixture(t *testing.T, h hostFixture) hostFixture {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(h.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(h.root, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	out := hostFixture{root: dst}
	if h.rpm != "" {
		out.rpm = filepath.Join(dst, "rpm-qa.txt")
	}
	return out
}

// upgradedDebian12 is debian12 after "apt upgrade" of glibc to the fixed 2.36-9+deb12u8.
func upgradedDebian12(t *testing.T) hostFixture {
	t.Helper()
	h := copyFixture(t, debian12)
	p := filepath.Join(h.root, "var", "lib", "dpkg", "status")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "Version: 2.36-9+deb12u7", "Version: 2.36-9+deb12u8")
	if strings.Count(s, "2.36-9+deb12u8") != 2 {
		t.Fatal("fixture changed: expected libc6 and libc-bin at 2.36-9+deb12u7")
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

func (c *apiClient) hosts() []map[string]any { return c.getItems("/hosts") }

func (c *apiClient) hostIDByMachine(machineID string) string {
	c.e.t.Helper()
	for _, h := range c.hosts() {
		if str(h, "machine_id") == machineID {
			return str(h, "id")
		}
	}
	c.e.t.Fatalf("no host with machine_id %s", machineID)
	return ""
}

func (c *apiClient) findings(query string) []map[string]any {
	c.e.t.Helper()
	return c.getItems("/findings?" + query)
}

func hostOf(f map[string]any) string { return str(f, "host_id") }

// ---------------------------------------------------------------- expected findings (M1 rules + fixtures)

type wantFinding struct {
	pkg, src, installed, cve, fixed string
	kev                             bool
	epss                            float64
	prio, fix                       string
}

// From internal/match TestMatchFixtureHosts and internal/repo TestLocalIndexesHosts.
var debian12Want = []wantFinding{
	{"curl", "", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", false, 0.01, "normal", "fixable-external"},
	{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", false, 0.02, "normal", "fixable-internal"},
	{"libc-bin", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", true, 0.5, "urgent", "fixable-internal"},
	{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90001", "2.36-9+deb12u8", false, 0.02, "normal", "fixable-internal"},
	{"libc6", "glibc", "2.36-9+deb12u7", "CVE-2026-90002", "2.36-9+deb12u8", true, 0.5, "urgent", "fixable-internal"},
	{"libcurl4", "curl", "7.88.1-10+deb12u5", "CVE-2026-90020", "7.88.1-10+deb12u6", false, 0.01, "normal", "fixable-external"},
	{"libfoo1", "foo", "1.2-3+b1", "CVE-2026-90030", "", false, 0, "normal", "no-fix"},
	{"libssl3", "openssl", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", false, 0.15, "high", "fixable-internal"},
	{"openssl", "", "3.0.11-1~deb12u2", "CVE-2026-90010", "3.0.13-1~deb12u1", false, 0.15, "high", "fixable-internal"},
	{"tar", "", "1.34+dfsg-1.2+deb12u1", "CVE-2026-90050", "1.34+dfsg-1.2+deb12u2", false, 0.003, "high", "needs-import"},
}

var rocky9Want = []wantFinding{
	{"glibc", "", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", true, 0.001, "urgent", "fixable-external"},
	{"glibc-common", "glibc", "0:2.34-100.el9", "CVE-2026-92002", "2.34-100.el9_4.2", true, 0.001, "urgent", "fixable-external"},
	{"openssl", "", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", false, 0.12, "high", "fixable-internal"},
	{"openssl-libs", "openssl", "1:3.0.7-27.el9", "CVE-2026-92001", "1:3.2.2-6.el9_5", false, 0.12, "high", "fixable-internal"},
	{"python3.9", "", "0:3.9.18-3.el9", "CVE-2026-92003", "3.9.18-3.el9_4.1", false, 0.002, "normal", "needs-import"},
}

func sortFindings(fs []map[string]any) {
	sort.Slice(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if str(a, "package") != str(b, "package") {
			return str(a, "package") < str(b, "package")
		}
		return str(a, "cve_id") < str(b, "cve_id")
	})
}

// checkFindings compares open findings of one host with the expected table.
// Due is first_seen + the priority's duration (default policy).
func checkFindings(t *testing.T, got []map[string]any, want []wantFinding, firstSeen time.Time) {
	t.Helper()
	sortFindings(got)
	if len(got) != len(want) {
		var keys []string
		for _, f := range got {
			keys = append(keys, str(f, "package")+"/"+str(f, "cve_id"))
		}
		t.Fatalf("got %d findings %v, want %d", len(got), keys, len(want))
	}
	for i, w := range want {
		f := got[i]
		src := str(f, "source")
		if src == str(f, "package") {
			src = ""
		}
		if str(f, "package") != w.pkg || src != w.src || str(f, "installed_version") != w.installed ||
			str(f, "cve_id") != w.cve || str(f, "fixed_version") != w.fixed || boolean(f, "kev") != w.kev ||
			!approx(num(t, f, "epss"), w.epss) || str(f, "priority") != w.prio || str(f, "fix") != w.fix {
			t.Errorf("finding %d:\n got  %v\n want %+v", i, f, w)
		}
		if fs := tm(t, f, "first_seen"); !fs.Equal(firstSeen) {
			t.Errorf("%s/%s first_seen = %v, want %v", w.pkg, w.cve, fs, firstSeen)
		}
		if due := tm(t, f, "due"); !due.Equal(firstSeen.Add(dueFor(w.prio))) {
			t.Errorf("%s/%s due = %v, want %v", w.pkg, w.cve, due, firstSeen.Add(dueFor(w.prio)))
		}
	}
}

func filterFindings(fs []map[string]any, keep func(map[string]any) bool) []map[string]any {
	var out []map[string]any
	for _, f := range fs {
		if keep(f) {
			out = append(out, f)
		}
	}
	return out
}

func byCVE(cve string) func(map[string]any) bool {
	return func(f map[string]any) bool { return str(f, "cve_id") == cve }
}

// todayCounts returns the "counts" object of GET /today.
func todayCounts(t *testing.T, c *apiClient) map[string]any {
	t.Helper()
	m := c.getMap("/today")
	counts, ok := m["counts"].(map[string]any)
	if !ok {
		t.Fatalf("GET /today: no counts object in %v", m)
	}
	return counts
}
