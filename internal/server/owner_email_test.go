package server_test

// Owner email feature (tools/owner-email-spec.md):
//   1. POST /tokens {"kind":"enroll","email":...} mails the enrollment command.
//   2. teams.email + one urgent-action mail per owner team when new urgent findings appear.
// Mails are captured by the injected recorder; notify.Compose renders their text.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/server"
)

const ownerPublicURL = "https://scve.example.test:8443"

// newOwnerEnv is newEnv with a PublicURL (the enrollment mail needs it).
func newOwnerEnv(t *testing.T, public string) *env {
	t.Helper()
	dataDir := t.TempDir()
	importVulnDB(t, filepath.Join(dataDir, "vulndb"), nil)
	e := &env{t: t, clock: newClock(), rec: &recorder{}, dataDir: dataDir}
	srv, err := server.New(server.Config{DataDir: dataDir, PublicURL: public, Now: e.clock.Now, Notifier: e.rec})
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

// mailTarget configures one email target and returns its SMTP password (a secret).
func mailTarget(t *testing.T, admin *apiClient, lang string) string {
	t.Helper()
	pw := secret(t)
	setTargets(t, admin, map[string]any{"kind": "email", "lang": lang, "smtp": "smtp.example.test:587",
		"username": "scve-mailer", "password": pw, "from": "scve@example.test", "to": "secteam@example.test"})
	return pw
}

func mailsTo(e *env, to string) []sentEvent {
	var out []sentEvent
	for _, ev := range e.rec.events() {
		if ev.Target.To == to {
			out = append(out, ev)
		}
	}
	return out
}

// settle waits until no new events arrive for 300 ms.
func settle(e *env) {
	n := len(e.rec.events())
	for quiet := 0; quiet < 3; {
		time.Sleep(100 * time.Millisecond)
		if m := len(e.rec.events()); m != n {
			n, quiet = m, 0
		} else {
			quiet++
		}
	}
}

func enrollTokens(admin *apiClient) []map[string]any {
	var out []map[string]any
	for _, tk := range admin.getItems("/tokens") {
		if str(tk, "kind") == "enroll" {
			out = append(out, tk)
		}
	}
	return out
}

// dbContains reports whether the server's database files hold s anywhere.
func dbContains(t *testing.T, dir, s string) bool {
	t.Helper()
	for _, name := range []string{"scve.db", "scve.db-wal", "scve.db-journal"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil && strings.Contains(string(b), s) {
			return true
		}
	}
	return false
}

func enrollWith(e *env, token, group string) (agent.Config, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return agent.Enroll(ctx, e.agentClient(), e.ts.URL, token, group)
}

// ---------------------------------------------------------------- feature 1

func TestOwnerEmailEnrollmentMail(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	smtpPass := mailTarget(t, admin, "ko")

	r := admin.want("POST", "/tokens", map[string]any{"kind": "enroll", "group": "web", "email": "owner@example.com"}, http.StatusCreated, http.StatusOK)
	m := asMap(t, r.body)
	token := str(m, "token")
	if token == "" || str(m, "emailed_to") != "owner@example.com" {
		t.Fatalf("POST /tokens with email = %s, want token and emailed_to", r)
	}
	settle(e)
	mails := mailsTo(e, "owner@example.com")
	if len(mails) != 1 {
		t.Fatalf("mails to owner = %d, want exactly 1", len(mails))
	}
	mail := mails[0]
	if mail.Target.Kind != "email" || mail.Target.SMTP != "smtp.example.test:587" || mail.Target.From != "scve@example.test" || mail.Event.Lang != "ko" {
		t.Errorf("mail target = %+v lang %s, want the configured email target with To replaced, lang ko", mail.Target, mail.Event.Lang)
	}
	subject, body := notify.Compose(mail.Event)
	if strings.Contains(subject, token) {
		t.Error("mail subject contains the token")
	}
	for _, want := range []string{
		"scve agent enroll", "--server " + ownerPublicURL, "--token " + token,
		"--fingerprint " + e.fingerprint, "--group web", "systemctl enable --now scve-agent", "scve agent status",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("mail body lacks %q:\n%s", want, body)
		}
	}
	// Only one mail in total: the token mail is not also queued for other targets.
	for _, ev := range e.rec.events() {
		if ev.Target.To != "owner@example.com" && strings.Contains(ev.Payload, token) {
			t.Errorf("token sent to %q too", ev.Target.To)
		}
	}
	// The token is never stored in plain text: not in the database, the audit log or the token list.
	if dbContains(t, e.dataDir, token) {
		t.Error("database files contain the plain token (deliveries queue, audit or log)")
	}
	audit := string(admin.want("GET", "/audit", nil, http.StatusOK).body)
	if strings.Contains(audit, token) || strings.Contains(audit, smtpPass) {
		t.Error("audit log contains the token or the SMTP password")
	}
	if !strings.Contains(audit, "owner@example.com") {
		t.Error("audit log does not record the recipient")
	}
	if strings.Contains(string(admin.want("GET", "/tokens", nil, http.StatusOK).body), token) {
		t.Error("GET /tokens shows the token value")
	}
	// The mailed token still enrolls exactly like a normal one.
	if _, err := enrollWith(e, token, "web"); err != nil {
		t.Fatalf("enroll with the mailed token: %v", err)
	}
}

func TestOwnerEmailEnrollmentMailFailureRevokesToken(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	before := len(enrollTokens(admin))
	e.rec.mu.Lock()
	e.rec.failures = 100
	e.rec.mu.Unlock()
	r := admin.do("POST", "/tokens", map[string]any{"kind": "enroll", "email": "owner@example.com"})
	if r.status < 400 {
		t.Fatalf("POST /tokens with failing mail = %s, want an error", r)
	}
	var token string
	for _, ev := range mailsTo(e, "owner@example.com") {
		_, body := notify.Compose(ev.Event)
		if i := strings.Index(body, "--token "); i >= 0 {
			token = strings.Fields(body[i+len("--token "):])[0]
		}
	}
	if strings.Contains(string(r.body), "Tst-") || (token != "" && strings.Contains(string(r.body), token)) {
		t.Errorf("error response leaks the token: %s", r)
	}
	if n := len(enrollTokens(admin)); n != before {
		t.Errorf("enroll tokens %d -> %d after failed mail, want the token removed", before, n)
	}
	if token != "" {
		if _, err := enrollWith(e, token, ""); err == nil {
			t.Error("the token from the failed mail still enrolls a host")
		}
		if dbContains(t, e.dataDir, token) {
			t.Error("database files contain the token after the failed mail")
		}
	}
	e.rec.mu.Lock()
	e.rec.failures = 0
	e.rec.mu.Unlock()
	settle(e)
	if n := len(mailsTo(e, "owner@example.com")); n > 1 {
		t.Errorf("failed token mail was retried %d times; it must not be queued", n-1)
	}
}

func TestOwnerEmailEnrollmentRefusals(t *testing.T) {
	t.Run("no email target", func(t *testing.T) {
		e := newOwnerEnv(t, ownerPublicURL)
		admin := e.admin()
		r := admin.do("POST", "/tokens", map[string]any{"kind": "enroll", "email": "owner@example.com"})
		if r.status < 400 || r.status >= 500 {
			t.Errorf("no email target: %s, want 4xx", r)
		}
		if n := len(enrollTokens(admin)); n != 0 {
			t.Errorf("tokens = %d, want none", n)
		}
	})
	t.Run("no public url", func(t *testing.T) {
		e := newOwnerEnv(t, "")
		admin := e.admin()
		mailTarget(t, admin, "en")
		r := admin.do("POST", "/tokens", map[string]any{"kind": "enroll", "email": "owner@example.com"})
		if r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "public_url_required") {
			t.Errorf("empty PublicURL: %s, want 400 public_url_required", r)
		}
		settle(e)
		if n := len(enrollTokens(admin)); n != 0 || len(e.rec.events()) != 0 {
			t.Errorf("tokens %d, mails %d; want none", n, len(e.rec.events()))
		}
	})
	t.Run("bad addresses", func(t *testing.T) {
		e := newOwnerEnv(t, ownerPublicURL)
		admin := e.admin()
		mailTarget(t, admin, "en")
		for _, bad := range []string{
			"owner@example.com\r\nBcc: spy@evil.test", "Ops <ops@example.com>", "a@example.com,b@example.com",
			"not-an-address", " owner@example.com\n", strings.Repeat("a", 250) + "@x.io",
		} {
			if r := admin.do("POST", "/tokens", map[string]any{"kind": "enroll", "email": bad}); r.status != http.StatusBadRequest {
				t.Errorf("email %q: %s, want 400", bad, r)
			}
		}
		settle(e)
		if n := len(enrollTokens(admin)); n != 0 || len(e.rec.events()) != 0 {
			t.Errorf("tokens %d, mails %d after bad addresses; want none", n, len(e.rec.events()))
		}
	})
	t.Run("without email unchanged", func(t *testing.T) {
		e := newOwnerEnv(t, ownerPublicURL)
		admin := e.admin()
		mailTarget(t, admin, "en")
		r := admin.want("POST", "/tokens", map[string]any{"kind": "enroll"}, http.StatusCreated, http.StatusOK)
		if _, ok := asMap(t, r.body)["emailed_to"]; ok {
			t.Errorf("emailed_to present without email: %s", r)
		}
		settle(e)
		if n := len(e.rec.events()); n != 0 {
			t.Errorf("mails = %d without email, want 0", n)
		}
	})
}

// ---------------------------------------------------------------- feature 2

func TestOwnerEmailTeamAddress(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	r := admin.want("POST", "/teams", map[string]any{"name": "web", "email": "web-ops@example.com"}, http.StatusCreated, http.StatusOK)
	id := str(asMap(t, r.body), "id")
	teamEmailOf := func() string {
		for _, tm := range admin.getItems("/teams") {
			if str(tm, "id") == id {
				return str(tm, "email")
			}
		}
		t.Fatalf("team %s not listed", id)
		return ""
	}
	if got := teamEmailOf(); got != "web-ops@example.com" {
		t.Errorf("team email = %q, want web-ops@example.com", got)
	}
	admin.want("PATCH", "/teams/"+id, map[string]any{"name": "web", "email": "web2@example.com"}, http.StatusOK)
	if got := teamEmailOf(); got != "web2@example.com" {
		t.Errorf("team email after PATCH = %q", got)
	}
	for _, bad := range []string{"x\r\nBcc: spy@evil.test", "Web <w@example.com>", "a@example.com;b@example.com", "nope"} {
		if r := admin.do("PATCH", "/teams/"+id, map[string]any{"name": "web", "email": bad}); r.status != http.StatusBadRequest {
			t.Errorf("team email %q: %s, want 400", bad, r)
		}
	}
	if got := teamEmailOf(); got != "web2@example.com" {
		t.Errorf("rejected update changed the email to %q", got)
	}
	admin.want("PATCH", "/teams/"+id, map[string]any{"name": "web", "email": ""}, http.StatusOK)
	if got := teamEmailOf(); got != "" {
		t.Errorf("cleared email = %q", got)
	}
	// A remediator cannot change team addresses.
	pw := admin.createUser("rita", "remediator", id)
	if r := e.login("rita", pw).do("PATCH", "/teams/"+id, map[string]any{"name": "web", "email": "rita@example.com"}); r.status != http.StatusForbidden {
		t.Errorf("remediator PATCH /teams: %s, want 403", r)
	}
}

// machineOf gives every simulated host name its own machine id.
func machineOf(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:16])
}

// ownedHosts enrolls n debian hosts that start without urgent findings (glibc
// already fixed), and gives them to a team with the given email.
func ownedHosts(t *testing.T, e *env, admin *apiClient, email string, names ...string) (team string, ids []string) {
	t.Helper()
	r := admin.want("POST", "/teams", map[string]any{"name": "team-" + names[0], "email": email}, http.StatusCreated, http.StatusOK)
	team = str(asMap(t, r.body), "id")
	up := upgradedDebian12(t)
	for _, name := range names {
		cfg := e.enroll(admin, "web")
		machine := machineOf(name)
		e.sendInventory(cfg, up, machine, name)
		id := admin.hostIDByMachine(machine)
		admin.want("PATCH", "/hosts/"+id, map[string]any{"owner_team_id": jsonID(team)}, http.StatusOK, http.StatusNoContent)
		ids = append(ids, id)
	}
	return team, ids
}

func TestOwnerEmailUrgentMailOnePerTeamPerRun(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	_, ids := ownedHosts(t, e, admin, "web-ops@example.com", "web-1.example.test", "web-2.example.test")
	// An exception covers CVE-2026-90001 on web-2: it must not be listed for web-2.
	admin.want("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90001", "host_id": jsonID(ids[1]),
		"reason": "mitigated", "until": T0.Add(30 * 24 * time.Hour).Format(time.RFC3339)}, http.StatusCreated)
	// Another team without an email owns a third host: no mail for it.
	ownedHosts(t, e, admin, "", "db-1.example.test")
	settle(e)
	if n := len(mailsTo(e, "web-ops@example.com")); n != 0 {
		t.Fatalf("team mails before any urgent finding = %d, want 0", n)
	}

	// CVE-2026-90001 (glibc, normal) becomes urgent through KEV: one rematch run.
	e.clock.Set(T0.Add(time.Hour))
	importVulnDB(t, filepath.Join(e.dataDir, "vulndb"), kevWith(t, "CVE-2026-90001"))
	rematch(t, e)
	settle(e)
	// glibc 2.36-9+deb12u8 fixes 90001 too, so the upgraded hosts have no 90001
	// finding; this run must therefore send nothing.
	if n := len(mailsTo(e, "web-ops@example.com")); n != 0 {
		t.Fatalf("team mails after a KEV change that matches nothing = %d, want 0", n)
	}

	// Both hosts fall back to the old glibc in one run each: urgent 90001 and 90002 appear.
	names := []string{"web-1.example.test", "web-2.example.test"}
	for i := range ids {
		machine := machineOf(names[i])
		cfg := e.enroll(admin, "web") // re-enrollment of the same machine keeps the host
		e.sendInventory(cfg, debian12, machine, names[i])
		settle(e)
	}
	settle(e)
	mails := mailsTo(e, "web-ops@example.com")
	if len(mails) != 2 {
		t.Fatalf("team mails = %d, want 2 (one per inventory run that brought new urgent findings)", len(mails))
	}
	_, body := notify.Compose(mails[1].Event)
	for _, want := range []string{"web-1.example.test", "web-2.example.test", "glibc", "2.36-9+deb12u8", "CVE-2026-90002", ownerPublicURL} {
		if !strings.Contains(body, want) {
			t.Errorf("second team mail lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "db-1.example.test") {
		t.Error("team mail lists a host of another team")
	}
	if strings.Contains(body, "CVE-2026-90010") || strings.Contains(body, "CVE-2026-90020") {
		t.Error("team mail lists findings that are not urgent")
	}

	// The same findings again: no new mail.
	e.clock.Set(T0.Add(2 * time.Hour))
	rematch(t, e)
	settle(e)
	if n := len(mailsTo(e, "web-ops@example.com")); n != 2 {
		t.Errorf("team mails after a rematch with nothing new = %d, want still 2", n)
	}

	// A KEV change that makes a new urgent finding on both hosts in ONE run: one mail.
	e.clock.Set(T0.Add(3 * time.Hour))
	importVulnDB(t, filepath.Join(e.dataDir, "vulndb"), kevWith(t, "CVE-2026-90001", "CVE-2026-90010"))
	rematch(t, e)
	settle(e)
	mails = mailsTo(e, "web-ops@example.com")
	if len(mails) != 3 {
		t.Fatalf("team mails after one rematch with new urgent findings on 2 hosts = %d, want 3 (one more)", len(mails))
	}
	_, body = notify.Compose(mails[2].Event)
	for _, want := range []string{"web-1.example.test", "web-2.example.test", "CVE-2026-90010", "openssl", "CVE-2026-90002"} {
		if !strings.Contains(body, want) {
			t.Errorf("rematch team mail lacks %q:\n%s", want, body)
		}
	}
	// web-2 has an exception for 90001: it appears only once (web-1's glibc row).
	if c := strings.Count(body, "CVE-2026-90001"); c != 1 {
		t.Errorf("CVE-2026-90001 appears %d times, want 1 (web-2 has an exception)", c)
	}
}

func TestOwnerEmailUrgentMailNeedsTeamAndTarget(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	// No email target at all: new urgent findings on a team host send nothing to the team.
	ownedHosts(t, e, admin, "web-ops@example.com", "web-1.example.test")
	cfg := e.enroll(admin, "web")
	e.sendInventory(cfg, debian12, machineOf("web-1.example.test"), "web-1.example.test")
	settle(e)
	if n := len(mailsTo(e, "web-ops@example.com")); n != 0 {
		t.Errorf("team mails without an email target = %d, want 0", n)
	}
	// A host without an owner team never produces a team mail.
	mailTarget(t, admin, "en")
	cfg2 := e.enroll(admin, "")
	e.sendInventory(cfg2, debian12, mH1, nH1)
	settle(e)
	for _, ev := range e.rec.events() {
		if ev.Target.To != "secteam@example.test" && ev.Target.To != "" {
			t.Errorf("mail to %q for a host without owner team", ev.Target.To)
		}
	}
}

// The mail says what to do for each row.
func TestOwnerEmailUrgentMailActions(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	ownedHosts(t, e, admin, "web-ops@example.com", "web-1.example.test")
	cfg := e.enroll(admin, "web")
	e.sendInventory(cfg, debian12, machineOf("web-1.example.test"), "web-1.example.test")
	settle(e)
	mails := mailsTo(e, "web-ops@example.com")
	if len(mails) != 1 {
		t.Fatalf("team mails = %d, want 1", len(mails))
	}
	_, body := notify.Compose(mails[0].Event)
	// glibc 90002 is fixable-internal and urgent; with the default policy (urgent: approval)
	// a plan waits for approval, otherwise the row says how to patch.
	plans := admin.getItems("/plans")
	var planID string
	for _, p := range plans {
		if str(p, "package") == "glibc" && str(p, "state") == "needs-approval" {
			planID = str(p, "id")
		}
	}
	if planID != "" {
		if !strings.Contains(body, "#"+planID) {
			t.Errorf("mail does not name plan #%s waiting for approval:\n%s", planID, body)
		}
	}
	if !strings.Contains(body, "web-1.example.test") || !strings.Contains(body, "glibc") {
		t.Errorf("mail lacks host or package:\n%s", body)
	}
}
