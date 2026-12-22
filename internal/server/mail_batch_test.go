package server_test

// One mail for several approvals, and a mail to a newly assigned owner team.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/notify"
)

func teamWith(t *testing.T, admin *apiClient, name, email string) string {
	t.Helper()
	return str(asMap(t, admin.want("POST", "/teams", map[string]any{"name": name, "email": email}, http.StatusCreated, http.StatusOK).body), "id")
}

func assign(admin *apiClient, host string, team any) {
	admin.want("PATCH", "/hosts/"+host, map[string]any{"owner_team_id": team}, http.StatusOK)
}

// The queue is polled every five seconds.
func arrives(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestHandOverMailsUrgentWorkOnce(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	names := []string{"web-1.example.test", "web-2.example.test"}
	var ids []string
	for _, n := range names {
		e.sendInventory(e.enroll(admin, "web"), debian12, machineOf(n), n)
		ids = append(ids, admin.hostIDByMachine(machineOf(n)))
	}
	web, other := teamWith(t, admin, "web", "web-ops@example.com"), teamWith(t, admin, "other", "other@example.com")
	settle(e)
	// Two assignments in a row are one mail, and not before the minute is over.
	assign(admin, ids[0], jsonID(web))
	e.clock.Set(T0.Add(30 * time.Second))
	assign(admin, ids[1], jsonID(web))
	time.Sleep(6 * time.Second)
	if n := len(mailsTo(e, "web-ops@example.com")); n != 0 {
		t.Fatalf("%d mails before the delay, want 0", n)
	}
	e.clock.Set(T0.Add(61 * time.Second))
	arrives(t, "hand-over mail", func() bool { return len(mailsTo(e, "web-ops@example.com")) == 1 })
	_, body := notify.Compose(mailsTo(e, "web-ops@example.com")[0].Event)
	for _, want := range []string{"Hosts: 2 ", names[0], names[1], "NEW CVE-2026-90002"} {
		if !strings.Contains(body, want) {
			t.Errorf("mail lacks %q:\n%s", want, body)
		}
	}
	// The same team again, or a change of group only: nothing new.
	assign(admin, ids[0], jsonID(web))
	admin.want("PATCH", "/hosts/"+ids[0], map[string]any{"group": "web2"}, http.StatusOK)
	// Taken away before the mail leaves: the other team gets nothing.
	assign(admin, ids[1], jsonID(other))
	assign(admin, ids[1], nil)
	e.clock.Set(T0.Add(3 * time.Minute))
	time.Sleep(6 * time.Second)
	settle(e)
	if a, b := len(mailsTo(e, "web-ops@example.com")), len(mailsTo(e, "other@example.com")); a != 1 || b != 0 {
		t.Errorf("mails web %d, other %d; want 1 and 0", a, b)
	}
}

// A new urgent finding must not wait for the assignment delay.
func TestNewUrgentReleasesWaitingHandOver(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	team, _ := ownedHosts(t, e, admin, "web-ops@example.com", "web-1.example.test")
	e.sendInventory(e.enroll(admin, "web"), debian12, machineOf("late"), "late.example.test")
	assign(admin, admin.hostIDByMachine(machineOf("late")), jsonID(team))
	e.sendInventory(e.enroll(admin, "web"), debian12, machineOf("web-1.example.test"), "web-1.example.test")
	arrives(t, "mail without moving the clock", func() bool { return len(mailsTo(e, "web-ops@example.com")) == 1 })
	_, body := notify.Compose(mailsTo(e, "web-ops@example.com")[0].Event)
	if !strings.Contains(body, "Hosts: 2 ") || !strings.Contains(body, "New rows: 2") {
		t.Errorf("want both hosts as new in one mail:\n%s", body)
	}
	e.clock.Set(T0.Add(5 * time.Minute))
	time.Sleep(6 * time.Second)
	if n := len(mailsTo(e, "web-ops@example.com")); n != 1 {
		t.Errorf("%d mails, want 1", n)
	}
}

func TestApprovalMailIsBatched(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	setTargets(t, admin,
		map[string]any{"kind": "webhook", "lang": "en", "url": "https://hooks.example.test"},
		map[string]any{"kind": "email", "lang": "ko", "smtp": "smtp.example.test:587", "from": "scve@example.test", "to": "secteam@example.test"})
	policy := admin.getMap("/policy")
	policy["external"] = true
	admin.want("PUT", "/policy", policy, http.StatusOK)
	for _, n := range []string{"web-1", "web-2"} {
		e.patchInventory(e.enroll(admin, n), debian12, machineOf(n), n+".example.test", true, false)
	}
	plans := admin.getItems("/plans")
	if len(plans) < 4 {
		t.Fatalf("plans = %d, want several", len(plans))
	}
	mails := func() (out []sentEvent) {
		for _, ev := range mailsTo(e, "secteam@example.test") {
			if ev.Event.Kind == "plan-needs-approval" {
				t.Fatal("email target still gets one event per plan")
			}
			if ev.Event.Kind == notify.ApprovalsKind {
				out = append(out, ev)
			}
		}
		return
	}
	arrives(t, "one webhook event per plan", func() bool { return len(e.rec.ofKind("plan-needs-approval")) == len(plans) })
	if n := len(mails()); n != 0 {
		t.Fatalf("%d approval mails before the delay", n)
	}
	// Decided before the mail leaves: not listed.
	decided := str(plans[0], "id")
	admin.want("POST", "/plans/"+decided+"/reject", map[string]any{"reason": "not now"}, http.StatusOK)
	e.clock.Set(T0.Add(61 * time.Second))
	arrives(t, "approval mail", func() bool { return len(mails()) == 1 })
	subject, body := notify.Compose(mails()[0].Event)
	if !strings.Contains(subject, "승인할 패치 계획") || strings.Contains(body, "(#"+decided+")") {
		t.Errorf("subject %q, or a decided plan is listed:\n%s", subject, body)
	}
	for _, p := range plans[1:] {
		if strings.Count(body, "(#"+str(p, "id")+")") != 1 {
			t.Errorf("plan %s not listed once:\n%s", str(p, "id"), body)
		}
	}
	if u, h := strings.Index(body, "[긴급]"), strings.Index(body, "[높음]"); u < 0 || h < 0 || u > h || strings.LastIndex(body, "[긴급]") > h {
		t.Errorf("urgent plans must come first:\n%s", body)
	}
	e.clock.Set(T0.Add(10 * time.Minute))
	time.Sleep(6 * time.Second)
	if n := len(mails()); n != 1 {
		t.Errorf("%d approval mails, want 1", n)
	}
}

// One readable message for the officer, on email and Slack, and the webhook
// still gets its separate events without the additions for people.
func TestUrgentMessageForOfficerIsBatched(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	setTargets(t, admin,
		map[string]any{"kind": "webhook", "lang": "en", "url": "https://hooks.example.test"},
		map[string]any{"kind": "slack", "lang": "ko", "url": "https://hooks.slack.example.test/x"},
		map[string]any{"kind": "email", "lang": "en", "smtp": "smtp.example.test:587", "from": "scve@example.test", "to": "secteam@example.test"})
	for _, n := range []string{"web-1", "web-2"} {
		e.sendInventory(e.enroll(admin, "web"), debian12, machineOf(n), n+".example.test")
	}
	of := func(target, kind string) (out []sentEvent) {
		for _, ev := range e.rec.ofKind(kind) {
			if ev.Target.Kind == target {
				out = append(out, ev)
			}
		}
		return
	}
	arrives(t, "webhook events", func() bool { return mentions(of("webhook", "new_urgent"), "CVE-2026-90002") == 4 })
	if n := len(of("email", "new_urgent")) + len(of("slack", "new_urgent")); n != 0 {
		t.Fatalf("%d messages to people before the delay", n)
	}
	e.clock.Set(T0.Add(61 * time.Second))
	arrives(t, "messages", func() bool { return len(of("email", "new_urgent")) == 1 && len(of("slack", "new_urgent")) == 1 })
	_, body := notify.Compose(of("email", "new_urgent")[0].Event)
	for _, want := range []string{"Upgrades: 1 · Hosts: 2\n" + ownerPublicURL + "/today", "- glibc 2.36-9+deb12u7 → 2.36-9+deb12u8 (Debian:12)", "web-1.example.test, web-2.example.test", "To do: "} {
		if !strings.Contains(body, want) {
			t.Errorf("mail lacks %q:\n%s", want, body)
		}
	}
	// Overdue: again one message, and only once.
	e.clock.Set(T0.Add(25 * time.Hour))
	rematch(t, e)
	e.clock.Set(T0.Add(25*time.Hour + 61*time.Second))
	arrives(t, "past due message", func() bool { return len(of("email", "past_due")) == 1 })
	if _, body = notify.Compose(of("email", "past_due")[0].Event); !strings.Contains(body, "CVE-2026-90002") {
		t.Errorf("past due mail:\n%s", body)
	}
	for _, ev := range e.rec.events() {
		if ev.Target.Kind == "webhook" && (ev.Event.Server != "" || ev.Event.Kind == notify.ApprovalsKind) {
			t.Errorf("webhook got a message for people: %+v", ev.Event)
		}
	}
	time.Sleep(6 * time.Second)
	if a, b := len(of("email", "new_urgent")), len(of("email", "past_due")); a != 1 || b != 1 {
		t.Errorf("mails: %d new urgent, %d past due; want 1 and 1", a, b)
	}
}

// Fixed before the message leaves: nothing to tell.
func TestUrgentMessageDropsFixedFindings(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	cfg := e.enroll(admin, "web")
	e.sendInventory(cfg, debian12, mH1, nH1)
	e.sendInventory(cfg, upgradedDebian12(t), mH1, nH1)
	e.clock.Set(T0.Add(5 * time.Minute))
	time.Sleep(6 * time.Second)
	settle(e)
	if n := len(e.rec.ofKind("new_urgent")); n != 0 {
		t.Errorf("%d messages about fixed findings", n)
	}
}

func TestFirstTeamAddressMailsBacklog(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	mailTarget(t, admin, "en")
	team := teamWith(t, admin, "web", "")
	e.sendInventory(e.enroll(admin, "web"), debian12, mH1, nH1)
	assign(admin, admin.hostIDByMachine(mH1), jsonID(team))
	admin.want("PATCH", "/teams/"+team, map[string]any{"email": "web-ops@example.com"}, http.StatusOK)
	admin.want("PATCH", "/teams/"+team, map[string]any{"name": "web2"}, http.StatusOK)
	e.clock.Set(T0.Add(61 * time.Second))
	arrives(t, "backlog mail", func() bool { return len(mailsTo(e, "web-ops@example.com")) == 1 })
}
