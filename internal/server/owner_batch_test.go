package server_test

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/notify"
)

func TestOwnerBatchDistinctMachines(t *testing.T) {
	e := newOwnerEnv(t, ownerPublicURL)
	admin := e.admin()
	const recipient = "web-ops@example.com"
	setTargets(t, admin,
		map[string]any{"kind": "webhook", "lang": "ko", "url": "https://hooks.example.test"},
		map[string]any{"kind": "email", "lang": "en", "smtp": "first.example.test:587", "from": "scve@example.test", "to": "first@example.test"},
		map[string]any{"kind": "email", "lang": "ja", "smtp": "second.example.test:587", "from": "scve@example.test", "to": "second@example.test"})
	names := []string{"web-1.example.test", "web-2.example.test"}
	_, ids := ownedHosts(t, e, admin, recipient, names...)
	admin.want("POST", "/exceptions", map[string]any{"cve_id": "CVE-2026-90001", "host_id": jsonID(ids[1]),
		"reason": "mitigated", "until": T0.Add(7 * 24 * time.Hour).Format(time.RFC3339)}, http.StatusCreated)
	// Use a third machine ID. Re-enrolling an existing machine would transfer
	// one of the web hosts to the team with no email.
	dbTeam := admin.want("POST", "/teams", map[string]any{"name": "db"}, http.StatusCreated)
	e.sendInventory(e.enroll(admin, "db"), debian12, mH1, "db.example.test")
	admin.want("PATCH", "/hosts/"+admin.hostIDByMachine(mH1),
		map[string]any{"owner_team_id": jsonID(str(asMap(t, dbTeam.body), "id"))}, http.StatusOK)

	for i, name := range names {
		machine := machineOf(name)
		e.sendInventory(e.enroll(admin, "web"), debian12, machine, name)
		eventually(t, "one owner message per inventory", func() bool { return len(mailsTo(e, recipient)) == i+1 })
	}
	e.clock.Set(T0.Add(time.Hour))
	importVulnDB(t, filepath.Join(e.dataDir, "vulndb"), kevWith(t, "CVE-2026-90001", "CVE-2026-90010"))
	rematch(t, e)
	eventually(t, "one owner message for both hosts", func() bool { return len(mailsTo(e, recipient)) >= 3 })
	rematch(t, e)
	settle(e)
	mails := mailsTo(e, recipient)
	if len(mails) != 3 {
		t.Fatalf("got %d team messages, want 3", len(mails))
	}
	m := mails[2]
	if m.Target.SMTP != "first.example.test:587" || m.Event.Lang != "en" {
		t.Fatal("did not use the first email target")
	}
	_, body := notify.Compose(m.Event)
	for _, want := range []string{"Hosts: 2", "Urgent rows: 4", "New rows: 3", "NEW CVE-2026-90001", "NEW CVE-2026-90010",
		"glibc", "openssl", names[0], names[1], "Group: web", "KEV: yes", ownerPublicURL + "/#/today"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in owner report", want)
		}
	}
	if strings.Contains(body, "db.example.test") || strings.Count(body, "CVE-2026-90001") != 1 ||
		strings.Count(body, "CVE-2026-90002") != 2 || strings.Contains(body, "NEW CVE-2026-90002") {
		t.Error("incorrect team, exception, deduplication or new finding marker")
	}
}
