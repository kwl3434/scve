package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/notify"
)

func (q *request) ownerAddress(raw string) string {
	addr := strings.TrimSpace(raw)
	if !strings.ContainsAny(raw, "\r\n,") && utf8.RuneCountInString(addr) <= 254 {
		if addr == "" {
			return ""
		}
		if a, err := mail.ParseAddress(addr); err == nil && a.Name == "" && a.Address == addr {
			return addr
		}
	}
	q.errorCode = "invalid_email"
	fail(400)
	return ""
}

func (q *request) emailTarget() (int, notify.Target) {
	for i, t := range q.settings().Targets {
		if t.Kind == "email" {
			return i, t
		}
	}
	return -1, notify.Target{}
}

// A resumed TLS session has no handshake chain. The manager serves a single
// certificate, including when the administrator supplied the certificate files.
func (q *request) fingerprint() string {
	var chain [][]byte
	if q.TLS != nil {
		chain = q.TLS.LocalCertificate
	}
	if len(chain) == 0 {
		s, _ := q.Context().Value(http.ServerContextKey).(*http.Server)
		if s != nil && s.TLSConfig != nil && len(s.TLSConfig.Certificates) == 1 {
			chain = s.TLSConfig.Certificates[0].Certificate
		}
	}
	if len(chain) == 0 {
		q.errorCode = "certificate_required"
		fail(400)
	}
	sum := sha256.Sum256(chain[0])
	return hex.EncodeToString(sum[:])
}

type enrollmentMail struct {
	target  notify.Target
	payload notify.Enrollment
	id      int64
}

func (q *request) newEnrollment(group, email string) object {
	expiry := stamp(q.now.Add(24 * time.Hour))
	if email == "" {
		return q.issue("enroll", "agent", group, expiry)
	}
	if strings.TrimSpace(q.PublicURL) == "" {
		q.errorCode = "public_url_required"
		fail(400)
	}
	i, t := q.emailTarget()
	if i < 0 {
		q.errorCode = "email_target_required"
		fail(400)
	}
	t.To = email
	fp := q.fingerprint()
	// An enrollment with no expiry cannot be exchanged. Activate the hash
	// only after SMTP accepts the message, even if the manager is interrupted.
	result := q.issue("enroll", "agent", group, nil)
	result["expires_at"], result["emailed_to"] = expiry, email
	q.pendingMail = &enrollmentMail{target: t, id: result["id"].(int64), payload: notify.Enrollment{
		Token: result["token"].(string), Server: q.PublicURL, Group: group, Fingerprint: fp, Expires: expiry,
	}}
	return result
}

// Run outside the serialized database transaction. Never propagate SMTP
// errors or tie removal of the inactive credential to the HTTP client.
func (q *request) sendEnrollment() error {
	m := q.pendingMail
	ctx, cancel := context.WithTimeout(q.Context(), 30*time.Second)
	defer cancel()
	err := q.Notifier.Send(ctx, m.target, notify.Event{Kind: notify.EnrollmentKind, Lang: m.target.Lang, Payload: m.payload})
	if err != nil {
		if cleanup := q.transaction(context.Background(), func(tx *request) {
			tx.exec("DELETE FROM tokens WHERE id=?", m.id)
		}); cleanup != nil {
			return cleanup
		}
		q.errorCode = "email_failed"
		return failure(502)
	}
	return q.transaction(context.Background(), func(tx *request) {
		if tx.one("UPDATE tokens SET expires_at=? WHERE id=? RETURNING id", m.payload.Expires, m.id) == nil {
			fail(409) // Revoked while SMTP was in progress.
		}
		tx.record(q.actor, q.via, "token-emailed", "tokens", jsonText(object{"email": m.target.To, "group": m.payload.Group}))
	})
}

// Only queue references. Resolve recipients, ownership, exceptions and plan
// state again on each attempt, so a retry cannot expose another team's data.
type urgentKey struct {
	host            int64
	pkg, cve, first string
}

func (q *request) queueOwnerMail() {
	byHost := map[int64][]urgentKey{}
	for _, k := range q.newUrgent {
		byHost[k.host] = append(byHost[k.host], k)
	}
	teams := map[int64][]urgentKey{}
	for host, keys := range byHost {
		r := q.one("SELECT t.id FROM teams t JOIN hosts h ON h.owner_team_id=t.id WHERE h.id=? AND t.email<>''", host)
		if r != nil {
			id := number(r["id"])
			teams[id] = append(teams[id], keys...)
		}
	}
	i, t := q.emailTarget()
	for id, keys := range teams {
		action := "owner-urgent-queued"
		meta := object{"team_id": id, "count": len(keys)}
		if i < 0 {
			action = "email_target_required"
		} else {
			delivery := q.enqueue(i, notify.Event{Kind: notify.UrgentKind, Lang: t.Lang, Payload: meta})
			// The markers live only as long as the pending delivery. A later
			// recurrence has a different first_seen and is a separate event.
			for _, k := range keys {
				q.exec("INSERT INTO owner_urgent VALUES(?,?,?,?,?)", delivery, k.host, k.pkg, k.cve, k.first)
			}
		}
		q.record("system", "api", action, fmt.Sprintf("teams/%d", id), jsonText(meta))
	}
}

func (q *request) prepareOwnerMail(delivery string, target *notify.Target, event *notify.Event) bool {
	team := q.one(`SELECT t.id,t.email FROM teams t JOIN deliveries d
		ON t.id=json_extract(d.event,'$.payload.team_id') WHERE d.id=?`, delivery)
	target.To = team["email"]
	if target.Kind != "email" || target.To == "" {
		return false
	}
	external := q.patchPolicy().External
	report := notify.UrgentReport{Server: q.PublicURL}
	var item *notify.UrgentRow
	var lastCVE string
	found := false
	for _, r := range q.rows(`SELECT f.data,h.hostname,h.group_name,p.id,p.state,
		u.delivery_id IS NOT NULL AS fresh,
		coalesce(nullif(f.source,''),f.package) AS pkg
		FROM hosts h JOIN findings f ON f.host_id=h.id
		LEFT JOIN owner_urgent u ON u.delivery_id=? AND u.host_id=f.host_id
		  AND u.package=f.package AND u.cve_id=f.cve_id AND u.first_seen=f.first_seen
		LEFT JOIN plans p ON p.group_name=h.group_name AND p.ecosystem=h.ecosystem
		  AND p.package=coalesce(nullif(f.source,''),f.package)
		  AND p.state IN ('needs-approval','approved','running')
		  AND EXISTS (SELECT 1 FROM plan_hosts ph WHERE ph.plan_id=p.id AND ph.host_id=h.id)
		WHERE h.owner_team_id=? AND f.status='open' AND f.priority='urgent'
		ORDER BY h.hostname,h.id,pkg,f.fixed_version,f.cve_id,fresh DESC,f.package`, delivery, team["id"]) {
		f := readFinding(r)
		if item == nil || f.Host != item.HostID || item.Package != r["pkg"] || item.Fixed != f.FixedVersion {
			report.Rows = append(report.Rows, notify.UrgentRow{HostID: f.Host, Host: r["hostname"], Group: r["group_name"],
				Package: r["pkg"], Fixed: f.FixedVersion, Installed: f.InstalledVersion, Due: f.Due,
				Plan: r["id"], State: r["state"]})
			lastCVE = ""
			item = &report.Rows[len(report.Rows)-1]
		}
		if f.Due.Before(item.Due) {
			item.Due = f.Due
		}
		item.KEV = item.KEV || f.KEV
		item.Import = item.Import || f.Fix == "needs-import" || f.Fix == "fixable-external" && !external
		// Multiple installed binaries may share one source upgrade and CVE.
		if f.CVE == lastCVE {
			continue
		}
		lastCVE = f.CVE
		if r["fresh"] == "1" {
			found = true
			item.NewCVEs = append(item.NewCVEs, f.CVE)
		} else {
			item.CVEs = append(item.CVEs, f.CVE)
		}
	}
	event.Payload = report
	return found
}
