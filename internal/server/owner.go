package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/i18n"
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
		logf("cannot send the enrollment mail: %v", err)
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
	place           string
}

// mailDelay collects what belongs in one mail: several servers given to a team
// one after another, or the plans of several inventories. It counts from the
// first item, so a steady stream cannot postpone the mail.
const mailDelay = time.Minute

// waiting finds a queued mail that can still take more items. Only one that is
// not due yet qualifies: a due one may already be on its way.
func (q *request) waiting(target int, kind string, team int64) row {
	return q.one(`SELECT id,event,attempts FROM deliveries WHERE target=? AND retry_at>?
		AND json_extract(event,'$.kind')=? AND coalesce(json_extract(event,'$.payload.team_id'),0)=? ORDER BY id LIMIT 1`,
		target, q.now.Unix(), kind, team)
}

func (q *request) enqueueLater(target int, e notify.Event) int64 {
	id := q.enqueue(target, e)
	q.exec("UPDATE deliveries SET retry_at=? WHERE id=?", q.now.Add(mailDelay).Unix(), id)
	return id
}

// handOver tells a host's new owner team about urgent findings that were
// found, and announced, before the team was responsible for the host.
func (q *request) handOver(host string) {
	for _, r := range q.rows("SELECT data FROM findings WHERE host_id=? AND status='open' AND priority='urgent'", host) {
		f := readFinding(r)
		q.newUrgent = append(q.newUrgent, urgentKey{f.Host, f.Package, f.CVE, stamp(f.First), f.place()})
	}
	q.assigned = true
}

func (q *request) queueApproval(target int, lang string, plan int64) {
	type payload struct {
		Plans []int64 `json:"plan_ids"`
	}
	e := notify.Event{Kind: notify.ApprovalsKind, Lang: lang, Payload: payload{[]int64{plan}}}
	r := q.waiting(target, e.Kind, 0)
	if r == nil {
		q.enqueueLater(target, e)
		return
	}
	var queued struct {
		Payload payload `json:"payload"`
	}
	check(json.Unmarshal([]byte(r["event"]), &queued))
	if !slices.Contains(queued.Payload.Plans, plan) {
		queued.Payload.Plans = append(queued.Payload.Plans, plan)
	}
	e.Payload = queued.Payload
	q.exec("UPDATE deliveries SET event=? WHERE id=?", jsonText(e), r["id"])
}

// queueFinding collects findings for the security officer, like the plans.
func (q *request) queueFinding(target int, lang, kind string, f finding) {
	key := fmt.Sprint(target, " ", kind)
	id, ok := q.batches[key]
	if !ok {
		if r := q.waiting(target, kind, 0); r != nil {
			id = number(r["id"])
		} else {
			id = q.enqueueLater(target, notify.Event{Kind: kind, Lang: lang, Payload: object{}})
		}
		if q.batches == nil {
			q.batches = map[string]int64{}
		}
		q.batches[key] = id
	}
	q.exec("INSERT OR REPLACE INTO owner_urgent(delivery_id,host_id,package,cve_id,first_seen,place) VALUES(?,?,?,?,?,?)", id, f.Host, f.Package, f.CVE, stamp(f.First), f.place())
}

// One entry per upgrade and plan. Findings fixed, excepted or downgraded
// before the message leaves are dropped.
func (q *request) prepareFindings(delivery string, event *notify.Event) bool {
	external := q.patchPolicy().External
	var report notify.FindingReport
	at := map[string]int{}
	for _, r := range q.rows(`SELECT f.data,h.hostname,h.ecosystem,p.id,p.state,coalesce(nullif(f.source,''),f.package) AS pkg
		FROM owner_urgent u JOIN findings f ON f.host_id=u.host_id AND f.place=u.place AND f.package=u.package AND f.cve_id=u.cve_id AND f.first_seen=u.first_seen
		JOIN hosts h ON h.id=f.host_id
		LEFT JOIN plans p ON f.place='' AND p.group_name=h.group_name AND p.ecosystem=h.ecosystem
		  AND p.package=coalesce(nullif(f.source,''),f.package)
		  AND p.state IN ('needs-approval','approved','running')
		  AND EXISTS (SELECT 1 FROM plan_hosts ph WHERE ph.plan_id=p.id AND ph.host_id=h.id)
		WHERE u.delivery_id=? AND f.status='open' AND (?<>'new_urgent' OR f.priority='urgent')
		ORDER BY h.hostname,h.id,f.cve_id`, delivery, event.Kind) {
		f := readFinding(r)
		key := strings.Join([]string{f.Eco, r["pkg"], f.InstalledVersion, f.FixedVersion, r["id"], f.where()}, "\x00")
		i, ok := at[key]
		if !ok {
			i = len(report.Rows)
			at[key] = i
			report.Rows = append(report.Rows, notify.FindingRow{Ecosystem: f.Eco, UrgentRow: notify.UrgentRow{Where: f.where(),
				Package: r["pkg"], Installed: f.InstalledVersion, Fixed: f.FixedVersion, Due: f.Due, Plan: r["id"], State: r["state"]}})
		}
		row := &report.Rows[i]
		if !slices.Contains(row.Hosts, r["hostname"]) {
			row.Hosts = append(row.Hosts, r["hostname"])
		}
		if !slices.Contains(row.CVEs, f.CVE) {
			row.CVEs = append(row.CVEs, f.CVE)
		}
		if f.Due.Before(row.Due) {
			row.Due = f.Due
		}
		row.KEV = row.KEV || f.KEV
		row.Import = row.Import || f.Fix == "needs-import" || f.Fix == "fixable-external" && !external
	}
	slices.SortStableFunc(report.Rows, func(a, b notify.FindingRow) int {
		return cmp.Or(a.Due.Compare(b.Due), strings.Compare(a.Package, b.Package))
	})
	event.Payload = report
	return len(report.Rows) > 0
}

// queueIncident adds what a person needs to the public event: the host's name
// and why it failed, in the target's language.
func (q *request) queueIncident(target int, lang, kind string, payload object) {
	p := maps.Clone(payload)
	if host, ok := p["host_id"].(int64); ok {
		p["hostname"] = q.one("SELECT hostname FROM hosts WHERE id=?", host)["hostname"]
		causes := []string{}
		for _, r := range q.rows(`SELECT e.detail_key,e.params,e.detail FROM job_events e JOIN plan_hosts ph ON ph.job_id=e.job_id
			WHERE ph.plan_id=? AND ph.host_id=? AND e.status='failed' ORDER BY e.time,e.rowid LIMIT 3`, p["plan_id"], host) {
			var params []string
			text := r["detail"]
			if r["detail_key"] != "" && json.Unmarshal([]byte(cmp.Or(r["params"], "[]")), &params) == nil {
				args := make([]any, len(params))
				for i, v := range params {
					args[i] = v
				}
				if s := i18n.T(lang, r["detail_key"], args...); s != r["detail_key"] && !strings.Contains(s, "%!") {
					text = s
				}
			}
			if text != "" && !slices.Contains(causes, text) {
				causes = append(causes, text)
			}
		}
		p["causes"] = causes
		// The halt of the same rollout says that the host was rolled back.
		key := fmt.Sprint(target, " ", p["plan_id"], " ", host)
		if id := q.rolledBack[key]; id != 0 && kind == "rollout-halted" {
			q.exec("DELETE FROM deliveries WHERE id=?", id)
		}
		if kind == "host-rolled-back" {
			if q.rolledBack == nil {
				q.rolledBack = map[string]int64{}
			}
			defer func() { q.rolledBack[key] = number(q.one("SELECT max(id) AS id FROM deliveries")["id"]) }()
		}
	}
	q.enqueue(target, notify.Event{Kind: kind, Lang: lang, Payload: p})
}

// Read the plans again when the mail leaves: some may be decided by then.
func (q *request) prepareApprovals(target *notify.Target, event *notify.Event) bool {
	ids := map[int64]bool{}
	if p, ok := event.Payload.(map[string]any); ok {
		list, _ := p["plan_ids"].([]any)
		for _, v := range list {
			n, _ := v.(float64)
			ids[int64(n)] = true
		}
	}
	report := notify.ApprovalReport{Server: q.PublicURL}
	for _, p := range q.rows(`SELECT id,group_name,package,target_version,priority FROM plans WHERE state='needs-approval'
		ORDER BY CASE priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,group_name,package,id`) {
		report.Waiting++
		if !ids[number(p["id"])] {
			continue
		}
		plan := notify.ApprovalRow{Plan: p["id"], Priority: p["priority"], Group: p["group_name"], Package: p["package"], Target: p["target_version"]}
		for _, h := range q.rows("SELECT h.hostname FROM plan_hosts ph JOIN hosts h ON h.id=ph.host_id WHERE ph.plan_id=? ORDER BY ph.ring,h.hostname", p["id"]) {
			plan.Hosts = append(plan.Hosts, h["hostname"])
		}
		for _, r := range q.rows(`SELECT f.data FROM findings f JOIN plan_hosts ph ON ph.host_id=f.host_id
			WHERE ph.plan_id=? AND f.place='' AND f.status='open' AND coalesce(nullif(f.source,''),f.package)=?`, p["id"], p["package"]) {
			f := readFinding(r)
			plan.KEV = plan.KEV || f.KEV
			if plan.Due.IsZero() || f.Due.Before(plan.Due) {
				plan.Due = f.Due
			}
		}
		report.Rows = append(report.Rows, plan)
	}
	event.Payload = report
	return target.ForPeople() && len(report.Rows) > 0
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
			e := notify.Event{Kind: notify.UrgentKind, Lang: t.Lang, Payload: meta}
			var delivery int64
			switch r := q.waiting(i, e.Kind, id); {
			case r != nil:
				delivery = number(r["id"])
				// A newly found urgent issue does not wait for more servers to
				// be assigned. After a failure, keep the retry schedule.
				if !q.assigned && r["attempts"] == "0" {
					q.exec("UPDATE deliveries SET retry_at=0 WHERE id=?", delivery)
					q.queued = true
				}
			case q.assigned:
				delivery = q.enqueueLater(i, e)
			default:
				delivery = q.enqueue(i, e)
			}
			// The markers live only as long as the pending delivery. A later
			// recurrence has a different first_seen and is a separate event.
			for _, k := range keys {
				q.exec("INSERT OR REPLACE INTO owner_urgent(delivery_id,host_id,package,cve_id,first_seen,place) VALUES(?,?,?,?,?,?)", delivery, k.host, k.pkg, k.cve, k.first, k.place)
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
		LEFT JOIN owner_urgent u ON u.delivery_id=? AND u.host_id=f.host_id AND u.place=f.place
		  AND u.package=f.package AND u.cve_id=f.cve_id AND u.first_seen=f.first_seen
		LEFT JOIN plans p ON f.place='' AND p.group_name=h.group_name AND p.ecosystem=h.ecosystem
		  AND p.package=coalesce(nullif(f.source,''),f.package)
		  AND p.state IN ('needs-approval','approved','running')
		  AND EXISTS (SELECT 1 FROM plan_hosts ph WHERE ph.plan_id=p.id AND ph.host_id=h.id)
		WHERE h.owner_team_id=? AND f.status='open' AND f.priority='urgent'
		ORDER BY h.hostname,h.id,f.place,pkg,f.fixed_version,f.cve_id,fresh DESC,f.package`, delivery, team["id"]) {
		f := readFinding(r)
		if item == nil || f.Host != item.HostID || item.Package != r["pkg"] || item.Fixed != f.FixedVersion || item.Where != f.where() {
			report.Rows = append(report.Rows, notify.UrgentRow{HostID: f.Host, Host: r["hostname"], Group: r["group_name"], Where: f.where(),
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
