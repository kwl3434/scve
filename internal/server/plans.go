package server

import (
	"cmp"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/rollout"
)

// optional decodes a body only when one was sent.
func (q *request) optional(v any) {
	if q.ContentLength != 0 {
		q.decode(v)
	}
}

// GET /policy (all roles), PUT /policy (admin). An invalid policy is a 400
// and nothing changes.
func (q *request) policyAPI() any {
	switch q.Method {
	case "GET":
		return q.patchPolicy()
	case "PUT":
		if q.role != "admin" || q.via != "ui" {
			fail(403)
		}
		b, err := io.ReadAll(q.Body)
		if err != nil {
			fail(bodyError(err))
		}
		p, err := rollout.ParsePolicy(b)
		if err != nil {
			fail(400)
		}
		q.set("patch_policy", jsonText(p))
		q.auditDetail = object{"policy": p}
		q.rollout()
		return p
	}
	fail(405)
	return nil
}

// planRow returns the plan of q.id. A remediator sees only plans with at least
// one host of their teams (others are 404) and changes only plans whose hosts
// all belong to their teams (403).
func (q *request) planRow(write bool) row {
	p := q.one("SELECT * FROM plans WHERE id=?", q.id)
	if p == nil {
		fail(404)
	}
	if q.role == "remediator" {
		c := q.one(`SELECT count(*) AS total,
			coalesce(sum(CASE WHEN h.owner_team_id IN (SELECT team_id FROM team_members WHERE user_id=?) THEN 1 ELSE 0 END),0) AS own
			FROM plan_members h WHERE h.plan_id=?`, q.uid, q.id)
		own, total := number(c["own"]), number(c["total"])
		if own == 0 {
			fail(404)
		}
		if write && own != total {
			fail(403)
		}
	}
	return p
}

func (q *request) planView(p row, detail bool) object {
	id := p["id"]
	o := object{"id": number(id), "group": p["group_name"]}
	for _, k := range []string{"ecosystem", "package", "target_version", "priority", "state", "reason", "created_at", "approved_by", "approved_at", "start_after", "updated_at"} {
		o[k] = p[k]
	}
	if p["approved_by_kind"] != "" {
		o["approved_by_kind"] = p["approved_by_kind"]
	}
	if p["approved_by_user_id"] != "" {
		o["approved_by_user_id"] = number(p["approved_by_user_id"])
	}
	hosts := q.rows(`SELECT h.host_id,h.hostname,h.ring,h.state,h.reason,h.job_id,h.tx_id,h.updated_at,
		live.auto_updates,ph.targets FROM plan_members h
		LEFT JOIN hosts live ON live.id=h.host_id
		LEFT JOIN plan_hosts ph ON ph.plan_id=h.plan_id AND ph.host_id=h.host_id
		WHERE h.plan_id=? AND `+visible+` ORDER BY h.ring,h.host_id`, id, q.role, q.uid)
	members := objects(hosts, "host_id", "ring")
	notes := []string{}
	rings := [][]int64{}
	vis := make(map[int64]bool, len(hosts))
	for i, h := range hosts {
		names := autoUpdates(h)
		members[i]["auto_updates"] = names
		if len(names) != 0 && len(notes) == 0 {
			notes = append(notes, "plan.note.autoUpdates")
		}
		members[i]["targets"] = json.RawMessage(cmp.Or(h["targets"], "[]"))
		hid := number(h["host_id"])
		vis[hid] = true
		r := int(number(h["ring"]))
		for len(rings) <= r {
			rings = append(rings, []int64{})
		}
		rings[r] = append(rings[r], hid)
	}
	o["hosts"], o["notes"] = members, notes
	o["rings"] = rings
	if detail {
		events := objects(q.rows(`SELECT e.host_id,e.job_id,e.time,e.step,e.status,e.detail_key,e.params,e.detail FROM plan_events e
			JOIN plan_members h ON h.plan_id=e.plan_id AND h.host_id=e.host_id WHERE e.plan_id=? AND `+visible+` ORDER BY e.seq`, id, q.role, q.uid), "host_id")
		// RFC3339Nano omits trailing zeros, so lexical order would
		// put a whole second after its fractional timestamps.
		slices.SortStableFunc(events, func(a, b object) int { return when(a["time"].(string)).Compare(when(b["time"].(string))) })
		for _, e := range events {
			var params []string
			if s, _ := e["params"].(string); s != "" {
				json.Unmarshal([]byte(s), &params)
			}
			e["params"] = params
		}
		o["events"] = events
		o["holds"] = objects(q.rows(`SELECT x.id,x.host_id,x.package,x.reason,x.created_at FROM plan_holds x JOIN plan_members h ON h.plan_id=x.plan_id AND h.host_id=x.host_id
			WHERE x.plan_id=? AND `+visible+` ORDER BY x.id`, id, q.role, q.uid), "id", "host_id")
		audit := objects(q.rows("SELECT * FROM audit_events WHERE target=? OR target LIKE ? ORDER BY id", "plans/"+id, "plans/"+id+"/%"), "id")
		if q.role == "remediator" {
			audit = filterPlanAudit(audit, vis)
		}
		o["audit"] = audit
	}
	return o
}

// filterPlanAudit removes other teams' host ids and counts from a plan's audit
// trail when a remediator reads a shared plan.
func filterPlanAudit(events []object, vis map[int64]bool) []object {
	out := make([]object, 0, len(events))
	for _, ev := range events {
		d, _ := ev["detail"].(string)
		if d == "" {
			out = append(out, ev)
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(d), &m) != nil || m == nil {
			out = append(out, ev)
			continue
		}
		if v, ok := m["host_id"]; ok {
			if f, ok := v.(float64); !ok || !vis[int64(f)] {
				continue
			}
		}
		changed := false
		if v, ok := m["host_ids"]; ok {
			arr, ok := v.([]any)
			if !ok {
				continue
			}
			var kept []int64
			for _, item := range arr {
				if f, ok := item.(float64); ok && vis[int64(f)] {
					kept = append(kept, int64(f))
				}
			}
			if len(kept) == 0 {
				continue
			}
			m["host_ids"] = kept
			changed = true
		}
		if _, ok := m["hosts"]; ok {
			m["hosts"] = len(vis)
			changed = true
		}
		if changed {
			ev["detail"] = jsonText(m)
		}
		out = append(out, ev)
	}
	return out
}

func (q *request) plans(action string) any {
	if q.id == "" {
		if q.Method != "GET" {
			fail(405)
		}
		query := `SELECT p.* FROM plans p WHERE (? <> 'remediator' OR EXISTS (SELECT 1 FROM plan_members h WHERE h.plan_id=p.id AND ` + visible + `))`
		args := []any{q.role, q.role, q.uid}
		for _, f := range [][2]string{{"state", "p.state"}, {"group", "p.group_name"}} {
			if v, ok := q.URL.Query()[f[0]]; ok && len(v) > 0 && v[0] != "" {
				query += " AND " + f[1] + "=?"
				args = append(args, v[0])
			}
		}
		out := []object{}
		for _, p := range q.rows(query+" ORDER BY p.id DESC", args...) {
			out = append(out, q.planView(p, false))
		}
		return out
	}
	if action == "" {
		if q.Method != "GET" {
			fail(405)
		}
		return q.planView(q.planRow(false), true)
	}
	if q.Method != "POST" {
		fail(405)
	}
	if !slices.Contains([]string{"approve", "reject", "pause", "resume", "stop"}, action) {
		fail(404)
	}
	p := q.planRow(true)
	if q.role != "admin" && q.role != "remediator" {
		fail(403)
	}
	now := stamp(q.now)
	state := p["state"]
	actionReason := ""
	set := func(next string) {
		q.exec("UPDATE plans SET state=?,updated_at=? WHERE id=?", next, now, q.id)
	}
	switch action {
	case "approve":
		var b struct {
			StartAfter *time.Time `json:"start_after"`
		}
		q.optional(&b)
		if state != rollout.PlanNeedsApproval {
			fail(409)
		}
		var after any
		if b.StartAfter != nil {
			after = stamp(*b.StartAfter)
		}
		q.exec("UPDATE plans SET state='approved',approved_by=?,approved_by_uid=?,approved_by_kind='user',approved_by_user_id=?,approved_by_role=?,approved_at=?,start_after=?,updated_at=? WHERE id=?", q.actor, q.uid, q.uid, q.role, now, after, now, q.id)
		q.exec(`UPDATE plan_hosts SET approved_stateful=(SELECT stateful FROM hosts WHERE id=plan_hosts.host_id),
			approved_hold=coalesce((SELECT max(id) FROM holds WHERE host_id=plan_hosts.host_id AND package=?),0)
			WHERE plan_id=?`, p["package"], q.id)
	case "reject":
		var b struct {
			Reason string `json:"reason"`
		}
		q.decode(&b)
		if strings.TrimSpace(b.Reason) == "" {
			fail(400)
		}
		if state != rollout.PlanNeedsApproval && state != rollout.PlanApproved {
			fail(409)
		}
		actionReason = b.Reason
		q.exec("UPDATE plans SET state='rejected',reason=?,updated_at=? WHERE id=?", b.Reason, now, q.id)
	case "pause":
		q.optional(&struct{}{})
		if state != rollout.PlanApproved && state != rollout.PlanRunning {
			fail(409)
		}
		set(rollout.PlanPaused)
	case "resume":
		q.optional(&struct{}{})
		if state != rollout.PlanPaused {
			fail(409)
		}
		next := rollout.PlanApproved
		if q.one("SELECT 1 AS x FROM plan_hosts WHERE plan_id=? AND state NOT IN ('pending','skipped')", q.id) != nil {
			next = rollout.PlanRunning
		}
		set(next)
	case "stop":
		var b struct {
			Reason string `json:"reason"`
		}
		q.optional(&b)
		switch state {
		case rollout.PlanNeedsApproval, rollout.PlanApproved, rollout.PlanRunning, rollout.PlanPaused, rollout.PlanHalted:
		default:
			fail(409)
		}
		actionReason = b.Reason
		q.exec("UPDATE plans SET state='stopped',reason=?,updated_at=? WHERE id=?", b.Reason, now, q.id)
	}
	q.rollout()
	updated := q.one("SELECT * FROM plans WHERE id=?", q.id)
	q.auditDetail = object{
		"plan_id": number(q.id),
		"state":   updated["state"],
		"reason":  actionReason,
	}
	return q.planView(updated, true)
}

// GET /holds (all roles, own hosts for remediators), DELETE /holds/{id} (admin).
func (q *request) holds() any {
	switch q.Method {
	case "GET":
		if q.id != "" {
			fail(404)
		}
		return objects(q.rows(`SELECT x.id,x.host_id,h.hostname,x.package,x.plan_id,x.reason,x.created_at FROM holds x
			JOIN hosts h ON h.id=x.host_id WHERE `+visible+` ORDER BY x.id`, q.role, q.uid), "id", "host_id", "plan_id")
	case "DELETE":
		if q.id == "" {
			fail(405)
		}
		if q.role != "admin" || q.via != "ui" {
			fail(403)
		}
		h := q.one("SELECT id,host_id,package,plan_id FROM holds WHERE id=?", q.id)
		if h == nil {
			fail(404)
		}
		var planID any
		if h["plan_id"] != "" {
			planID = number(h["plan_id"])
		}
		q.auditDetail = object{
			"id":      number(h["id"]),
			"host_id": number(h["host_id"]),
			"package": h["package"],
			"plan_id": planID,
		}
		q.exec("DELETE FROM holds WHERE id=?", q.id)
		q.status = 204
		return nil
	}
	fail(405)
	return nil
}

// GET /emergency-stop (all roles), POST /emergency-stop (admin).
func (q *request) emergency() any {
	switch q.Method {
	case "GET":
		return q.emergencyState()
	case "POST":
		if q.role != "admin" || q.via != "ui" {
			fail(403)
		}
		var b struct {
			On     *bool  `json:"on"`
			Reason string `json:"reason"`
		}
		q.decode(&b)
		if b.On == nil {
			fail(400)
		}
		st := emergencyStop{On: *b.On, Reason: b.Reason, By: q.actor, At: stamp(q.now)}
		q.set("emergency_stop", jsonText(st))
		q.auditDetail = object{"on": st.On, "reason": st.Reason}
		q.notifyAll("emergency-stop", st)
		q.rollout()
		return st
	}
	fail(405)
	return nil
}

var txID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// agentJobs serves the job endpoints to the agent token of one host. Jobs of
// other hosts do not exist for it (404).
func (q *request) agentJobs() any {
	host := number(q.one("SELECT host_id FROM tokens WHERE id=?", q.token)["host_id"])
	rest, ok := strings.CutPrefix(q.path, "agent/jobs")
	if !ok {
		fail(403)
	}
	if rest == "" {
		if q.Method != "GET" {
			fail(405)
		}
		out := []object{}
		if host == 0 {
			return out
		}
		for _, j := range q.rows("SELECT id,document,signature,state FROM jobs WHERE host_id=? AND state IN ('sent','running') ORDER BY issued_at,rowid", host) {
			out = append(out, object{"id": j["id"], "state": j["state"], "job": []byte(j["document"]), "sig": []byte(j["signature"])})
		}
		return out
	}
	id, sub, hasSub := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	if !strings.HasPrefix(rest, "/") || (hasSub && sub == "") || !jobsig.ValidID(id) || host == 0 {
		fail(404)
	}
	j := q.one("SELECT id,plan_id,host_id,state,not_after,document FROM jobs WHERE id=? AND host_id=?", id, host)
	if j == nil {
		fail(404)
	}
	switch {
	case sub == "" && q.Method == "GET":
		return q.claim(j)
	case sub == "events" && q.Method == "POST":
		return q.report(j)
	}
	fail(404)
	return nil
}

// claim answers the agent's last check before Apply. A sent job becomes
// running here, so it can no longer be cancelled; a job is cancelled instead
// when the emergency stop is on, the plan is not running, the group window is
// closed, or start_after is in the future.
func (q *request) claim(j row) any {
	state := j["state"]
	if state == jobSent {
		// A host, hold, or policy may have changed since dispatch.
		q.rollout()
		if current := q.one("SELECT state FROM jobs WHERE id=?", j["id"])["state"]; current != jobSent {
			return object{"id": j["id"], "state": current}
		}
		p := q.one("SELECT group_name,state,start_after FROM plans WHERE id=?", j["plan_id"])
		pol := q.patchPolicy()
		canStart := !q.emergencyState().On &&
			p != nil && p["state"] == rollout.PlanRunning &&
			rollout.InWindow(pol.Groups[p["group_name"]].Window, q.now) &&
			(p["start_after"] == "" || !q.now.Before(when(p["start_after"])))
		switch {
		case !q.now.Before(when(j["not_after"])):
			state = jobExpired
			q.rollout()
		case !canStart:
			state = jobCancelled
			q.exec("UPDATE jobs SET state='cancelled' WHERE id=?", j["id"])
			q.exec("UPDATE plan_hosts SET state='pending',job_id=NULL,updated_at=? WHERE plan_id=? AND host_id=? AND job_id=?", stamp(q.now), j["plan_id"], j["host_id"], j["id"])
			q.record(q.actor, q.via, "job-cancelled", "agent/jobs/"+j["id"], "")
		default:
			state = jobRunning
			q.exec("UPDATE jobs SET state='running' WHERE id=?", j["id"])
			q.exec("UPDATE plan_hosts SET state='running',updated_at=? WHERE plan_id=? AND host_id=? AND job_id=?", stamp(q.now), j["plan_id"], j["host_id"], j["id"])
			q.record(q.actor, q.via, "job-claim", "agent/jobs/"+j["id"], "")
		}
	}
	return object{"id": j["id"], "state": state}
}

// report stores engine events (idempotent by time, step and status) and, with
// a final state, the outcome of the job. Oversized event fields are truncated
// so a final state is never rejected because of event size.
func (q *request) report(j row) any {
	var b agent.Report
	q.decode(&b)
	if b.Tx != "" && !txID.MatchString(b.Tx) {
		fail(400)
	}
	hostState, final := "", b.State != ""
	if final {
		s, ok := finalHostState[b.State]
		if !ok {
			fail(400)
		}
		// Expired and final jobs can receive late or retried events.
		// Their outcome is immutable, even if the report claims success.
		if b.State != "refused" && j["state"] != jobRunning && j["state"] != jobFinal && j["state"] != jobExpired {
			fail(409)
		}
		hostState = s
	}
	for _, e := range b.Events {
		if e.Time.IsZero() || e.Step == "" || e.Status == "" {
			fail(400)
		}
		e = agent.LimitEvent(e)
		var params any
		if len(e.Params) > 0 {
			params = jsonText(e.Params)
		}
		if e.DetailKey == "" {
			e.DetailKey = e.CauseKey
		}
		q.exec("INSERT OR IGNORE INTO job_events(job_id,time,step,status,detail_key,params,detail) VALUES(?,?,?,?,?,?,?)",
			j["id"], stamp(e.Time), e.Step, e.Status, e.DetailKey, params, e.Detail)
	}
	out := object{"id": j["id"], "state": j["state"]}
	if j["state"] == jobCancelled || j["state"] == jobFinal || j["state"] == jobExpired {
		return out // never started, expired, or already final: only the events are kept
	}
	if !final {
		return out
	}
	ph := q.one("SELECT state FROM plan_hosts WHERE plan_id=? AND host_id=? AND job_id=?", j["plan_id"], j["host_id"], j["id"])
	// Older agents included false even when no post-install result was
	// available. A skipped or failed probe may be in an earlier batch.
	if b.State == patch.StateDone && b.RebootRequired != nil && (*b.RebootRequired ||
		q.one(`SELECT 1 FROM job_events WHERE job_id=? AND detail_key IN ('patch.nothing','patch.event.rebootUnknown') LIMIT 1`, j["id"]) == nil) {
		q.exec("UPDATE hosts SET reboot_required=? WHERE id=?", *b.RebootRequired, j["host_id"])
	}
	var tx any
	if b.Tx != "" {
		tx = b.Tx
	}
	q.exec("UPDATE jobs SET state='final' WHERE id=?", j["id"])
	out["state"] = jobFinal
	// The host changed even if its plan row no longer points at this job:
	// record the signed targets so no plan repeats them before the next inventory.
	if hostState == rollout.HostDone {
		q.recordInstalled(j)
	}
	if ph != nil {
		q.exec("UPDATE plan_hosts SET state=?,tx_id=coalesce(?,tx_id),updated_at=? WHERE plan_id=? AND host_id=? AND job_id=?",
			hostState, tx, stamp(q.now), j["plan_id"], j["host_id"], j["id"])
		if hostState == rollout.HostRolledBack {
			ev := q.planSummary(j["plan_id"])
			ev["host_id"], ev["tx"] = number(j["host_id"]), b.Tx
			q.notifyAll("host-rolled-back", ev)
		}
	}
	q.rollout()
	return out
}
