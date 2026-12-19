package server

// M3b server rollouts (review-input/m3-patch.md, "M3b — Server rollouts"):
// plans are derived from open findings, split into rings and driven by the
// pure decision logic of internal/rollout. Jobs are signed with the server
// key; agents run them only through the M3a engine.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/rollout"
)

// Job states (table jobs).
const (
	jobSent      = "sent"
	jobRunning   = "running"
	jobFinal     = "final"
	jobCancelled = "cancelled"
	jobExpired   = "expired"
)

// defaultSoak is sent when the policy leaves the soak to the engine: the M3a
// default of 5 minutes, written out because a job always names its soak.
const defaultSoak = "5m"

// reasonNotEnabled marks hosts that cannot take jobs (allow_patch false,
// engine none, or agent older than M3b).
const reasonNotEnabled = "patch.reason.notEnabled"

// Plans the tick still drives. Stopped plans are only visited while they have
// unsent jobs to cancel.
const activePlans = `('needs-approval','approved','running','paused','halted')`

// A plan in one of these states blocks a new plan for the same group,
// package and target version: an officer rejected or stopped it, or it is
// still open.
const blockingPlans = `('needs-approval','approved','running','paused','halted','rejected','stopped')`

// finalHostState maps the final M3a transaction state an agent reports to the
// host state inside the plan.
var finalHostState = map[string]string{
	"done":               rollout.HostDone,
	"rolled-back":        rollout.HostRolledBack,
	"rollback-failed":    rollout.HostFailed,
	"failed-needs-human": rollout.HostFailed,
	"refused":            rollout.HostRefused,
	"unhealthy-before":   rollout.HostRefused,
	"aborted":            rollout.HostRefused,
}

var priorityRank = map[string]int{"normal": 1, "high": 2, "urgent": 3}

// planKey is one plan's group and package within an ecosystem; the target
// version completes the upgrade key.
type planKey struct{ group, eco, pkg string }

// need is what the open findings ask for one planKey: the newest fixing
// version, the highest priority and, per host, the binary packages to move.
type need struct {
	target   string
	priority string
	hosts    map[int64]*hostNeed
}

type hostNeed struct {
	pkgs     map[string]bool
	external bool // some finding is fixable only from an external repository
}

func rpmFamily(eco string) bool {
	f, _, _ := strings.Cut(eco, ":")
	return f == "Rocky Linux" || f == "AlmaLinux" || f == "Red Hat"
}

// newer reports whether version a is newer than b in the ecosystem.
func newer(eco, a, b string) bool {
	if b == "" {
		return a != ""
	}
	c, err := match.CompareVersions(eco, a, b)
	if err != nil {
		return a > b
	}
	return c > 0
}

// patchPolicy returns the stored patch policy with defaults filled in.
func (q *request) patchPolicy() rollout.Policy {
	if r := q.one("SELECT value FROM settings WHERE key='patch_policy'"); r != nil {
		if p, err := rollout.ParsePolicy([]byte(r["value"])); err == nil {
			return p
		}
	}
	return rollout.Policy{}.WithDefaults()
}

type emergencyStop struct {
	On     bool   `json:"on"`
	Reason string `json:"reason"`
	By     string `json:"by"`
	At     string `json:"at"`
}

func (q *request) emergencyState() emergencyStop {
	var st emergencyStop
	if r := q.one("SELECT value FROM settings WHERE key='emergency_stop'"); r != nil {
		check(json.Unmarshal([]byte(r["value"]), &st))
	}
	return st
}

// notifyAll queues one event per notification target.
func (q *request) notifyAll(kind string, payload any) {
	for i, t := range q.settings().Targets {
		q.enqueue(i, notify.Event{Kind: kind, Lang: t.Lang, Payload: payload})
	}
}

// desired groups the open, fixable findings by plan key. Findings fixable only
// from external repositories count only when the policy allows them.
func (q *request) desired(pol rollout.Policy) map[planKey]*need {
	out := map[planKey]*need{}
	for _, r := range q.rows("SELECT f.data,coalesce(h.group_name,'') AS grp FROM findings f JOIN hosts h ON h.id=f.host_id WHERE f.status='open' ORDER BY f.host_id,f.package,f.cve_id") {
		f := readFinding(r)
		if f.FixedVersion == "" {
			continue
		}
		external := false
		switch f.Fix {
		case "fixable-internal":
		case "fixable-external":
			if !pol.External {
				continue
			}
			external = true
		default:
			continue
		}
		k := planKey{r["grp"], f.Eco, cmp.Or(f.Source, f.Package)}
		n := out[k]
		if n == nil {
			n = &need{hosts: map[int64]*hostNeed{}}
			out[k] = n
		}
		if newer(f.Eco, f.FixedVersion, n.target) {
			n.target = f.FixedVersion
		}
		if priorityRank[f.Priority] > priorityRank[n.priority] {
			n.priority = f.Priority
		}
		h := n.hosts[f.Host]
		if h == nil {
			h = &hostNeed{pkgs: map[string]bool{}}
			n.hosts[f.Host] = h
		}
		h.pkgs[f.Package] = true
		h.external = h.external || external
	}
	return out
}

// needsHuman: the host reports stateful or allow_patch false, or a hold exists
// for the host and package.
func (q *request) needsHuman(host int64, pkg string) bool {
	h := q.one("SELECT allow_patch,stateful FROM hosts WHERE id=?", host)
	return h == nil || h["allow_patch"] != "1" || h["stateful"] == "1" ||
		q.one("SELECT id FROM holds WHERE host_id=? AND package=?", host, pkg) != nil
}

// canTakeJobs reports whether a host can receive and run signed jobs.
// Hosts with allow_patch false, engine none, or agents older than M3b cannot.
func (q *request) canTakeJobs(host int64) bool {
	h := q.one("SELECT allow_patch,engine FROM hosts WHERE id=?", host)
	return h != nil && h["allow_patch"] == "1" && h["engine"] != "" && h["engine"] != "none"
}

// remediatorNeedsReapproval reports whether a plan approved by a remediator
// must return to needs-approval because a joining host does not belong to that
// remediator's teams. Approvals by an admin or by policy are unaffected.
// If the approving remediator account was deleted (approved_by_uid is NULL),
// team ownership can no longer be verified so re-approval is required.
func (q *request) remediatorNeedsReapproval(p row, host int64) bool {
	switch p["state"] {
	case rollout.PlanApproved, rollout.PlanRunning, rollout.PlanPaused:
	default:
		return false
	}
	if p["approved_by"] == "" || p["approved_by"] == "policy" {
		return false
	}
	if role := p["approved_by_role"]; role != "" {
		if role != "remediator" {
			return false
		}
		if p["approved_by_uid"] == "" {
			return true
		}
		own := q.one(`SELECT 1 AS x FROM hosts h WHERE h.id=? AND h.owner_team_id IN (SELECT team_id FROM team_members WHERE user_id=?)`, host, p["approved_by_uid"])
		return own == nil
	}
	var u row
	if p["approved_by_uid"] != "" {
		u = q.one("SELECT id,role FROM users WHERE id=?", p["approved_by_uid"])
	} else {
		u = q.one("SELECT id,role FROM users WHERE name=?", p["approved_by"])
	}
	if u == nil {
		return true
	}
	if u["role"] != "remediator" {
		return false
	}
	own := q.one(`SELECT 1 AS x FROM hosts h WHERE h.id=? AND h.owner_team_id IN (SELECT team_id FROM team_members WHERE user_id=?)`, host, u["id"])
	return own == nil
}

// alreadySkippedNotEnabled reports whether a finished plan for the exact same
// group, ecosystem, package and target version already recorded this host as
// skipped because it cannot take jobs.
func (q *request) alreadySkippedNotEnabled(host int64, group, eco, pkg, target string) bool {
	return q.one(`SELECT 1 AS x FROM plan_hosts ph JOIN plans p ON p.id=ph.plan_id
		WHERE ph.host_id=? AND ph.state='skipped' AND ph.reason=?
		AND p.group_name=? AND p.ecosystem=? AND p.package=? AND p.target_version=?
		AND p.state IN ('done','expired')`,
		host, reasonNotEnabled, group, eco, pkg, target) != nil
}

// recentlyDone: the host finished this exact upgrade after its last
// inventory, so its findings are not yet updated.
func (q *request) recentlyDone(host int64, eco, pkg, target string, lastSeen time.Time) bool {
	for _, r := range q.rows(`SELECT ph.updated_at FROM plan_hosts ph JOIN plans p ON p.id=ph.plan_id
		WHERE ph.host_id=? AND ph.state='done' AND p.ecosystem=? AND p.package=? AND p.target_version=?`, host, eco, pkg, target) {
		if !when(r["updated_at"]).Before(lastSeen) {
			return true
		}
	}
	return false
}

func (q *request) urgentCounts() map[int64]int {
	out := map[int64]int{}
	for _, r := range q.rows("SELECT host_id,count(*) AS n FROM findings WHERE status='open' AND priority='urgent' GROUP BY host_id") {
		out[number(r["host_id"])] = int(number(r["n"]))
	}
	return out
}

// openPerGroup counts distinct hosts with a sent or running job per group,
// across all plans (rollout rule 3).
func (q *request) openPerGroup() map[string]int {
	out := map[string]int{}
	for _, r := range q.rows(`SELECT p.group_name AS g,count(DISTINCT ph.host_id) AS n FROM plan_hosts ph
		JOIN plans p ON p.id=ph.plan_id WHERE ph.state IN ('sent','running') GROUP BY p.group_name`) {
		out[r["g"]] = int(number(r["n"]))
	}
	return out
}

func (q *request) planSummary(id any) object {
	p := q.one("SELECT * FROM plans WHERE id=?", id)
	n := q.one("SELECT count(*) AS n FROM plan_hosts WHERE plan_id=?", id)
	return object{"plan_id": number(p["id"]), "group": p["group_name"], "ecosystem": p["ecosystem"], "package": p["package"],
		"target_version": p["target_version"], "priority": p["priority"], "state": p["state"], "hosts": number(n["n"])}
}

func sortedHosts(m map[int64]*hostNeed) []int64 {
	return slices.Sorted(maps.Keys(m))
}

// rollout recomputes plan membership from the open findings and runs one
// rollout decision for every plan that is still open. It runs on the tick,
// after every inventory, job report, policy change and plan action.
func (q *request) rollout() {
	pol := q.patchPolicy()
	want := q.desired(pol)
	q.createPlans(pol, want)
	emergency := q.emergencyState().On
	for _, p := range q.rows(`SELECT * FROM plans WHERE state IN ` + activePlans + ` OR (state='stopped'
		AND EXISTS (SELECT 1 FROM plan_hosts ph WHERE ph.plan_id=plans.id AND ph.state='sent')) ORDER BY id`) {
		q.evaluate(p, pol, want, emergency, q.openPerGroup())
	}
}

func (q *request) createPlans(pol rollout.Policy, want map[planKey]*need) {
	keys := slices.SortedFunc(maps.Keys(want), func(a, b planKey) int {
		return cmp.Or(cmp.Compare(a.group, b.group), cmp.Compare(a.eco, b.eco), cmp.Compare(a.pkg, b.pkg))
	})
	var urgent map[int64]int
	for _, k := range keys {
		n := want[k]
		if pol.Mode(k.group, n.priority) == rollout.ModeOff {
			continue
		}
		if q.one("SELECT id FROM plans WHERE group_name=? AND ecosystem=? AND package=? AND target_version=? AND state IN "+blockingPlans,
			k.group, k.eco, k.pkg, n.target) != nil {
			continue
		}
		if urgent == nil {
			urgent = q.urgentCounts()
		}
		var hosts []rollout.Host
		human := false
		actionable := false
		for _, id := range sortedHosts(n.hosts) {
			h := q.one("SELECT hostname,last_seen FROM hosts WHERE id=?", id)
			if h == nil || q.recentlyDone(id, k.eco, k.pkg, n.target, when(h["last_seen"])) {
				continue
			}
			if q.canTakeJobs(id) || !q.alreadySkippedNotEnabled(id, k.group, k.eco, k.pkg, n.target) {
				actionable = true
			}
			human = human || q.needsHuman(id, k.pkg)
			hosts = append(hosts, rollout.Host{ID: rollout.HostID(id), Name: h["hostname"], Group: k.group, Urgent: urgent[id]})
		}
		if len(hosts) == 0 || !actionable {
			continue
		}
		state := pol.InitialState(k.group, n.priority, human)
		if state == "" {
			continue
		}
		now := stamp(q.now)
		var by, at any
		approvedRole := ""
		if state == rollout.PlanApproved {
			by, at, approvedRole = "policy", now, "policy"
		}
		id := q.exec(`INSERT INTO plans(group_name,ecosystem,package,target_version,priority,state,created_at,approved_by,approved_by_role,approved_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, k.group, k.eco, k.pkg, n.target, n.priority, state, now, by, approvedRole, at, now)
		for ring, ids := range rollout.Split(hosts, pol) {
			for _, h := range ids {
				st, reason := rollout.HostPending, ""
				if !q.canTakeJobs(int64(h)) {
					st, reason = rollout.HostSkipped, reasonNotEnabled
				}
				q.exec("INSERT INTO plan_hosts(plan_id,host_id,ring,state,reason,updated_at) VALUES(?,?,?,?,?,?)", id, int64(h), ring, st, reason, now)
			}
		}
		q.record("system", "api", "plan-created", fmt.Sprintf("plans/%d", id), jsonText(object{"state": state, "hosts": len(hosts)}))
		if state == rollout.PlanNeedsApproval {
			q.notifyAll("plan-needs-approval", q.planSummary(id))
		}
	}
}

// join adds hosts that newly need the plan's upgrade. Hosts that cannot take
// jobs are added as skipped (patch.reason.notEnabled). Patchable hosts that
// need a person (stateful or hold) join only plans nobody has started; an
// approved plan goes back to needs-approval for them. If a plan was approved
// by a remediator and a joining host does not belong to their teams, the plan
// goes back to needs-approval (already running jobs continue).
func (q *request) join(p row, n *need) {
	pid := p["id"]
	var hosts []rollout.Host
	have := map[int64]bool{}
	for _, r := range q.rows("SELECT host_id,ring,state FROM plan_hosts WHERE plan_id=?", pid) {
		have[number(r["host_id"])] = true
		hosts = append(hosts, rollout.Host{ID: rollout.HostID(number(r["host_id"])), Ring: int(number(r["ring"])), State: r["state"]})
	}
	var joined []int64
	for _, id := range sortedHosts(n.hosts) {
		if have[id] {
			continue
		}
		h := q.one("SELECT last_seen FROM hosts WHERE id=?", id)
		if h == nil || q.recentlyDone(id, p["ecosystem"], p["package"], p["target_version"], when(h["last_seen"])) {
			continue
		}
		canPatch := q.canTakeJobs(id)
		human := q.needsHuman(id, p["package"])
		if canPatch && human && p["state"] != rollout.PlanNeedsApproval && p["state"] != rollout.PlanApproved {
			continue
		}
		ring := rollout.JoinRing(hosts)
		st, reason := rollout.HostPending, ""
		if !canPatch {
			st, reason = rollout.HostSkipped, reasonNotEnabled
		}
		q.exec("INSERT INTO plan_hosts(plan_id,host_id,ring,state,reason,updated_at) VALUES(?,?,?,?,?,?)", pid, id, ring, st, reason, stamp(q.now))
		hosts = append(hosts, rollout.Host{ID: rollout.HostID(id), Ring: ring, State: st})
		joined = append(joined, id)
		if (canPatch && human && p["state"] == rollout.PlanApproved) || q.remediatorNeedsReapproval(p, id) {
			q.exec("UPDATE plans SET state='needs-approval',approved_by=NULL,approved_by_uid=NULL,approved_by_role='',approved_at=NULL,updated_at=? WHERE id=?", stamp(q.now), pid)
			p["state"] = rollout.PlanNeedsApproval
			p["approved_by"] = ""
			p["approved_by_uid"] = ""
			p["approved_by_role"] = ""
			q.record("system", "api", "plan-needs-approval", "plans/"+pid, jsonText(object{"host_id": id}))
			q.notifyAll("plan-needs-approval", q.planSummary(pid))
		}
	}
	if len(joined) > 0 {
		q.record("system", "api", "plan-join", "plans/"+pid, jsonText(object{"host_ids": joined}))
	}
}

func (q *request) evaluate(p row, pol rollout.Policy, want map[planKey]*need, emergency bool, open map[string]int) {
	pid := p["id"]
	k := planKey{p["group_name"], p["ecosystem"], p["package"]}
	n := want[k]
	if n != nil && !newer(k.eco, n.target, p["target_version"]) && !newer(k.eco, p["target_version"], n.target) {
		switch p["state"] {
		case rollout.PlanNeedsApproval, rollout.PlanApproved, rollout.PlanRunning, rollout.PlanPaused:
			q.join(p, n)
		}
	}
	var hosts []rollout.Host
	for _, r := range q.rows(`SELECT ph.host_id,ph.ring,ph.state,ph.reason,ph.hold_recorded,h.hostname,j.not_after FROM plan_hosts ph
		JOIN hosts h ON h.id=ph.host_id LEFT JOIN jobs j ON j.id=ph.job_id WHERE ph.plan_id=? ORDER BY ph.ring,ph.host_id`, pid) {
		id := number(r["host_id"])
		st, reason := r["state"], r["reason"]
		if st == rollout.HostPending && !q.canTakeJobs(id) {
			st, reason = rollout.HostSkipped, reasonNotEnabled
			q.exec("UPDATE plan_hosts SET state='skipped',reason=?,updated_at=? WHERE plan_id=? AND host_id=? AND state='pending'", reason, stamp(q.now), pid, id)
		} else if st == rollout.HostSkipped && reason == reasonNotEnabled && p["state"] == rollout.PlanNeedsApproval && q.canTakeJobs(id) && n != nil && n.hosts[id] != nil {
			st, reason = rollout.HostPending, ""
			q.exec("UPDATE plan_hosts SET state='pending',reason='',updated_at=? WHERE plan_id=? AND host_id=? AND state='skipped'", stamp(q.now), pid, id)
		}
		h := rollout.Host{ID: rollout.HostID(id), Name: r["hostname"], Group: k.group, Ring: int(number(r["ring"])),
			State: st, HoldRecorded: r["hold_recorded"] == "1", NoLongerNeeded: n == nil || n.hosts[id] == nil,
			NotEnabled: reason == reasonNotEnabled}
		if h.State == rollout.HostSent || h.State == rollout.HostRunning {
			h.NotAfter = when(r["not_after"])
		}
		hosts = append(hosts, h)
	}
	if p["state"] == rollout.PlanApproved && p["approved_by"] == "policy" {
		for _, h := range hosts {
			if h.State == rollout.HostPending && !h.NoLongerNeeded && q.needsHuman(int64(h.ID), p["package"]) {
				q.exec("UPDATE plans SET state='needs-approval',approved_by=NULL,approved_by_uid=NULL,approved_by_role='',approved_at=NULL,updated_at=? WHERE id=?", stamp(q.now), pid)
				p["state"] = rollout.PlanNeedsApproval
				p["approved_by"] = ""
				p["approved_by_uid"] = ""
				p["approved_by_role"] = ""
				q.record("system", "api", "plan-needs-approval", "plans/"+pid, jsonText(object{"host_id": int64(h.ID)}))
				q.notifyAll("plan-needs-approval", q.planSummary(pid))
				break
			}
		}
	}
	plan := rollout.Plan{Group: k.group, State: p["state"], Policy: pol}
	if p["start_after"] != "" {
		plan.StartAfter = when(p["start_after"])
	}
	if n != nil && newer(k.eco, n.target, p["target_version"]) {
		plan.SupersededBy = n.target
	}
	q.apply(p, rollout.Next(plan, hosts, q.now, emergency, open), n, pol, open)
}

func (q *request) apply(p row, d rollout.Decision, n *need, pol rollout.Policy, open map[string]int) {
	pid := p["id"]
	now := stamp(q.now)
	target := "plans/" + pid
	hostRow := func(h rollout.HostID) row {
		return q.one(`SELECT ph.state,ph.job_id,h.hostname,j.state AS job_state FROM plan_hosts ph JOIN hosts h ON h.id=ph.host_id
			LEFT JOIN jobs j ON j.id=ph.job_id WHERE ph.plan_id=? AND ph.host_id=?`, pid, int64(h))
	}
	for _, h := range d.Lost {
		r := hostRow(h)
		q.exec("UPDATE jobs SET state='expired' WHERE id=? AND state IN ('sent','running')", r["job_id"])
		q.exec("UPDATE plan_hosts SET state='lost',updated_at=? WHERE plan_id=? AND host_id=?", now, pid, int64(h))
		q.record("system", "api", "host-lost", target, jsonText(object{"host_id": int64(h), "job": r["job_id"]}))
	}
	for _, h := range d.Cancel {
		r := hostRow(h)
		if r == nil || r["job_state"] != jobSent {
			continue // already started: the M3a engine finishes it
		}
		q.exec("UPDATE jobs SET state='cancelled' WHERE id=?", r["job_id"])
		q.exec("UPDATE plan_hosts SET state='pending',job_id=NULL,updated_at=? WHERE plan_id=? AND host_id=?", now, pid, int64(h))
		q.record("system", "api", "job-cancelled", target, jsonText(object{"host_id": int64(h), "job": r["job_id"]}))
	}
	for _, h := range d.Hold {
		r := hostRow(h)
		q.exec("INSERT INTO holds(host_id,package,plan_id,reason,created_at) VALUES(?,?,?,?,?)", int64(h), p["package"], pid, r["state"], now)
		q.exec("UPDATE plan_hosts SET hold_recorded=1 WHERE plan_id=? AND host_id=?", pid, int64(h))
		q.record("system", "api", "hold", target, jsonText(object{"host_id": int64(h), "state": r["state"]}))
		ev := q.planSummary(pid)
		ev["host_id"], ev["hostname"], ev["host_state"] = int64(h), r["hostname"], r["state"]
		q.notifyAll("rollout-halted", ev)
	}
	for _, h := range d.Skip {
		q.exec("UPDATE plan_hosts SET state='skipped',updated_at=? WHERE plan_id=? AND host_id=? AND state='pending'", now, pid, int64(h))
	}
	if len(d.Skip) > 0 {
		q.record("system", "api", "hosts-skipped", target, jsonText(object{"host_ids": d.Skip}))
	}
	sent, refused := 0, false
	for _, h := range d.Send {
		ok, bad := q.sendJob(p, int64(h), n, pol)
		if ok {
			sent++
		}
		if bad {
			refused = true
			break
		}
	}
	open[p["group_name"]] += sent
	if d.NextState != "" && d.NextState != p["state"] && !(d.NextState == rollout.PlanRunning && sent == 0) {
		q.exec("UPDATE plans SET state=?,updated_at=? WHERE id=?", d.NextState, now, pid)
		q.record("system", "api", "plan-"+d.NextState, target, "")
		p["state"] = d.NextState
	}
	if refused {
		q.evaluate(p, pol, map[planKey]*need{{p["group_name"], p["ecosystem"], p["package"]}: n}, false, q.openPerGroup())
	}
}

// jobTargets lists every installed instance (name and arch) of the plan's
// binary packages on the host at the target version.
func jobTargets(inventory string, names map[string]bool, version string) []jobsig.Target {
	var p agent.Payload
	if json.Unmarshal([]byte(inventory), &p) != nil {
		return nil
	}
	var out []jobsig.Target
	seen := map[[2]string]bool{}
	for _, pk := range p.Packages {
		k := [2]string{pk.Name, pk.Arch}
		if names[pk.Name] && !seen[k] {
			seen[k] = true
			out = append(out, jobsig.Target{Name: pk.Name, Arch: pk.Arch, Version: version})
		}
	}
	slices.SortFunc(out, func(a, b jobsig.Target) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Arch, b.Arch)) })
	return out
}

// sendJob signs and stores one job. A host never has two open jobs; it waits
// as pending. A host for which no valid job can be built is refused before
// anything changes, which halts the plan for a person to look at.
func (q *request) sendJob(p row, host int64, n *need, pol rollout.Policy) (sent, refused bool) {
	if n == nil || n.hosts[host] == nil {
		return false, false
	}
	if !q.canTakeJobs(host) {
		q.exec("UPDATE plan_hosts SET state='skipped',reason=?,updated_at=? WHERE plan_id=? AND host_id=? AND state='pending'", reasonNotEnabled, stamp(q.now), p["id"], host)
		return false, false
	}
	if q.one("SELECT id FROM jobs WHERE host_id=? AND state IN ('sent','running')", host) != nil {
		return false, false
	}
	h := q.one("SELECT machine_id,last_inventory FROM hosts WHERE id=?", host)
	if h == nil {
		return false, false
	}
	version := p["target_version"]
	if rpmFamily(p["ecosystem"]) && !strings.Contains(version, ":") {
		version = "0:" + version // M3a keeps the rpm epoch
	}
	soakText := cmp.Or(pol.Soak, defaultSoak)
	soak, _ := jobsig.SoakDuration(soakText)
	id, err := jobsig.NewID()
	check(err)
	issued := q.now.Truncate(time.Second)
	external := n.hosts[host].external
	job := jobsig.Job{
		Schema: jobsig.Schema, ID: id, MachineID: h["machine_id"], Plan: number(p["id"]),
		IssuedAt: issued, NotAfter: jobsig.NotAfterFor(issued, soak),
		Targets: jobTargets(h["last_inventory"], n.hosts[host].pkgs, version),
		Sources: jobsig.Sources{InternalOnly: !external, AllowExternal: external},
		Checks:  pol.ChecksFor(p["group_name"]), Soak: soakText,
	}
	if err := jobsig.Check(job, h["machine_id"], q.now, nil); err != nil {
		q.exec("UPDATE plan_hosts SET state='refused',updated_at=? WHERE plan_id=? AND host_id=?", stamp(q.now), p["id"], host)
		q.record("system", "api", "job-invalid", "plans/"+p["id"], jsonText(object{"host_id": host, "reason": jobsig.Reason(err)}))
		return false, true
	}
	doc, err := jobsig.Encode(job)
	check(err)
	sig := jobsig.Sign(q.signer, doc)
	if sig == nil {
		panic("signing key")
	}
	q.exec("INSERT INTO jobs(id,plan_id,host_id,document,signature,state,issued_at,not_after) VALUES(?,?,?,?,?,'sent',?,?)",
		id, p["id"], host, doc, sig, stamp(job.IssuedAt), stamp(job.NotAfter))
	q.exec("UPDATE plan_hosts SET state='sent',job_id=?,tx_id=NULL,updated_at=? WHERE plan_id=? AND host_id=?", id, stamp(q.now), p["id"], host)
	q.record("system", "api", "job-sent", "plans/"+p["id"], jsonText(object{"host_id": host, "job": id}))
	return true, false
}

// RolloutTick runs one rollout evaluation now. The server also runs it every
// 30 seconds, after every inventory, job report and plan action.
func (s *Server) RolloutTick(ctx context.Context) error {
	return s.transaction(ctx, func(q *request) { q.rollout() })
}

func (s *Server) rolloutLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.RolloutTick(s.ctx)
		}
	}
}
