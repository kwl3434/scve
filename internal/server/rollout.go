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
	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/patch"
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

// windowsTime is added for the download, the installation and two restarts.
const windowsTime = 6 * time.Hour

// reasonNotEnabled marks hosts that cannot take jobs (allow_patch false,
// engine none, or agent older than M3b).
const reasonNotEnabled = "patch.reason.notEnabled"

// These plans still accept membership changes or decisions on each tick.
const activePlans = `('needs-approval','approved','running','paused','halted')`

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

// A plan spans versions. target_version is a summary for older clients,
// never a dispatch instruction. Only a host's own findings select its offers.
type planKey struct{ group, eco, pkg string }
type need struct {
	priority, target string
	human            bool
	hosts            map[int64]*hostNeed
}
type hostNeed struct {
	findings []match.Finding
	priority string
	fixable  bool
	resolved bool
	targets  []jobsig.Target
	external bool
}

func windowsHost(eco string) bool { return strings.HasPrefix(eco, "Windows:") }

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
		// One inventory can create dozens of plans. People get one message
		// for all of them. Webhooks keep one event per plan.
		if plan, ok := payload.(object); ok && t.ForPeople() {
			if kind == "plan-needs-approval" {
				q.queueApproval(i, t.Lang, plan["plan_id"].(int64))
			} else {
				q.queueIncident(i, t.Lang, kind, plan)
			}
			continue
		}
		q.enqueue(i, notify.Event{Kind: kind, Lang: t.Lang, Payload: payload})
	}
}

// Group before selecting offers: a lower fixable advisory must not
// produce a partial upgrade when the higher fix still needs an import.
func (q *request) desired(pol rollout.Policy) map[planKey]*need {
	out := map[planKey]*need{}
	installed := map[int64]*installedState{}
	for _, r := range q.rows("SELECT f.data,coalesce(h.group_name,'') AS grp,h.recorded<>'[]' AS rec FROM findings f JOIN hosts h ON h.id=f.host_id WHERE f.status='open' AND f.place='' ORDER BY f.host_id,f.package,f.cve_id") {
		f := readFinding(r)
		if f.FixedVersion == "" || pol.Mode(r["grp"], f.Priority) == rollout.ModeOff {
			continue
		}
		if q.needlessJob(installed, f, r["rec"] == "1") {
			continue
		}
		if windowsHost(f.Eco) && f.Fix != "fixable-internal" && f.Fix != "fixable-external" {
			continue // Windows Update does not offer the fix to this host
		}
		k := planKey{r["grp"], f.Eco, cmp.Or(f.Source, f.Package)}
		n := out[k]
		if n == nil {
			n = &need{hosts: map[int64]*hostNeed{}}
			out[k] = n
		}
		h := n.hosts[f.Host]
		if h == nil {
			h = &hostNeed{}
			n.hosts[f.Host] = h
		}
		h.findings = append(h.findings, f.Finding)
		h.fixable = h.fixable || f.Fix == "fixable-internal" || pol.External && f.Fix == "fixable-external"
		if priorityRank[f.Priority] > priorityRank[h.priority] {
			h.priority = f.Priority
		}
	}
	// A new fix found while the original plan is still running must
	// wait for both plan completion and a real inventory from this host.
	for _, r := range q.rows(`SELECT ph.plan_id,ph.host_id,ph.awaiting_inventory,p.group_name,p.ecosystem,p.package,p.state IN ` + activePlans + ` AS active
		FROM plan_hosts ph JOIN plans p ON p.id=ph.plan_id WHERE ph.state='done'
		AND (ph.awaiting_inventory=2 OR p.state IN ` + activePlans + `)`) {
		k := planKey{r["group_name"], r["ecosystem"], r["package"]}
		id := number(r["host_id"])
		if n := out[k]; n != nil && n.hosts[id] != nil {
			if r["awaiting_inventory"] == "1" && r["active"] == "1" {
				q.exec("UPDATE plan_hosts SET awaiting_inventory=2 WHERE plan_id=? AND host_id=?", r["plan_id"], id)
			}
			delete(n.hosts, id)
		}
	}
	for k, n := range out {
		for id, h := range n.hosts {
			if !h.fixable {
				delete(n.hosts, id)
				continue
			}
			if priorityRank[h.priority] > priorityRank[n.priority] {
				n.priority = h.priority
			}
			// An update restarts Windows and cannot always be removed.
			n.human = n.human || pol.Mode(k.group, h.priority) == rollout.ModeApproval || windowsHost(k.eco)
			for _, f := range h.findings {
				if newer(k.eco, f.FixedVersion, n.target) {
					n.target = f.FixedVersion
				}
			}
		}
		if len(n.hosts) == 0 {
			delete(out, k)
		}
	}
	return out
}

// installedState is what one rollout pass knows about a host's installed
// versions beyond its stored findings.
type installedState struct {
	recorded bool
	inv      agent.Payload      // effective inventory, loaded when recorded
	matching map[[2]string]bool // still affected with the recorded versions
	ok       bool
	builds   map[string][]agent.Package // side-by-side packages by name
}

func (q *request) installedState(cache map[int64]*installedState, host int64, recorded bool) *installedState {
	if s := cache[host]; s != nil {
		return s
	}
	s := &installedState{ok: true, builds: map[string][]agent.Package{}}
	if recorded {
		s.inv, s.recorded = q.effectiveInventory(host)
		if s.recorded {
			s.matching, s.ok = q.stillMatching(s.inv)
		}
	}
	cache[host] = s
	return s
}

// installedBuilds lists the installed entries of one package. Hosts without
// recorded versions are read with SQLite's JSON functions so a rollout pass
// does not decode every host's inventory.
func (q *request) installedBuilds(s *installedState, host int64, name string) []agent.Package {
	if s.recorded {
		var out []agent.Package
		for _, p := range s.inv.Packages {
			if p.Name == name {
				out = append(out, p)
			}
		}
		return out
	}
	if out, ok := s.builds[name]; ok {
		return out
	}
	out := []agent.Package{}
	for _, r := range q.rows(`SELECT coalesce(json_extract(p.value,'$.version'),'') AS v,coalesce(json_extract(p.value,'$.source_version'),'') AS sv
		FROM hosts h, json_each(h.last_inventory,'$.packages') p
		WHERE h.id=? AND json_extract(p.value,'$.name')=?`, host, name) {
		out = append(out, agent.Package{Name: name, Version: r["v"], SourceVersion: r["sv"]})
	}
	s.builds[name] = out
	return out
}

// needlessJob reports whether a host does not need a job for an open
// finding: the versions recorded from a done job resolve it (findings
// themselves wait for the next real inventory), that cannot be told yet
// (wait for the inventory rather than repeat a job), or a newer build of a
// package installed side by side (kernels) already carries the fix.
func (q *request) needlessJob(cache map[int64]*installedState, f finding, recorded bool) bool {
	if !recorded && !sideBySide(f.Package) {
		return false
	}
	s := q.installedState(cache, f.Host, recorded)
	if s.recorded && (!s.ok || !s.matching[[2]string{f.Package, f.CVE}]) {
		return true
	}
	if !sideBySide(f.Package) {
		return false
	}
	for _, p := range q.installedBuilds(s, f.Host, f.Package) {
		v := p.Version
		if !strings.HasPrefix(f.Eco, "AlmaLinux") {
			// Advisories compare source versions except on AlmaLinux.
			v = cmp.Or(p.SourceVersion, p.Version)
		}
		if !newer(f.Eco, f.FixedVersion, v) {
			return true
		}
	}
	return false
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

// Joining hosts are checked against the original approver, even if a
// different account has since taken the same name.
func (q *request) remediatorNeedsReapproval(p row, host int64) bool {
	if p["approved_by_kind"] != "user" || p["approved_by_role"] == "admin" {
		return false
	}
	return q.one(`SELECT 1 FROM hosts h JOIN team_members m ON h.owner_team_id=m.team_id
		WHERE h.id=? AND m.user_id=?`, host, p["approved_by_user_id"]) == nil
}

func (q *request) requireApproval(p row, host int64) {
	switch p["state"] {
	case rollout.PlanApproved, rollout.PlanRunning, rollout.PlanPaused:
	default:
		return
	}
	q.exec(`UPDATE plans SET state='needs-approval',approved_by=NULL,approved_by_uid=NULL,
		approved_by_role='',approved_by_kind=NULL,approved_by_user_id=NULL,approved_at=NULL,updated_at=? WHERE id=?`, stamp(q.now), p["id"])
	p["state"] = rollout.PlanNeedsApproval
	detail := object{"plan_id": number(p["id"]), "state": p["state"]}
	if host != 0 {
		detail["host_id"] = host
	}
	q.record("system", "api", "plan-needs-approval", "plans/"+p["id"], jsonText(detail))
	q.notifyAll("plan-needs-approval", q.planSummary(p["id"]))
}

// Avoid a new plan every tick for unchanged, unpatchable hosts.
// A newly available common source version makes the host eligible again.
func (q *request) actionable(host int64, k planKey, h *hostNeed, pol rollout.Policy) bool {
	r := q.one(`SELECT ph.reason FROM plan_hosts ph JOIN plans p ON p.id=ph.plan_id
		WHERE ph.host_id=? AND ph.state='skipped' AND ph.reason IN (?, 'needs-import')
		AND p.group_name=? AND p.ecosystem=? AND p.package=?
		AND p.state IN ('done','expired') ORDER BY p.id DESC LIMIT 1`,
		host, reasonNotEnabled, k.group, k.eco, k.pkg)
	if r == nil {
		return true
	}
	if !q.canTakeJobs(host) {
		return r["reason"] != reasonNotEnabled
	}
	return r["reason"] != "needs-import" || q.resolveTargets(host, k.eco, h, pol)
}

func (q *request) urgentCounts() map[int64]int {
	out := map[int64]int{}
	for _, r := range q.rows("SELECT host_id,count(*) AS n FROM findings WHERE status='open' AND priority='urgent' AND place='' GROUP BY host_id") {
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
	n := q.one("SELECT count(*) AS n FROM plan_members WHERE plan_id=?", id)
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
	// Process failed and overdue jobs first. Another plan can be
	// waiting for the same host, even if its id is lower.
	for _, p := range q.rows(`SELECT * FROM plans WHERE state IN `+activePlans+` OR EXISTS (
		SELECT 1 FROM plan_hosts ph WHERE ph.plan_id=plans.id AND
		(ph.state IN ('sent','running') OR (ph.hold_recorded=0 AND ph.state IN ('lost','failed','refused','rolled-back'))))
		ORDER BY EXISTS (SELECT 1 FROM plan_hosts ph LEFT JOIN jobs j ON j.id=ph.job_id WHERE ph.plan_id=plans.id AND
		((ph.hold_recorded=0 AND ph.state IN ('lost','failed','refused','rolled-back')) OR
		(ph.state IN ('sent','running') AND julianday(j.not_after)<=julianday(?)))) DESC,id`, stamp(q.now)) {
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
		// A person's reject or stop for the same target stands until the
		// target changes. A plan that ended after a host failed (a halted
		// plan can only be stopped) stands only while a hold for one of its
		// hosts and the package remains: once the holds are released the
		// package is planned again for every host.
		if q.one(`SELECT id FROM plans p WHERE group_name=? AND ecosystem=? AND package=?
			AND (state IN `+activePlans+` OR (state IN ('rejected','stopped') AND target_version=?
				AND (NOT EXISTS (SELECT 1 FROM plan_members m WHERE m.plan_id=p.id AND m.hold_recorded=1)
					OR EXISTS (SELECT 1 FROM plan_members m JOIN holds x ON x.host_id=m.host_id AND x.package=p.package
						WHERE m.plan_id=p.id))))`,
			k.group, k.eco, k.pkg, n.target) != nil {
			continue
		}
		if urgent == nil {
			urgent = q.urgentCounts()
		}
		var hosts []rollout.Host
		human := n.human
		actionable := false
		for _, id := range sortedHosts(n.hosts) {
			h := q.one("SELECT hostname FROM hosts WHERE id=?", id)
			if h == nil {
				continue
			}
			if !actionable && q.actionable(id, k, n.hosts[id], pol) {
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
		id := q.exec(`INSERT INTO plans(group_name,ecosystem,package,target_version,priority,state,created_at,approved_by,approved_by_role,approved_by_kind,approved_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, k.group, k.eco, k.pkg, n.target, n.priority, state, now, by, approvedRole, by, at, now)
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

// Joining hosts enter the last ring that has not started.
func (q *request) join(p row, n *need) {
	pid := p["id"]
	var hosts []rollout.Host
	have := map[int64]bool{}
	for _, r := range q.rows("SELECT host_id,ring,state FROM plan_members WHERE plan_id=?", pid) {
		have[number(r["host_id"])] = true
		hosts = append(hosts, rollout.Host{ID: rollout.HostID(number(r["host_id"])), Ring: int(number(r["ring"])), State: r["state"]})
	}
	var joined []int64
	for _, id := range sortedHosts(n.hosts) {
		if have[id] {
			continue
		}
		canPatch := q.canTakeJobs(id)
		ring := rollout.JoinRing(hosts)
		st, reason := rollout.HostPending, ""
		if !canPatch {
			st, reason = rollout.HostSkipped, reasonNotEnabled
		}
		q.exec("INSERT INTO plan_hosts(plan_id,host_id,ring,state,reason,updated_at) VALUES(?,?,?,?,?,?)", pid, id, ring, st, reason, stamp(q.now))
		hosts = append(hosts, rollout.Host{ID: rollout.HostID(id), Ring: ring, State: st})
		joined = append(joined, id)
		if q.remediatorNeedsReapproval(p, id) {
			q.requireApproval(p, id)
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
	active := false
	switch p["state"] {
	case rollout.PlanNeedsApproval, rollout.PlanApproved, rollout.PlanRunning, rollout.PlanPaused:
		active = true
		if n != nil {
			if n.priority != p["priority"] || n.target != p["target_version"] {
				q.exec("UPDATE plans SET priority=?,target_version=?,updated_at=? WHERE id=?", n.priority, n.target, stamp(q.now), pid)
				p["priority"], p["target_version"] = n.priority, n.target
			}
			q.join(p, n)
		}
	}
	mode := pol.Mode(k.group, p["priority"])
	if ((mode == rollout.ModeApproval || n != nil && n.human) && p["approved_by_kind"] == "policy") || p["approved_by_kind"] == "" {
		q.requireApproval(p, 0)
	}

	// Job history survives cancellation, pause and host deletion.
	sentBefore := q.one("SELECT 1 FROM jobs WHERE plan_id=? UNION ALL SELECT 1 FROM archived_jobs WHERE plan_id=? LIMIT 1", pid, pid) != nil
	ready := (p["state"] == rollout.PlanRunning || p["state"] == rollout.PlanApproved) &&
		!emergency && mode != rollout.ModeOff && !q.now.Before(when(p["start_after"])) &&
		rollout.InWindow(pol.Groups[k.group].Window, q.now)
	var hosts []rollout.Host
	started := false
	for _, r := range q.rows(`SELECT ph.*,j.not_after,j.document,h.allow_patch,h.engine,h.stateful,live.targets,
		EXISTS(SELECT 1 FROM jobs WHERE host_id=ph.host_id AND plan_id<>ph.plan_id AND state IN ('sent','running')) AS busy,
		(SELECT max(id) FROM holds WHERE host_id=ph.host_id AND package=?) AS last_hold
		FROM plan_members ph LEFT JOIN hosts h ON h.id=ph.host_id LEFT JOIN jobs j ON j.id=ph.job_id
		LEFT JOIN plan_hosts live ON live.plan_id=ph.plan_id AND live.host_id=ph.host_id
		WHERE ph.plan_id=? ORDER BY ph.ring,ph.host_id`, k.pkg, pid) {
		id := number(r["host_id"])
		st, reason := r["state"], r["reason"]
		needed := n != nil && n.hosts[id] != nil
		// Turning an entire running plan off freezes pending work.
		frozen := active && mode == rollout.ModeOff && sentBefore && n == nil
		enabled := r["allow_patch"] == "1" && r["engine"] != "" && r["engine"] != "none"
		checkOffers := st == rollout.HostSent || (st == rollout.HostPending && ready) ||
			(st == rollout.HostSkipped && active && (ready || reason == "needs-import"))
		missing := false
		if active && needed && (st == rollout.HostPending || st == rollout.HostSent || st == rollout.HostSkipped) {
			hn := n.hosts[id]
			available := q.resolveTargets(id, k.eco, hn, pol)
			missing = enabled && checkOffers && !available
			targets := "[]"
			if available {
				targets = jsonText(hn.targets)
			}
			if targets != r["targets"] {
				q.exec("UPDATE plan_hosts SET targets=?,updated_at=? WHERE plan_id=? AND host_id=?", targets, stamp(q.now), pid, id)
			}
		}
		if active && st == rollout.HostSkipped && needed && enabled && !missing {
			st, reason = rollout.HostPending, ""
			q.exec("UPDATE plan_hosts SET state='pending',reason='',updated_at=? WHERE plan_id=? AND host_id=?", stamp(q.now), pid, id)
		}
		if st == rollout.HostPending || st == rollout.HostSent {
			switch {
			case !enabled:
				reason = reasonNotEnabled
			case !needed && !frozen:
				reason = ""
			case missing:
				reason = "needs-import"
			default:
				if mode != rollout.ModeOff && (r["stateful"] == "1" && r["approved_stateful"] != "1" ||
					number(r["last_hold"]) > number(r["approved_hold"]) || q.remediatorNeedsReapproval(p, id)) {
					q.requireApproval(p, id)
				}
			}
			if !enabled || (!needed && !frozen) || missing {
				if st == rollout.HostSent {
					q.cancelSent(p, r)
				}
				st = rollout.HostSkipped
				q.exec("UPDATE plan_hosts SET state='skipped',reason=?,updated_at=? WHERE plan_id=? AND host_id=?", reason, stamp(q.now), pid, id)
				q.record("system", "api", "hosts-skipped", "plans/"+pid, jsonText(object{"host_id": id, "reason": reason}))
			} else if st == rollout.HostSent && needed && !sameTargets(r["document"], n.hosts[id]) {
				q.cancelSent(p, r)
				st = rollout.HostPending
			}
		} else if st != rollout.HostSkipped {
			started = true
		}
		h := rollout.Host{ID: rollout.HostID(id), Name: r["hostname"], Group: k.group, Ring: int(number(r["ring"])),
			State: st, Busy: r["busy"] == "1", HoldRecorded: r["hold_recorded"] == "1", NoLongerNeeded: !needed && !frozen, NotEnabled: reason == reasonNotEnabled}
		if st == rollout.HostSent || st == rollout.HostRunning {
			h.NotAfter = when(r["not_after"])
		}
		hosts = append(hosts, h)
	}
	plan := rollout.Plan{Group: k.group, State: p["state"], Policy: pol, StartAfter: when(p["start_after"])}
	if active && !sentBefore {
		q.resplit(pid, hosts, pol)
	}
	d := rollout.Next(plan, hosts, q.now, emergency || mode == rollout.ModeOff, open)
	if active && mode == rollout.ModeOff && !started && d.NextState != rollout.PlanHalted {
		d.NextState = rollout.PlanExpired
	}
	q.apply(p, d, n, pol, open)
}

// Only current, eligible participants count towards the canary and
// percentages. Keep skipped rows for audit and deletion history.
func (q *request) resplit(pid string, hosts []rollout.Host, pol rollout.Policy) {
	urgent := q.urgentCounts()
	var pending []rollout.Host
	index := map[rollout.HostID]int{}
	for i, h := range hosts {
		if h.State == rollout.HostPending {
			h.Urgent = urgent[int64(h.ID)]
			pending = append(pending, h)
			index[h.ID] = i
		}
	}
	for ring, ids := range rollout.Split(pending, pol) {
		for _, id := range ids {
			h := &hosts[index[id]]
			if h.Ring != ring {
				h.Ring = ring
				q.exec("UPDATE plan_hosts SET ring=?,updated_at=? WHERE plan_id=? AND host_id=?", ring, stamp(q.now), pid, int64(id))
			}
		}
	}
}

func sameTargets(doc string, h *hostNeed) bool {
	job, err := jobsig.Parse([]byte(doc))
	return err == nil && slices.Equal(job.Targets, h.targets) && job.Sources.AllowExternal == h.external
}

func (q *request) cancelSent(p, r row) {
	q.exec("UPDATE jobs SET state='cancelled' WHERE id=? AND state='sent'", r["job_id"])
	q.exec("UPDATE plan_hosts SET state='pending',job_id=NULL,updated_at=? WHERE plan_id=? AND host_id=? AND state='sent'", stamp(q.now), p["id"], r["host_id"])
	q.record("system", "api", "job-cancelled", "plans/"+p["id"], jsonText(object{"host_id": number(r["host_id"]), "job": r["job_id"]}))
}

func (q *request) apply(p row, d rollout.Decision, n *need, pol rollout.Policy, open map[string]int) {
	pid := p["id"]
	now := stamp(q.now)
	target := "plans/" + pid
	hostRow := func(h rollout.HostID) row {
		return q.one(`SELECT ph.host_id,ph.state,ph.job_id,h.hostname,j.state AS job_state FROM plan_hosts ph JOIN hosts h ON h.id=ph.host_id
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
		q.cancelSent(p, r)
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

// Cache only within this rollout transaction. A later inventory or
// policy change must cause a new lookup before a claim can succeed.
func (q *request) resolveTargets(host int64, eco string, h *hostNeed, pol rollout.Policy) bool {
	if !h.resolved {
		// Recorded versions count as installed: no job repeats a done job.
		inv, _ := q.effectiveInventory(host)
		h.targets = jobTargets(inv, eco, h.findings, pol.External)
		// Select the smallest change across allowed repositories. Keep
		// the job internal-only if the same binaries are available there.
		h.external = pol.External && len(h.targets) > 0 &&
			!slices.Equal(h.targets, jobTargets(inv, eco, h.findings, false))
		h.resolved = true
	}
	return len(h.targets) > 0
}

// windowsTargets picks one update: the lowest offered build with every fix, or
// else the highest one that has any. Builds are filled in with the inventory.
func windowsTargets(p agent.Payload, eco string, findings []match.Finding, external bool) []jobsig.Target {
	for _, r := range p.Repos {
		if r.Location != "internal" && !external {
			return nil
		}
	}
	need, lowest, now := "", "", ""
	for _, f := range findings {
		if newer(eco, f.FixedVersion, need) {
			need = f.FixedVersion
		}
		if f.FixedVersion != "" && (lowest == "" || newer(eco, lowest, f.FixedVersion)) {
			lowest = f.FixedVersion
		}
	}
	for _, pk := range p.Packages {
		now = pk.Version
	}
	var best jobsig.Target
	for _, o := range p.Offers {
		if len(o.Versions) == 0 || o.Versions[0] == "" || !newer(eco, o.Versions[0], now) || newer(eco, lowest, o.Versions[0]) {
			continue
		}
		t := jobsig.Target{Name: o.Name, Arch: "amd64", Version: o.Versions[0]}
		full, have := !newer(eco, need, t.Version), best.Version != "" && !newer(eco, need, best.Version)
		if best.Version == "" || full && !have || full && have && newer(eco, best.Version, t.Version) || !full && !have && newer(eco, t.Version, best.Version) {
			best = t
		}
	}
	if best.Version == "" {
		return nil
	}
	return []jobsig.Target{best}
}

// Use the engine's exact selection semantics, including common Debian
// source versions, binary rebuilds, architecture and RPM epochs.
func jobTargets(p agent.Payload, eco string, findings []match.Finding, external bool) []jobsig.Target {
	if windowsHost(eco) {
		return windowsTargets(p, eco, findings, external)
	}
	var installed []inventory.Package
	for _, pk := range p.Packages {
		installed = append(installed, inventory.Package{Name: pk.Name, Arch: pk.Arch, Version: pk.Version, SourceName: pk.Source, SourceVersion: pk.SourceVersion, Manager: pk.Manager})
	}
	var offers []patch.Offer
	for _, o := range p.Offers {
		if o.Repo < 0 || o.Repo >= len(p.Repos) {
			continue
		}
		r := p.Repos[o.Repo]
		if !r.Enabled || (r.Location != "internal" && !(external && r.Location == "external")) || (r.Kind == "yum") != rpmFamily(eco) {
			continue
		}
		for _, v := range o.Versions {
			offers = append(offers, patch.Offer{Name: o.Name, Version: v, SourceName: o.Source, SourceVersion: o.SourceVersion})
		}
	}
	targets, _ := patch.SelectTargets(eco, findings, installed, offers)
	var out []jobsig.Target
	for _, t := range targets {
		out = append(out, jobsig.Target{Name: t.Pkg.Name, Arch: t.Pkg.Arch, Version: t.Pkg.Version})
	}
	slices.SortFunc(out, func(a, b jobsig.Target) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Arch, b.Arch), cmp.Compare(a.Version, b.Version))
	})
	return slices.Compact(out)
}

// sendJob signs and stores one job. A host never has two open jobs; it waits
// as pending. A host for which no valid job can be built is refused before
// anything changes, which halts the plan for a person to look at.
func (q *request) sendJob(p row, host int64, n *need, pol rollout.Policy) (sent, refused bool) {
	if n == nil || n.hosts[host] == nil || !q.resolveTargets(host, p["ecosystem"], n.hosts[host], pol) {
		return false, false
	}
	if !q.canTakeJobs(host) {
		q.exec("UPDATE plan_hosts SET state='skipped',reason=?,updated_at=? WHERE plan_id=? AND host_id=? AND state='pending'", reasonNotEnabled, stamp(q.now), p["id"], host)
		return false, false
	}
	if q.one("SELECT id FROM jobs WHERE host_id=? AND state IN ('sent','running')", host) != nil {
		return false, false
	}
	h := q.one("SELECT machine_id FROM hosts WHERE id=?", host)
	if h == nil {
		return false, false
	}
	soakText := cmp.Or(pol.Soak, defaultSoak)
	soak, _ := jobsig.SoakDuration(soakText)
	id, err := jobsig.NewID()
	check(err)
	issued := q.now.Truncate(time.Second)
	external := n.hosts[host].external
	limit := soak
	if windowsHost(p["ecosystem"]) {
		limit += windowsTime
	}
	job := jobsig.Job{
		Schema: jobsig.Schema, ID: id, MachineID: h["machine_id"], Plan: number(p["id"]),
		IssuedAt: issued, NotAfter: jobsig.NotAfterFor(issued, limit),
		Targets: n.hosts[host].targets,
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
