package server

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const visible = ` (? <> 'remediator' OR h.owner_team_id IN (
	SELECT t.id FROM teams t JOIN team_members m ON m.team_id=t.id WHERE m.user_id=?
)) `

func (q *request) host(id any) row {
	h := q.one("SELECT h.* FROM hosts h WHERE "+visible+" AND h.id=?", q.role, q.uid, id)
	if h == nil {
		fail(404)
	}
	return h
}

func autoUpdates(h row) []string {
	names := []string{}
	if h["auto_updates"] != "" {
		check(json.Unmarshal([]byte(h["auto_updates"]), &names))
	}
	return names
}

func hostView(h row) object {
	o := object{"id": number(h["id"]), "owner_team_id": nil, "group": h["group_name"]}
	if h["owner_team_id"] != "" {
		o["owner_team_id"] = number(h["owner_team_id"])
	}
	for _, k := range []string{"machine_id", "hostname", "os", "ecosystem", "last_seen", "agent_version"} {
		o[k] = h[k]
	}
	o["reboot_required"] = h["reboot_required"] == "1"
	o["auto_updates"] = autoUpdates(h)
	o["patch"] = object{"allow_patch": h["allow_patch"] == "1", "stateful": h["stateful"] == "1", "engine": cmp.Or(h["engine"], "none")}
	return o
}

func (q *request) hosts() any {
	if q.id == "" {
		if q.Method != "GET" {
			fail(405)
		}
		out := []object{}
		for _, h := range q.rows("SELECT h.id,machine_id,hostname,os,ecosystem,group_name,owner_team_id,agent_version,last_seen,allow_patch,stateful,engine,reboot_required,auto_updates FROM hosts h WHERE "+visible+" ORDER BY h.id", q.role, q.uid) {
			out = append(out, hostView(h))
		}
		return out
	}
	h := q.host(q.id)
	switch q.Method {
	case "GET":
		o := hostView(h)
		// Installed versions include those recorded from jobs that
		// finished done, until the next real inventory replaces them.
		p, _ := q.effectiveInventory(h["id"])
		o["packages"] = p.Packages
		o["repos"] = p.Repos
		fs := []finding{}
		for _, r := range q.rows("SELECT data FROM findings WHERE host_id=?", q.id) {
			fs = append(fs, readFinding(r))
		}
		o["findings"] = fs
		o["libraries"], o["containers"] = len(p.Libraries), images(p.Containers)
		o["holds"] = objects(q.rows("SELECT id,host_id,package,plan_id,reason,created_at FROM holds WHERE host_id=? ORDER BY id", q.id), "id", "host_id", "plan_id")
		return o
	case "PATCH":
		var b struct {
			Group *string         `json:"group"`
			Team  json.RawMessage `json:"owner_team_id"`
		}
		q.decode(&b)
		if b.Team != nil {
			if q.role == "remediator" || q.scope != "" {
				fail(403)
			}
			var id *int64
			if json.Unmarshal(b.Team, &id) != nil || id != nil && q.one("SELECT id FROM teams WHERE id=?", *id) == nil {
				fail(400)
			}
			previous := q.host(q.id)["owner_team_id"]
			q.exec("UPDATE hosts SET owner_team_id=? WHERE id=?", id, q.id)
			if id != nil && previous != fmt.Sprint(*id) {
				q.handOver(q.id)
			}
		}
		if b.Group != nil {
			q.exec("UPDATE hosts SET group_name=? WHERE id=?", *b.Group, q.id)
		}
		q.rollout()
		return hostView(q.host(q.id))
	case "DELETE":
		if q.one("SELECT 1 FROM jobs WHERE host_id=? AND state IN ('sent','running')", q.id) != nil {
			fail(409)
		}
		q.exec("UPDATE plan_hosts SET state='skipped',updated_at=? WHERE host_id=? AND state='pending'", stamp(q.now), q.id)
		for _, d := range q.rows("SELECT * FROM deployments WHERE host_id=? AND state IN ('sent','running')", q.id) {
			q.changeDeployment(d, "lost", "deployment-lost")
		}
		q.exec("DELETE FROM hosts WHERE id=?", q.id)
		q.rollout()
		q.status = 204
		return nil
	}
	fail(405)
	return nil
}

func (q *request) exceptionList() []row {
	return q.rows("SELECT e.* FROM exceptions e LEFT JOIN hosts h ON h.id=e.host_id WHERE "+visible+" ORDER BY e.id", q.role, q.uid)
}

func (q *request) exceptions() any {
	switch q.Method {
	case "GET":
		if q.id == "" {
			return objects(q.exceptionList(), "id", "host_id")
		}
	case "DELETE":
		if q.id == "" {
			fail(404)
		}
		x := q.one("SELECT e.* FROM exceptions e LEFT JOIN hosts h ON h.id=e.host_id WHERE "+visible+" AND e.id=?", q.role, q.uid, q.id)
		if x == nil {
			fail(404)
		}
		q.exec("DELETE FROM exceptions WHERE id=?", q.id)
		q.refresh(x["cve_id"], number(x["host_id"]))
		q.rollout()
		q.status = 204
		return nil
	case "POST":
		if q.id != "" {
			fail(404)
		}
		var b struct {
			Host   *int64    `json:"host_id"`
			CVE    string    `json:"cve_id"`
			Reason string    `json:"reason"`
			Until  time.Time `json:"until"`
		}
		q.decode(&b)
		if b.Host == nil {
			if q.role == "remediator" {
				fail(403)
			}
		} else {
			q.host(*b.Host)
		}
		if b.CVE == "" || strings.TrimSpace(b.Reason) == "" || !b.Until.After(q.now) {
			fail(400)
		}
		id := q.exec("INSERT INTO exceptions(cve_id,host_id,reason,until,created_by,created_at) VALUES(?,?,?,?,?,?)", b.CVE, b.Host, b.Reason, stamp(b.Until), q.actor, stamp(q.now))
		var hostID int64
		if b.Host != nil {
			hostID = *b.Host
		}
		q.refresh(b.CVE, hostID)
		q.rollout()
		q.status = 201
		return objects(q.rows("SELECT * FROM exceptions WHERE id=?", id), "id", "host_id")[0]
	}
	fail(405)
	return nil
}

// Refresh exception state and deadlines without reloading OSV or moving last_seen.
func (q *request) refresh(cve string, hostID int64) {
	active := map[string]map[int64]bool{}
	var next time.Time
	for _, r := range q.rows("SELECT cve_id,host_id,until FROM exceptions") {
		if until := when(r["until"]); q.now.Before(until) {
			if next.IsZero() || until.Before(next) {
				next = until
			}
			c := r["cve_id"]
			if active[c] == nil {
				active[c] = map[int64]bool{}
			}
			active[c][number(r["host_id"])] = true
		}
	}
	if next.IsZero() {
		q.exec("DELETE FROM settings WHERE key='next_expiry'")
	} else {
		q.set("next_expiry", stamp(next))
	}
	// A user editing an exception only changes its own host and CVE.
	query := "SELECT data,urgent_sent,late_sent FROM findings WHERE status <> 'fixed'"
	var args []any
	if cve != "" {
		query += " AND cve_id=?"
		args = append(args, cve)
	}
	if hostID != 0 {
		query += " AND host_id=?"
		args = append(args, hostID)
	}
	for _, r := range q.rows(query, args...) {
		f := readFinding(r)
		status := "open"
		a := active[f.CVE]
		if a[0] || a[f.Host] {
			status = "exception"
		}
		if f.Status != status || status == "open" && q.now.After(f.Due) && r["late_sent"] != "1" {
			f.Status = status
			q.save(f, r)
			if cve == "" {
				q.audit("system", "api", "refresh", "hosts/"+strconv.FormatInt(f.Host, 10)+"/"+f.CVE)
			}
		}
	}
}
