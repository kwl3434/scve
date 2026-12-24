package server

import (
	"cmp"
	"encoding/json"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
)

// The owner follows the live host, then stays with its history. A refusal,
// cancellation or expiry made no change and does not displace an undo.
const latestChange = `(h.host_id IS NOT NULL AND h.action='redeploy' AND h.state='done' AND NOT EXISTS (
    SELECT 1 FROM deployments n WHERE n.host_id=h.host_id AND n.namespace=h.namespace AND n.kind=h.kind AND n.name=h.name
    AND n.id>h.id AND n.state IN ('done','rolled-back','rollback-failed')
 ))`

const deploymentQuery = `SELECT h.*,
 (SELECT u.id FROM deployments u WHERE u.undo_of=h.id AND u.state='rolled-back' ORDER BY u.id DESC LIMIT 1) AS undone_by,
 ` + latestChange + ` AS latest_change,
 (SELECT count(*) FROM deployments a WHERE h.state='sent' AND a.host_id=h.host_id
  AND (a.state='running' OR a.state='sent' AND a.id<h.id)) AS ahead
 FROM deployments h WHERE ` + visible

func (q *request) deployment(id any) row {
	d := q.one(deploymentQuery+" AND h.id=?", q.role, q.uid, id)
	if d == nil {
		fail(404)
	}
	q.showDeadline(d)
	return d
}

// A gateway works through its deployments one at a time. The time that it
// spends on earlier ones does not count against the next, up to a limit: nobody
// expects a start long after the click.
const queueLimit = 4 * time.Hour

// startDeadline is the end of the time in which a waiting deployment can start.
func (q *request) startDeadline(d row) time.Time {
	created := when(d["created_at"])
	from := created
	if d["host_id"] != "" {
		busy := q.one(`SELECT state,updated_at FROM deployments WHERE host_id=? AND id<>? AND started_at<>''
			ORDER BY state='running' DESC,updated_at DESC LIMIT 1`, d["host_id"], d["id"])
		signs := []string{busy["updated_at"]}
		if busy["state"] == jobRunning {
			// Its reports show that the gateway is still at work.
			signs = append(signs, q.one("SELECT reported_at FROM clusters WHERE host_id=?", d["host_id"])["reported_at"])
		}
		for _, s := range signs {
			if t := when(s); t.After(from) {
				from = t
			}
		}
	}
	end := from.Add(jobsig.DeployStart)
	if limit := created.Add(queueLimit); end.After(limit) {
		return limit
	}
	return end
}

func (q *request) showDeadline(d row) {
	if d["state"] == jobSent {
		d["not_after"] = stamp(q.startDeadline(d))
	}
}

// renewDeployment signs a waiting instruction again when its own time ends
// before the deadline. The agent accepts only 15 minutes, and asks the server
// once more before it starts.
func (q *request) renewDeployment(d row) {
	if q.now.Before(when(d["not_after"]).Add(-time.Minute)) {
		return
	}
	doc := deploymentDoc(d)
	doc.IssuedAt, doc.NotAfter = q.now, q.now.Add(jobsig.DeployStart)
	data, err := jobsig.EncodeDeploy(doc)
	check(err)
	d["document"], d["signature"], d["not_after"] = string(data), string(jobsig.Sign(q.signer, data)), stamp(doc.NotAfter)
	q.exec("UPDATE deployments SET document=?,signature=?,not_after=? WHERE id=?", data, []byte(d["signature"]), d["not_after"], d["id"])
}

func (q *request) deployments(action string) any {
	if q.Method == "POST" && q.role != "admin" && q.role != "remediator" {
		fail(403)
	}
	if q.id == "" {
		switch q.Method {
		case "GET":
			return q.deploymentList()
		case "POST":
			return q.startDeployment(nil)
		}
		fail(405)
	}
	d := q.deployment(q.id)
	switch {
	case action == "" && q.Method == "GET":
		o := deploymentView(d)
		events := []kube.Event{}
		for _, e := range q.rows("SELECT time,state,key,params FROM deployment_events WHERE deployment_id=? ORDER BY time,rowid", q.id) {
			ev := kube.Event{Time: when(e["time"]), State: e["state"], Key: e["key"]}
			check(json.Unmarshal([]byte(e["params"]), &ev.Params))
			events = append(events, ev)
		}
		o["events"] = events
		return o
	case action == "undo" && q.Method == "POST":
		return q.startDeployment(d)
	case action == "cancel" && q.Method == "POST":
		return q.cancelDeployment(d)
	}
	fail(404)
	return nil
}

func (q *request) deploymentList() any {
	query := deploymentQuery
	args := []any{q.role, q.uid}
	filters := q.URL.Query()
	if !kube.ValidWorkload(cmp.Or(filters.Get("namespace"), "default"), cmp.Or(filters.Get("kind"), "deployment"),
		cmp.Or(filters.Get("name"), "app"), "app") {
		fail(400)
	}
	for _, k := range []string{"host_id", "namespace", "kind", "name"} {
		if v := filters.Get(k); v != "" {
			if k == "host_id" && number(v) <= 0 {
				fail(400)
			}
			query += " AND h." + k + "=?"
			args = append(args, v)
		}
	}
	args = append(args, q.param("limit", 100, 1000))
	out := []object{}
	for _, d := range q.rows(query+" ORDER BY h.id DESC LIMIT ?", args...) {
		q.showDeadline(d)
		out = append(out, deploymentView(d))
	}
	return out
}

func deploymentDoc(d row) jobsig.Deploy {
	doc, err := jobsig.ParseDeploy([]byte(d["document"]))
	check(err)
	return doc
}

func canUndo(d row) bool {
	// The gateway says when the image before was the broken one.
	return d["latest_change"] == "1" && d["undone_by"] == "" && kube.ValidTxID(d["tx"]) && !strings.Contains(d["notes"], `"`+kube.NoteRepair+`"`)
}

func deploymentView(d row) object {
	doc := deploymentDoc(d)
	o := object{"timeout": doc.Timeout, "soak": doc.Soak, "repair": doc.Repair, "ahead": number(d["ahead"]), "can_undo": canUndo(d)}
	for _, k := range []string{"id", "host_id", "owner_team_id", "created_by_uid", "undo_of", "undone_by"} {
		o[k] = nil
		if d[k] != "" {
			o[k] = number(d[k])
		}
	}
	for _, k := range []string{"job_id", "hostname", "context", "namespace", "kind", "name", "container", "action", "before_image", "image", "state", "reason", "tx", "created_by", "created_at", "not_after", "started_at", "updated_at", "comment"} {
		o[k] = d[k]
	}
	o["params"], o["notes"] = json.RawMessage(d["params"]), json.RawMessage(d["notes"])
	return o
}

func (q *request) deployConflict(code string) {
	q.errorCode = code
	fail(409)
}

type deployInput struct {
	Host            int64   `json:"host_id"`
	Namespace       string  `json:"namespace"`
	Kind            string  `json:"kind"`
	Name            string  `json:"name"`
	Container       string  `json:"container"`
	Expected        string  `json:"expected"`
	Image           *string `json:"image"`
	Timeout         string  `json:"timeout"`
	Soak            string  `json:"soak"`
	Comment         string  `json:"comment"`
	OtherRepository bool    `json:"other_repository"`
	Repair          bool    `json:"repair"`
}

func (q *request) startDeployment(old row) any {
	var b deployInput
	var undoOf any
	var doc jobsig.Deploy
	var target string
	if old == nil {
		q.decode(&b)
		if b.Host <= 0 {
			fail(400)
		}
	} else {
		var u struct {
			Comment string `json:"comment"`
		}
		q.decode(&u)
		b.Host, b.Comment = number(old["host_id"]), u.Comment
		if b.Host == 0 {
			fail(404)
		}
	}
	h := q.one("SELECT h.machine_id FROM hosts h WHERE "+visible+" AND h.id=?", q.role, q.uid, b.Host)
	if h == nil {
		fail(404)
	}
	if old == nil {
		// An omitted or null image must never request a restart.
		if b.Image == nil {
			fail(400)
		}
		doc = jobsig.Deploy{Action: "redeploy", Namespace: b.Namespace, Kind: b.Kind, Name: b.Name,
			Container: b.Container, Expected: b.Expected, Image: *b.Image, Timeout: b.Timeout, Soak: b.Soak, Repair: b.Repair}
		target = cmp.Or(doc.Image, doc.Expected)
	} else {
		doc = deploymentDoc(old)
		doc.Action, doc.Expected, doc.Image, doc.Tx, doc.Repair = "undo", old["image"], "", old["tx"], false
		target, undoOf = old["before_image"], number(old["id"])
	}
	id, err := jobsig.NewID()
	check(err)
	doc.Schema, doc.ID, doc.MachineID = jobsig.DeploySchema, id, h["machine_id"]
	doc.IssuedAt, doc.NotAfter = q.now, q.now.Add(jobsig.DeployStart)
	invalid := jobsig.CheckDeploy(doc, h["machine_id"], q.now, nil) != nil
	if old == nil && invalid {
		fail(400)
	}
	if q.emergencyState().On {
		q.deployConflict("emergency_stop")
	}
	c := q.one("SELECT * FROM clusters WHERE host_id=?", b.Host)
	if c["allow_deploy"] != "1" {
		q.deployConflict("deploy_off")
	}
	if q.now.Sub(when(c["reported_at"])) > 15*time.Minute {
		q.deployConflict("gateway_silent")
	}
	if old != nil && (invalid || !canUndo(old) || old["context"] != c["context"]) {
		q.deployConflict("cannot_undo")
	}
	q.checkWorkload(c, doc, b.OtherRepository)
	if q.one(`SELECT id FROM deployments WHERE host_id=? AND namespace=? AND kind=? AND name=?
		AND state IN ('sent','running')`, b.Host, doc.Namespace, doc.Kind, doc.Name) != nil {
		q.deployConflict("busy")
	}
	data, err := jobsig.EncodeDeploy(doc)
	check(err)
	sig := jobsig.Sign(q.signer, data)
	now := stamp(q.now)
	n := q.exec(`INSERT INTO deployments(job_id,host_id,hostname,owner_team_id,context,namespace,kind,name,
		container,action,undo_of,before_image,image,state,document,signature,created_by,created_by_uid,created_at,not_after,updated_at,comment)
		SELECT ?,id,hostname,owner_team_id,?,?,?,?,?,?,?,?,?,'sent',?,?,?,?,?,?,?,? FROM hosts WHERE id=?`,
		id, c["context"], doc.Namespace, doc.Kind, doc.Name, doc.Container, doc.Action, undoOf, doc.Expected, target,
		data, sig, q.actor, q.uid, now, stamp(doc.NotAfter), now, deployText(b.Comment, 4096), b.Host)
	d := q.deployment(n)
	q.auditDetail = deploymentAudit(d)
	q.status = 201
	return deploymentView(d)
}

func (q *request) checkWorkload(cluster row, doc jobsig.Deploy, other bool) {
	var list []kube.Workload
	check(json.Unmarshal([]byte(cluster["workloads"]), &list))
	for _, w := range list {
		if w.Namespace != doc.Namespace || w.Kind != doc.Kind || w.Name != doc.Name {
			continue
		}
		for _, c := range w.Containers {
			if c.Name != doc.Container {
				continue
			}
			// Like the engine, allow restoring a broken rollout, and a
			// repair that a person asked for.
			if w.Refusal != "" && !(w.Refusal == kube.ReasonUnhealthy && (doc.Action == "undo" || doc.Repair)) {
				q.deployConflict("workload_refused")
			}
			if doc.Expected != c.Image {
				q.deployConflict("image_changed")
			}
			if doc.Action == "undo" {
				return
			}
			switch {
			case doc.Image != "" && kube.NormalizeImage(doc.Image) == kube.NormalizeImage(c.Image):
				q.deployConflict("same_image")
			case doc.Image == "" && !c.Always:
				q.deployConflict("not_always")
			case doc.Image != "" && !other && kube.Repository(doc.Image) != kube.Repository(c.Image):
				q.deployConflict("other_repository")
			}
			return
		}
	}
	fail(404)
}

func (q *request) cancelDeployment(d row) any {
	q.optional(&struct{}{})
	switch d["state"] {
	case jobSent:
		q.changeDeployment(d, jobCancelled, "")
	case jobRunning:
		doc := deploymentDoc(d)
		timeout, err := time.ParseDuration(doc.Timeout)
		check(err)
		soak, err := jobsig.SoakDuration(doc.Soak)
		check(err)
		if q.now.Sub(when(d["updated_at"])) < timeout+soak+45*time.Minute {
			q.deployConflict("running")
		}
		q.changeDeployment(d, "lost", "")
	default:
		q.deployConflict("finished")
	}
	q.auditDetail = deploymentAudit(d)
	return deploymentView(d)
}

func deploymentAudit(d row) object {
	o := object{"id": number(d["id"]), "host_id": number(d["host_id"])}
	for _, k := range []string{"hostname", "context", "namespace", "kind", "name", "container", "action", "before_image", "image", "state"} {
		o[k] = d[k]
	}
	return o
}

func (q *request) changeDeployment(d row, state, action string) {
	d["state"], d["updated_at"] = state, stamp(q.now)
	q.exec("UPDATE deployments SET state=?,updated_at=? WHERE id=?", state, d["updated_at"], d["id"])
	if action != "" {
		q.record(cmp.Or(q.actor, "system"), cmp.Or(q.via, "api"), action, "deployments/"+d["id"], jsonText(deploymentAudit(d)))
	}
}

func (q *request) expireDeployments() {
	for _, d := range q.rows("SELECT * FROM deployments WHERE state='sent'") {
		if !q.now.Before(q.startDeadline(d)) {
			q.changeDeployment(d, jobExpired, "deployment-expired")
		}
	}
}
