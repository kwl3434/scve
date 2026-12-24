package server

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
)

func (q *request) agentDeploys() any {
	if q.path == "agent/deploys" {
		if q.Method != "GET" {
			fail(405)
		}
		out := []object{}
		for _, d := range q.rows(`SELECT * FROM deployments
			WHERE host_id=(SELECT host_id FROM tokens WHERE id=?)
			AND state IN ('sent','running') ORDER BY state,id`, q.token) {
			if d["state"] == jobSent {
				if !q.now.Before(q.startDeadline(d)) {
					q.changeDeployment(d, jobExpired, "deployment-expired")
					continue
				}
				q.renewDeployment(d)
			}
			out = append(out, object{"id": d["job_id"], "state": d["state"], "job": []byte(d["document"]), "sig": []byte(d["signature"])})
		}
		return out
	}
	d := q.agentDeployment()
	if q.Method == "GET" {
		q.claimDeployment(d)
	} else {
		q.deploymentReport(d)
	}
	return object{"id": d["job_id"], "state": d["state"]}
}

func (q *request) agentDeployment() row {
	id, sub, has := strings.Cut(strings.TrimPrefix(q.path, "agent/deploys/"), "/")
	claim := !has && q.Method == "GET"
	report := sub == "events" && q.Method == "POST"
	if !jobsig.ValidID(id) || !claim && !report {
		fail(404)
	}
	d := q.one("SELECT * FROM deployments WHERE job_id=? AND host_id=(SELECT host_id FROM tokens WHERE id=?)", id, q.token)
	if d == nil {
		fail(404)
	}
	return d
}

// The creator's account, role and team can all change after signing.
func (q *request) claimDeployment(d row) {
	if d["state"] != jobSent {
		return
	}
	switch {
	case !q.now.Before(q.startDeadline(d)):
		q.changeDeployment(d, jobExpired, "deployment-expired")
	// A late result from a lost deployment can supersede a pending undo.
	case d["action"] == "undo" && q.one("SELECT 1 FROM deployments h WHERE h.id=? AND "+latestChange, d["undo_of"]) == nil:
		q.changeDeployment(d, jobCancelled, "deployment-cancelled")
	case q.emergencyState().On || q.one(`SELECT 1 FROM users u JOIN hosts h ON h.id=?
		JOIN clusters c ON c.host_id=h.id AND c.allow_deploy=1 AND c.context=?
		WHERE u.id=? AND u.disabled=0 AND (u.role='admin' OR
		(u.role='remediator' AND h.owner_team_id IN (SELECT team_id FROM team_members WHERE user_id=u.id)))`,
		d["host_id"], d["context"], d["created_by_uid"]) == nil:
		q.changeDeployment(d, jobCancelled, "deployment-cancelled")
	default:
		q.changeDeployment(d, jobRunning, "deployment-claim")
		q.exec("UPDATE deployments SET started_at=? WHERE id=?", stamp(q.now), d["id"])
	}
}

func deployText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	n -= len("…")
	for !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func deployParams(list []string) string {
	out := []string{}
	for _, s := range list[:min(len(list), 16)] {
		out = append(out, deployText(s, 512))
	}
	return jsonText(out)
}

// Trim diagnostic strings before applying the decoded size limit. The final state
// can come after the entire event list. Decode strictly in the transaction
// just like any other request, after checking the agent again.
func readDeploymentReport(r *http.Request) int {
	var buf bytes.Buffer
	in := jsontext.NewDecoder(r.Body)
	out := jsontext.NewEncoder(&buf)
	for {
		t, err := in.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return bodyError(err)
		}
		if t.Kind() == '"' {
			t = jsontext.String(deployText(t.String(), 4096))
		}
		if err := out.WriteToken(t); err != nil {
			return bodyError(err)
		}
		if out.OutputOffset() > 8<<20 {
			return http.StatusRequestEntityTooLarge
		}
	}
	r.Body = io.NopCloser(&buf)
	r.ContentLength = int64(buf.Len())
	return 0
}

func (q *request) deploymentReport(d row) {
	var r agent.DeployReport
	q.decode(&r)
	switch r.State {
	case "", kube.StateDone, kube.StateRefused, kube.StateRolledBack, kube.StateRollbackFailed:
	default:
		fail(400)
	}
	switch d["state"] {
	case jobSent:
		if r.State != kube.StateRefused {
			q.deployConflict("not_running")
		}
	case jobRunning, "lost":
	default:
		q.duplicateReport = true
		return
	}
	changed := false
	for _, e := range r.Events {
		if e.Time.IsZero() || e.State == "" {
			fail(400)
		}
		// Fixed precision keeps fractional seconds in chronological order.
		t := e.Time.UTC().Format("2006-01-02T15:04:05.000000000Z")
		res, err := q.tx.Exec(`INSERT OR IGNORE INTO deployment_events(deployment_id,time,state,key,params)
			VALUES(?,?,?,?,?)`, d["id"], t, deployText(e.State, 64), deployText(e.Key, 128), deployParams(e.Params))
		check(err)
		n, err := res.RowsAffected()
		check(err)
		changed = changed || n != 0
	}
	if r.State != "" {
		// A same-tag pull can be undone to a digest. Keep the agent's
		// actual images when reported and the signed targets otherwise.
		if len(r.Before) <= 4096 && kube.ValidImage(r.Before) {
			d["before_image"] = r.Before
		}
		if len(r.After) <= 4096 && kube.ValidImage(r.After) {
			d["image"] = r.After
		}
		q.exec(`UPDATE deployments SET before_image=?,image=?,reason=?,params=?,notes=?,tx=? WHERE id=?`,
			d["before_image"], d["image"], deployText(r.Reason, 128), deployParams(r.Params), deployParams(r.Notes), deployText(r.Tx, 128), d["id"])
		d["state"] = r.State
		changed = true
	}
	if changed {
		q.changeDeployment(d, d["state"], "")
		q.auditDetail = deploymentAudit(d)
	} else {
		q.duplicateReport = true
	}
}
