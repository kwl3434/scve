package server

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/kube"
)

// A finding names one place, even when the same files were reported under
// several tags. Keep the normalized image names alongside that place.
type inventoryImage struct {
	Container string   `json:"container"`
	Names     []string `json:"names"`
	Unknown   bool     `json:"unknown,omitempty"`
}

type workloadKey struct {
	host, namespace, kind, name string
}

func (q *request) workloads() any {
	host := number(q.one("SELECT host_id FROM tokens WHERE id=?", q.token)["host_id"])
	if host == 0 {
		fail(409)
	}
	var b agent.Workloads
	q.decodeGzip(&b, 8<<20)
	if b.Schema != "scve.workloads/v1" || len(b.Workloads) > 5000 || b.Off && b.Problem != "" ||
		(b.Off || b.Problem != "") != (b.Workloads == nil) {
		fail(400)
	}
	if b.Off {
		q.removeGateway(host)
		return object{}
	}
	compare := func(a, b kube.Workload) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	}
	slices.SortFunc(b.Workloads, compare)
	for i, w := range b.Workloads {
		if i > 0 && compare(b.Workloads[i-1], w) == 0 || w.Wanted < 0 || w.Available < 0 || len(w.Containers) == 0 {
			fail(400)
		}
		names := map[string]bool{}
		deployable := false
		for _, c := range w.Containers {
			if !kube.ValidWorkload(w.Namespace, w.Kind, w.Name, c.Name) || names[c.Name] {
				fail(400)
			}
			names[c.Name] = true
			deployable = deployable || kube.ValidImage(c.Image)
		}
		// Kubernetes can store images outside the deployer's syntax.
		// CheckDeploy validates the selected container's expected image.
		if !deployable && w.Refusal == "" {
			b.Workloads[i].Refusal = kube.ReasonImage
			b.Workloads[i].Params = []string{w.Containers[0].Image}
		}
	}
	// Never carry a pending instruction or a stale list to another cluster.
	if old := q.one("SELECT context FROM clusters WHERE host_id=?", host); old != nil && old["context"] != b.Context {
		q.removeGateway(host)
	}
	q.exec(`INSERT INTO clusters(host_id,context,allow_deploy,problem,reported_at) VALUES(?,?,?,?,?)
		ON CONFLICT(host_id) DO UPDATE SET allow_deploy=excluded.allow_deploy,
		problem=excluded.problem,reported_at=excluded.reported_at`,
		host, b.Context, b.AllowDeploy, deployText(b.Problem, 4096), stamp(q.now))
	if b.Problem == "" {
		q.exec("UPDATE clusters SET workloads=?,listed_at=? WHERE host_id=?", jsonText(b.Workloads), stamp(q.now), host)
	}
	return object{}
}

func (q *request) removeGateway(host int64) {
	for _, d := range q.rows("SELECT * FROM deployments WHERE host_id=? AND state='sent'", host) {
		q.changeDeployment(d, jobCancelled, "gateway-removed")
	}
	q.exec("DELETE FROM clusters WHERE host_id=?", host)
}

// Join only visible inventories to their own open findings. A successful
// match with no findings is distinct from an image we could not check.
func (q *request) imageFindings(boxes map[string][]object) {
	if len(boxes) == 0 {
		return
	}
	type place struct{ host, container string }
	type issue struct{ cve, pkg string }
	names := map[place][]string{}
	issues := map[string]map[issue]string{}
	for _, h := range q.rows("SELECT h.id,h.images FROM hosts h WHERE h.images<>'[]' AND "+visible, q.role, q.uid) {
		var list []inventoryImage
		check(json.Unmarshal([]byte(h["images"]), &list))
		for _, im := range list {
			key := place{h["id"], im.Container}
			for _, name := range im.Names {
				if boxes[name] == nil {
					continue
				}
				names[key] = append(names[key], name)
				if !im.Unknown && issues[name] == nil {
					issues[name] = map[issue]string{}
				}
			}
		}
	}
	if len(names) != 0 {
		for _, f := range q.rows(`SELECT f.host_id,json_extract(f.data,'$.container') AS container,f.cve_id,f.package,f.priority
			FROM findings f JOIN hosts h ON h.id=f.host_id
			WHERE f.status='open' AND f.place LIKE 'container|%' AND `+visible, q.role, q.uid) {
			key := issue{f["cve_id"], f["package"]}
			for _, name := range names[place{f["host_id"], f["container"]}] {
				// Partial or previous findings alone cannot establish a count.
				if issues[name] == nil {
					continue
				}
				if priorityRank[f["priority"]] > priorityRank[issues[name][key]] {
					issues[name][key] = f["priority"]
				}
			}
		}
	}
	for name, found := range issues {
		counts := map[string]int{"urgent": 0, "high": 0, "normal": 0}
		for _, priority := range found {
			counts[priority]++
		}
		for _, box := range boxes[name] {
			box["findings"] = counts
		}
	}
}

func (q *request) clusters() any {
	out := []object{}
	clusters := q.rows("SELECT c.*,h.hostname FROM clusters c JOIN hosts h ON h.id=c.host_id WHERE "+visible+" ORDER BY h.hostname,h.id", q.role, q.uid)
	if len(clusters) == 0 {
		return out
	}
	open := map[workloadKey]object{}
	for _, d := range q.rows("SELECT id,host_id,namespace,kind,name,state FROM deployments h WHERE state IN ('sent','running') AND "+visible, q.role, q.uid) {
		key := workloadKey{d["host_id"], d["namespace"], d["kind"], d["name"]}
		open[key] = object{"id": number(d["id"]), "state": d["state"]}
	}
	byImage := map[string][]object{}
	for _, c := range clusters {
		var list []kube.Workload
		check(json.Unmarshal([]byte(c["workloads"]), &list))
		items := make([]object, 0, len(list))
		for _, w := range list {
			boxes := make([]object, 0, len(w.Containers))
			for _, b := range w.Containers {
				box := object{"name": b.Name, "image": b.Image, "always": b.Always, "findings": nil}
				image := kube.NormalizeImage(b.Image)
				byImage[image] = append(byImage[image], box)
				boxes = append(boxes, box)
			}
			key := workloadKey{c["host_id"], w.Namespace, w.Kind, w.Name}
			items = append(items, object{"namespace": w.Namespace, "kind": w.Kind, "name": w.Name, "wanted": w.Wanted,
				"available": w.Available, "containers": boxes, "refusal": w.Refusal, "params": w.Params, "deployment": open[key]})
		}
		var listed any
		if c["listed_at"] != "" {
			listed = c["listed_at"]
		}
		out = append(out, object{"host_id": number(c["host_id"]), "hostname": c["hostname"], "context": c["context"],
			"allow_deploy": c["allow_deploy"] == "1", "problem": c["problem"], "reported_at": c["reported_at"], "listed_at": listed, "workloads": items})
	}
	q.imageFindings(byImage)
	return out
}
