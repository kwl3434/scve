package server_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/container"
	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/store"
)

func TestUndoWorkloadChecks(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.stop(true)
	answers(t, "emergency stop before undo eligibility", g.undo(g.alice, id), 409, "emergency_stop")
	g.stop(false)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	for _, reason := range []string{kube.ReasonGitOps, kube.ReasonOwned, kube.ReasonPaused, kube.ReasonOnDelete, kube.ReasonEmpty} {
		g.items[0]["refusal"] = reason
		g.report(nil)
		answers(t, reason, g.undo(g.alice, id), 409, "workload_refused")
	}
	g.items[0]["refusal"] = kube.ReasonUnhealthy
	g.runs("web", "corp/web:3")
	answers(t, "unhealthy but changed", g.undo(g.alice, id), 409, "image_changed")
	g.runs("web", "corp/web:2")
	answers(t, "restore unhealthy workload", g.undo(g.alice, id), 201, "")
}

func TestDeploymentRestartNeedsExplicitImage(t *testing.T) {
	g := newGate(t)
	g.items[0]["containers"].([]object)[0]["always"] = true
	g.report(nil)
	for _, change := range []func(object){with("image", nil), func(b object) { delete(b, "image") }} {
		answers(t, "missing image", g.alice.do("POST", "/deployments", g.ask(change)), 400, "")
	}
	id, job := g.start(with("image", ""))
	g.finish(job, "done", "corp/web:1", "corp/web:1")
	undo := g.undo(g.alice, id)
	answers(t, "undo same tag", undo, 201, "")
	x, doc := g.listed("web")
	if doc.Expected != "corp/web:1" || doc.Tx != txOf(job) || doc.Image != "" {
		t.Fatal("unexpected same-tag undo")
	}
	digest := "corp/web@sha256:" + strings.Repeat("a", 64)
	g.claim(str(x, "id"))
	g.tell(str(x, "id"), g.result(job, "rolled-back", "corp/web:1", digest))
	d := g.admin.getMap("/deployments/" + id)
	if str(d, "undone_by") != str(asMap(t, undo.body), "id") || boolean(d, "can_undo") {
		t.Fatal("undo missing from original deployment")
	}
	if got := str(g.admin.getMap("/deployments/"+str(d, "undone_by")), "image"); got != digest {
		t.Errorf("undo restored %q, want %q", got, digest)
	}
}

func TestDeploymentDuplicateDoesNotDelayGiveUp(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.claim(job)
	step := object{"events": []object{kubeEvent(T0, "installing")}}
	g.tell(job, step)
	g.wait(55 * time.Minute)
	g.tell(job, step)
	g.wait(time.Minute)
	answers(t, "give up after 56 minutes", g.cancel(id), 200, "")
	result := g.result(job, "done", "corp/web:1", "corp/web:2")
	result["notes"] = []string{strings.Repeat("x", 2<<20)}
	g.tell(job, result)
	g.wait(time.Second)
	g.tell(job, g.result(job, "rollback-failed", "corp/web:2", "corp/web:3"))
	d := g.admin.getMap("/deployments/" + id)
	if str(d, "state") != "done" || str(d, "image") != "corp/web:2" || g.steps(id) != "installing done" || !tm(t, d, "updated_at").Equal(T0.Add(56*time.Minute)) {
		t.Errorf("late or duplicate result changed the deployment")
	}
}

func TestDeploymentUndoHistory(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	later := from("web", "corp/web:2", "corp/web:3")
	_, job = g.start(later)
	g.tell(job, g.result(job, "refused", "", ""))
	answers(t, "undo after refusal", g.undo(g.alice, id), 201, "")
	x, _ := g.listed("web")
	g.finish(str(x, "id"), "refused", "", "")
	newer, job := g.start(later)
	answers(t, "undo while busy", g.undo(g.alice, id), 409, "busy")
	g.finish(job, "done", "corp/web:2", "corp/web:3")
	g.runs("web", "corp/web:3")
	answers(t, "undo of older deployment", g.undo(g.alice, id), 409, "cannot_undo")
	answers(t, "undo of newer deployment", g.undo(g.alice, newer), 201, "")
	x, _ = g.listed("web")
	g.finish(str(x, "id"), "rolled-back", "corp/web:3", "corp/web:2")
	g.runs("web", "corp/web:2")
	answers(t, "undo twice", g.undo(g.alice, newer), 409, "cannot_undo")
	answers(t, "undo after another undo", g.undo(g.alice, id), 409, "cannot_undo")
}

func TestChangedGatewayCancelsPendingDeployment(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.report(with("context", "other"))
	if g.claim(job) != "cancelled" || g.state(id) != "cancelled" || len(g.agent.getItems("/agent/deploys")) != 0 {
		t.Fatal("pending instruction followed the gateway to another context")
	}
}

func TestDeploymentLongDiagnosticBeforeState(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.claim(job)
	long := strings.Repeat("실패", 1500000)
	r := g.agent.do("POST", "/agent/deploys/"+job+"/events", object{
		"notes": []string{long}, "state": "refused", "reason": kube.ReasonKubectl,
	})
	if r.status != 200 {
		t.Fatalf("long diagnostic: %d", r.status)
	}
	d := g.admin.getMap("/deployments/" + id)
	notes := strs(d["notes"])
	if str(d, "state") != "refused" || str(d, "reason") != kube.ReasonKubectl ||
		len(notes) != 1 || len(notes[0]) > 512 || !strings.HasSuffix(notes[0], "…") || strings.ContainsRune(notes[0], '�') {
		t.Fatal("final state or truncated note missing")
	}
}

func TestDeploymentReportRawLimit(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.claim(job)
	// No Content-Length. The single diagnostic would fit after trimming.
	body := io.MultiReader(strings.NewReader(`{"notes":["`), strings.NewReader(strings.Repeat("x", 16<<20)),
		strings.NewReader(`"],"state":"refused"}`))
	req, err := http.NewRequest("POST", g.e.ts.URL+"/api/v1/agent/deploys/"+job+"/events", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.agent.bearer)
	res, err := g.agent.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 413 || g.state(id) != "running" {
		t.Fatalf("oversized report: %d, %s, want 413, running", res.StatusCode, g.state(id))
	}
	g.tell(job, g.result(job, "refused", "", ""))
}

func TestImageFindingsNeedAllFeeds(t *testing.T) {
	g := newGate(t)
	addNpm(t, g.e)
	g.admin.want("PATCH", "/settings", object{"discovery": object{"containers": true, "libraries": true}}, 200)
	p := toPayload(t, payloadMap(t, debian12, mH1, nH1))
	clean := library("lodash", "4.17.21", "/app")
	open := library("lodash", "4.17.15", "/app")
	missing := agent.Library{Ecosystem: "PyPI", Name: "requests", Version: "2.0.0", Location: "/app"}
	for _, tc := range []struct {
		name  string
		image agent.Image
	}{
		{"missing OS feed", agent.Image{ID: "alpine", Version: "3.22.1",
			Packages: []agent.Package{{Name: "musl", Version: "1.2.5-r0"}}, Libraries: []agent.Library{clean}}},
		{"missing library feed", agent.Image{ID: "debian", Version: "12", Packages: p.Packages, Libraries: []agent.Library{missing}}},
		{"partial library match", agent.Image{Libraries: []agent.Library{open, missing}}},
		{"unreadable packages", agent.Image{Problem: "unreadable", Libraries: []agent.Library{clean}}},
	} {
		tc.image.Containers = []container.Container{{ID: "web", Image: "corp/web:1"}}
		p.Containers = []agent.Image{tc.image}
		if err := g.e.trySend(g.cfg[mH1], p); err != nil {
			t.Fatal(err)
		}
		box := toItems(t, g.workload(g.alice, "web")["containers"])[0]
		if f, ok := box["findings"]; !ok || f != nil {
			t.Errorf("%s: findings = %v, want null", tc.name, f)
		}
	}
}

func TestDeploymentImageInventoryRefresh(t *testing.T) {
	g := newGate(t)
	g.admin.want("PATCH", "/settings", object{"discovery": object{"containers": true}}, 200)
	p := toPayload(t, payloadMap(t, debian12, mH1, nH1))
	image := agent.Image{ID: "debian", Version: "12", Packages: p.Packages,
		Containers: []container.Container{{ID: "web", Image: "docker.io/corp/web:1"}}}
	check := func(list []agent.Image, known bool) {
		t.Helper()
		p.Containers = list
		if err := g.e.trySend(g.cfg[mH1], p); err != nil {
			t.Fatal(err)
		}
		w := g.workload(g.alice, "web")
		f := toItems(t, w["containers"])[0]["findings"]
		if !known {
			if f != nil {
				t.Errorf("removed image: %v, want null", f)
			}
			return
		}
		counts, ok := f.(object)
		if !ok || str(counts, "urgent") != "2" || str(counts, "high") != "3" || str(counts, "normal") != "5" {
			t.Errorf("last reported image: %v, want 2/3/5", f)
		}
	}
	check([]agent.Image{image}, true)
	check(nil, true)
	check([]agent.Image{}, false)
}

func TestDeploymentLateResultBeforeUndoClaim(t *testing.T) {
	g := newGate(t)
	id, first := g.start(nil)
	g.finish(first, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	next, second := g.start(from("web", "corp/web:2", "corp/web:3"))
	g.claim(second)
	g.wait(56 * time.Minute)
	answers(t, "give up", g.cancel(next), 200, "")
	g.report(nil)
	answers(t, "undo", g.undo(g.alice, id), 201, "")
	x, _ := g.listed("web")
	g.tell(second, g.result(second, "done", "corp/web:2", "corp/web:3"))
	if g.claim(str(x, "id")) != "cancelled" {
		t.Fatal("claimed undo after a newer change was confirmed")
	}
}

func TestDeploymentGatewayReenrollment(t *testing.T) {
	g := newGate(t)
	id, _ := g.start(nil)
	cfg := g.e.enroll(g.admin, "web")
	if err := g.e.trySend(cfg, toPayload(t, payloadMap(t, debian12, mH1, nH1))); err != nil {
		t.Fatal(err)
	}
	g.agent.want("GET", "/agent/deploys", nil, 401)
	g.agent = g.e.withToken(cfg.Token)
	if g.cluster(g.admin) != nil || g.state(id) != "cancelled" || len(g.agent.getItems("/agent/deploys")) != 0 {
		t.Fatal("the new enrollment inherited the gateway or a pending deployment")
	}
	answers(t, "before the first new report", g.alice.do("POST", "/deployments", g.ask(nil)), 409, "deploy_off")
	g.report(nil)
	g.start(nil)
}

func TestWorkloadReportValidation(t *testing.T) {
	g := newGate(t)
	g.wait(time.Minute)
	for _, list := range [][]object{
		{service("bad name", "corp/web:1", "")},
		{service("web", "corp/web:1", ""), service("web", "corp/web:2", "")},
	} {
		r := g.post(g.agent, object{"schema": "scve.workloads/v1", "context": "new", "workloads": list})
		answers(t, "invalid list", r, 400, "")
	}
	if c := g.cluster(g.alice); str(c, "context") != "prod" || !tm(t, c, "reported_at").Equal(T0) {
		t.Fatal("invalid report replaced the last valid list")
	}
	g.items = append(g.items, service("api", "corp/api:1", ""))
	g.report(nil)
	items := toItems(t, g.cluster(g.alice)["workloads"])
	if len(items) != 2 || str(items[0], "name") != "api" || str(items[1], "name") != "web" {
		t.Fatal("workloads out of order")
	}
	for _, filter := range []string{"kind=pod", "namespace=--all", "name=bad+name", "limit=0", "host_id=abc"} {
		answers(t, filter, g.admin.do("GET", "/deployments?"+filter, nil), 400, "")
	}
}

func TestUnsupportedWorkloadImages(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.wait(16 * time.Minute)
	g.items = append(g.items, service("api", "corp/api:1", ""), service("app", "my_app:1", ""),
		service("upper", "registry.corp/Web:1", ""), service("bad", "corp/web:1 --all", ""))
	g.items[1]["containers"] = append(g.items[1]["containers"].([]object), object{"name": "sidecar", "image": "my_app:1"})
	g.runs("web", "corp/web:2")
	for _, name := range []string{"app", "upper", "bad"} {
		w := g.workload(g.alice, name)
		image := str(toItems(t, w["containers"])[0], "image")
		if str(w, "refusal") != kube.ReasonImage {
			t.Errorf("%s: missing image refusal", image)
		}
		answers(t, image, g.alice.do("POST", "/deployments", g.ask(from(name, image, "corp/app:2"))), 400, "")
	}
	g.start(from("api", "corp/api:1", "corp/api:2"))
	answers(t, "undo after refreshed list", g.undo(g.alice, id), 201, "")
}

func TestRepairOfUnhealthyWorkload(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	answers(t, "undo", g.undo(g.alice, id), 201, "")
	x, _ := g.listed("web")
	g.finish(str(x, "id"), "rollback-failed", "corp/web:2", "corp/web:1")
	g.items[0]["refusal"] = kube.ReasonUnhealthy
	g.runs("web", "corp/web:1")
	again := func(repair any) resp { return g.alice.do("POST", "/deployments", g.ask(with("repair", repair))) }
	answers(t, "not confirmed", again(false), 409, "workload_refused")
	answers(t, "not a boolean", again("yes"), 400, "")
	g.items[0]["refusal"] = kube.ReasonGitOps
	g.report(nil)
	answers(t, "managed by another tool", again(true), 409, "workload_refused")
	g.items[0]["refusal"] = kube.ReasonUnhealthy
	g.report(nil)
	r := again(true)
	answers(t, "repair", r, 201, "")
	x, doc := g.listed("web")
	if !doc.Repair || doc.Image != "corp/web:2" {
		t.Errorf("signed: %+v", doc)
	}
	g.claim(str(x, "id"))
	done := g.result(str(x, "id"), "done", "corp/web:1", "corp/web:2")
	done["notes"] = []string{kube.NoteRepair}
	g.tell(str(x, "id"), done)
	d := g.admin.getMap("/deployments/" + str(asMap(t, r.body), "id"))
	if !boolean(d, "repair") || boolean(d, "can_undo") {
		t.Errorf("after the repair: repair %v, can undo %v; the previous image was broken", d["repair"], d["can_undo"])
	}
}

// Asked for a repair, but the gateway found the workload healthy.
func TestUndoAfterNeedlessRepair(t *testing.T) {
	g := newGate(t)
	id, job := g.start(with("repair", true))
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	answers(t, "undo", g.undo(g.alice, id), 201, "")
	if _, doc := g.listed("web"); doc.Repair || doc.Action != "undo" {
		t.Errorf("signed: %+v", doc)
	}
}

// The time that a gateway spends on earlier deployments does not use up the
// time of the next one.
func TestDeploymentsWaitForEachOther(t *testing.T) {
	g := newGate(t)
	g.items = append(g.items, service("api", "corp/api:1", ""), service("late", "corp/late:1", ""))
	g.report(nil)
	_, web := g.start(nil)
	api, _ := g.start(from("api", "corp/api:1", "corp/api:2"))
	late, _ := g.start(from("late", "corp/late:1", "corp/late:2"))
	ahead := func(id string) string { return str(g.admin.getMap("/deployments/"+id), "ahead") }
	if a, b := ahead(api), ahead(late); a != "1" || b != "2" {
		t.Errorf("%s and %s ahead, want 1 and 2", a, b)
	}
	g.claim(web)
	for range 4 { // 20 minutes, with the reports of a busy gateway
		g.wait(5 * time.Minute)
		g.report(nil)
	}
	if a, b := g.state(api), ahead(api); a != "sent" || b != "1" {
		t.Fatalf("behind a running deployment: %s, %s ahead", a, b)
	}
	g.tell(web, g.result(web, "done", "corp/web:1", "corp/web:2"))
	g.wait(time.Minute)
	x, doc := g.listed("api")
	if now := g.e.clock.Now(); !doc.IssuedAt.Equal(now) || !doc.NotAfter.Equal(now.Add(15*time.Minute)) {
		t.Errorf("may start from %s to %s", doc.IssuedAt, doc.NotAfter)
	}
	if ahead(api) != "0" || ahead(late) != "1" {
		t.Error("the first deployment still counts")
	}
	g.finish(str(x, "id"), "done", "corp/api:1", "corp/api:2")
	// Now the gateway is gone: the usual 15 minutes, from its last sign.
	g.wait(15*time.Minute - time.Second)
	if s := g.state(late); s != "sent" {
		t.Errorf("before the end: %s", s)
	}
	g.wait(time.Second)
	if n := len(g.agent.getItems("/agent/deploys")); n != 0 || g.state(late) != "expired" {
		t.Errorf("at the end: %d listed, %s", n, g.state(late))
	}
}

func TestDeploymentQueueEnds(t *testing.T) {
	g := newGate(t)
	g.items = append(g.items, service("api", "corp/api:1", ""))
	g.report(nil)
	_, web := g.start(nil)
	api, job := g.start(from("api", "corp/api:1", "corp/api:2"))
	g.claim(web)
	for range 47 {
		g.wait(5 * time.Minute)
		g.report(nil)
	}
	if s := g.claimable(api); s != "sent" {
		t.Errorf("after 3:55 hours: %s", s)
	}
	g.wait(5 * time.Minute)
	g.report(nil)
	if s := g.claim(job); s != "expired" {
		t.Errorf("after 4 hours: %s", s)
	}
}

// claimable is the state of a deployment after the agent has asked for its list.
func (g *gate) claimable(id string) string {
	g.t.Helper()
	g.agent.getItems("/agent/deploys")
	return g.state(id)
}

// The headers of the kernel are no way into a container.
func TestImageKernelPackages(t *testing.T) {
	g := newGate(t)
	g.admin.want("PATCH", "/settings", object{"discovery": object{"containers": true}}, 200)
	p := toPayload(t, payloadMap(t, debian12, mH1, nH1))
	send := func() string {
		t.Helper()
		p.Containers = []agent.Image{{ID: "debian", Version: "12", Packages: p.Packages, Containers: []container.Container{{ID: "web", Image: "corp/web:1"}}}}
		if err := g.e.trySend(g.cfg[mH1], p); err != nil {
			t.Fatal(err)
		}
		f, _ := toItems(t, g.workload(g.alice, "web")["containers"])[0]["findings"].(object)
		return str(f, "urgent") + "/" + str(f, "high") + "/" + str(f, "normal")
	}
	if got := send(); got != "2/3/5" {
		t.Fatalf("findings %s", got)
	}
	// What an earlier version found is gone, and nobody is said to have fixed it.
	db, err := store.Open(g.e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO findings(host_id,place,package,cve_id,data)
		SELECT host_id,place,'linux-libc-dev',cve_id,json_set(data,'$.package','linux-libc-dev') FROM findings WHERE place<>'' LIMIT 1`)
	if err != nil {
		t.Fatal(err)
	}
	if got := send(); got != "2/3/5" {
		t.Errorf("after the update: %s", got)
	}
	var left, removed, fixed int
	err = db.QueryRow(`SELECT (SELECT count(*) FROM findings WHERE package='linux-libc-dev'),
		(SELECT count(*) FROM history WHERE package='linux-libc-dev' AND status='removed'),
		(SELECT count(*) FROM history WHERE package='linux-libc-dev' AND status='fixed')`).Scan(&left, &removed, &fixed)
	if cerr := db.Close(); err != nil || cerr != nil || left != 0 || removed != 1 || fixed != 0 {
		t.Errorf("old finding: %d left, %d removed, %d fixed, %v %v", left, removed, fixed, err, cerr)
	}
	for i, v := range p.Packages {
		if v.Source == "" {
			p.Packages[i].Source = v.Name // the data is about the source
		}
		p.Packages[i].Name = "linux-headers-" + strings.TrimPrefix(v.Name, "lib")
	}
	if got := send(); got != "0/0/0" {
		t.Errorf("kernel packages: %s", got)
	}
}
