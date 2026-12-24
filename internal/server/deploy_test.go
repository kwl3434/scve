package server_test

// Deployments to Kubernetes started from the manager
// (.internal/spec/m6-manager-k8s.md, "Manager side"). Most tests speak HTTP as
// the agent of a gateway does; the last one runs the real agent with a fake
// kubectl. The JSON names of a deployment are the column names of migration 13.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/container"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/patch"
)

type object = map[string]any

// ---------------------------------------------------------------- helpers

// gate is host H1 of team A: its agent may deploy to a cluster.
type gate struct {
	*fleet
	t     *testing.T
	agent *apiClient
	items []object // the workloads that it reports
}

func newGate(t *testing.T) *gate {
	t.Helper()
	g := &gate{fleet: newFleet(t), t: t, items: []object{service("web", "corp/web:1", "")}}
	g.agent = g.e.withToken(g.cfg[mH1].Token)
	g.report(nil)
	return g
}

// service is a deployment of namespace shop with one container.
func service(name, image, refusal string) object {
	w := object{"namespace": "shop", "kind": "deployment", "name": name, "wanted": 2, "available": 2,
		"containers": []object{{"name": "app", "image": image, "always": false}}}
	if refusal != "" {
		w["refusal"], w["params"] = refusal, []string{"Argo CD"}
	}
	return w
}

func (g *gate) post(c *apiClient, body object) resp {
	g.t.Helper()
	return c.doRaw("POST", "/api/v1/agent/workloads", gz(g.t, mustJSON(g.t, body)), http.Header{"Content-Encoding": {"gzip"}})
}

// report sends the list of the gateway; change can make it another report.
func (g *gate) report(change func(object)) {
	g.t.Helper()
	body := object{"schema": "scve.workloads/v1", "context": "prod", "allow_deploy": true, "problem": "", "workloads": g.items}
	if change != nil {
		change(body)
	}
	if r := g.post(g.agent, body); r.status/100 != 2 {
		g.t.Fatalf("POST /agent/workloads = %s", r)
	}
}

// runs reports another image of a workload.
func (g *gate) runs(name, image string) {
	g.t.Helper()
	for _, w := range g.items {
		if w["name"] == name {
			w["containers"].([]object)[0]["image"] = image
		}
	}
	g.report(nil)
}

func (g *gate) wait(d time.Duration) { g.e.clock.Set(g.e.clock.Now().Add(d)) }

func (g *gate) stop(on bool) {
	g.t.Helper()
	g.admin.want("POST", "/emergency-stop", object{"on": on, "reason": "test"}, http.StatusOK)
}

// ask is a request for web; change can spoil it.
func (g *gate) ask(change func(object)) object {
	b := object{"host_id": jsonID(g.h1), "namespace": "shop", "kind": "deployment", "name": "web", "container": "app"}
	b["expected"], b["image"], b["timeout"], b["soak"], b["comment"] = "corp/web:1", "corp/web:2", "10m", "1m", "CVE-2026-90002"
	if change != nil {
		change(b)
	}
	return b
}

// from asks for another workload, with the image that was seen and the new one.
func from(name, seen, image string) func(object) {
	return func(b object) { b["name"], b["expected"], b["image"] = name, seen, image }
}

func with(key string, value any) func(object) {
	return func(b object) { b[key] = value }
}

// listed is the open deployment of a workload as the agent gets it.
func (g *gate) listed(name string) (object, jobsig.Deploy) {
	g.t.Helper()
	pub, _ := g.cfg[mH1].PublicKey()
	for _, x := range g.agent.getItems("/agent/deploys") {
		doc, _ := base64.StdEncoding.DecodeString(str(x, "job"))
		sig, _ := base64.StdEncoding.DecodeString(str(x, "sig"))
		if err := jobsig.Verify(pub, doc, sig); err != nil {
			g.t.Fatalf("%s: %v", doc, err)
		}
		d, err := jobsig.ParseDeploy(doc)
		if err != nil {
			g.t.Fatalf("%s: %v", doc, err)
		}
		if d.Name == name {
			return x, d
		}
	}
	g.t.Fatalf("the agent gets no deployment of %s", name)
	return nil, jobsig.Deploy{}
}

// start starts a deployment as alice. It returns the ID for people and the one
// for the agent.
func (g *gate) start(change func(object)) (id, job string) {
	g.t.Helper()
	b := g.ask(change)
	id = str(asMap(g.t, g.alice.want("POST", "/deployments", b, http.StatusCreated).body), "id")
	x, _ := g.listed(b["name"].(string))
	return id, str(x, "id")
}

// claim is the last question of the agent before it starts.
func (g *gate) claim(job string) string {
	g.t.Helper()
	return str(asMap(g.t, g.agent.want("GET", "/agent/deploys/"+job, nil, http.StatusOK).body), "state")
}

func (g *gate) tell(job string, body object) {
	g.t.Helper()
	g.agent.want("POST", "/agent/deploys/"+job+"/events", body, http.StatusOK)
}

func txOf(job string) string { return "20261218T000000Z-" + job[:8] }

func kubeEvent(at time.Time, state string) object {
	return object{"time": at.Format(time.RFC3339Nano), "state": state}
}

// result is the last report of a deployment.
func (g *gate) result(job, state, before, after string) object {
	return object{"state": state, "before": before, "after": after, "tx": txOf(job), "events": []object{kubeEvent(g.e.clock.Now(), state)}}
}

// finish claims a deployment and reports its result.
func (g *gate) finish(job, state, before, after string) {
	g.t.Helper()
	if s := g.claim(job); s != "running" {
		g.t.Fatalf("claim = %s, want running", s)
	}
	g.tell(job, g.result(job, state, before, after))
}

func (g *gate) cancel(id string) resp {
	g.t.Helper()
	return g.alice.do("POST", "/deployments/"+id+"/cancel", nil)
}

func (g *gate) undo(c *apiClient, id string) resp {
	g.t.Helper()
	return c.do("POST", "/deployments/"+id+"/undo", object{"comment": "slow"})
}

func (g *gate) state(id string) string {
	g.t.Helper()
	return str(g.admin.getMap("/deployments/"+id), "state")
}

// steps are the states of the events that people see, in their order.
func (g *gate) steps(id string) string {
	g.t.Helper()
	var out []string
	for _, e := range toItems(g.t, g.admin.getMap("/deployments/" + id)["events"]) {
		out = append(out, str(e, "state"))
	}
	return strings.Join(out, " ")
}

// cluster is the cluster of the gateway as this person sees it, nil without one.
func (g *gate) cluster(c *apiClient) object {
	g.t.Helper()
	for _, x := range c.getItems("/clusters") {
		if str(x, "host_id") == g.h1 {
			return x
		}
	}
	return nil
}

func (g *gate) workload(c *apiClient, name string) object {
	g.t.Helper()
	for _, w := range toItems(g.t, g.cluster(c)["workloads"]) {
		if str(w, "name") == name {
			return w
		}
	}
	return nil
}

// history lists deployment IDs as the manager orders them.
func history(c *apiClient, query string) string {
	c.e.t.Helper()
	var out []string
	for _, d := range c.getItems("/deployments" + query) {
		out = append(out, str(d, "id"))
	}
	return strings.Join(out, " ")
}

// answers checks an answer. An empty code means that the spec names none.
func answers(t *testing.T, what string, r resp, status int, code string) {
	t.Helper()
	if r.status != status || code != "" && str(asMap(t, r.body), "error") != code {
		t.Errorf("%s = %s, want %d %s", what, r, status, code)
	}
}

// ---------------------------------------------------------------- normal flow

func TestDeployment(t *testing.T) {
	g := newGate(t)
	// Every step is in the audit log with host, workload and both images.
	audited := func() int {
		n := 0
		for _, ev := range g.admin.getItems("/audit") {
			s := fmt.Sprint(ev)
			host := strings.Contains(s, nH1) || strings.Contains(s, `"host_id":`+g.h1)
			if host && strings.Contains(s, "shop") && strings.Contains(s, "corp/web:1") && strings.Contains(s, "corp/web:2") {
				n++
			}
		}
		return n
	}
	before := 0
	logged := func(step string) {
		t.Helper()
		n := audited()
		if n <= before {
			t.Errorf("the audit log misses the %s", step)
		}
		before = n
	}
	if w := g.workload(g.alice, "web"); w == nil || w["deployment"] != nil {
		t.Fatalf("workload before: %v", w)
	}

	d := asMap(t, g.alice.want("POST", "/deployments", g.ask(nil), http.StatusCreated).body)
	logged("start")
	id := str(d, "id")
	for _, c := range [][2]string{
		{"state", "sent"}, {"action", "redeploy"}, {"host_id", g.h1}, {"hostname", nH1}, {"context", "prod"},
		{"namespace", "shop"}, {"kind", "deployment"}, {"name", "web"}, {"container", "app"},
		{"before_image", "corp/web:1"}, {"image", "corp/web:2"}, {"created_by", "alice"}, {"comment", "CVE-2026-90002"},
	} {
		if got := str(d, c[0]); got != c[1] {
			t.Errorf("%s = %q, want %q", c[0], got, c[1])
		}
	}
	if !tm(t, d, "created_at").Equal(T0) || !tm(t, d, "not_after").Equal(T0.Add(15*time.Minute)) {
		t.Errorf("created %s, may start until %s", str(d, "created_at"), str(d, "not_after"))
	}

	x, doc := g.listed("web")
	job := str(x, "id")
	if err := jobsig.CheckDeploy(doc, mH1, T0, nil); err != nil || str(x, "state") != "sent" || doc.ID != job {
		t.Errorf("listed %v: %v", x, err)
	}
	if got := strings.Join([]string{doc.Action, doc.Namespace, doc.Kind, doc.Name, doc.Container, doc.Expected, doc.Image, doc.Tx}, " "); got != "redeploy shop deployment web app corp/web:1 corp/web:2 " {
		t.Errorf("document: %q", got)
	}
	timeout, _ := time.ParseDuration(doc.Timeout)
	soak, err := time.ParseDuration(doc.Soak)
	if err != nil || timeout != 10*time.Minute || soak != time.Minute || !doc.NotAfter.Equal(T0.Add(15*time.Minute)) {
		t.Errorf("document: %+v, %v", doc, err)
	}
	if n := len(g.agent.getItems("/agent/jobs")); n != 0 {
		t.Errorf("%d patch jobs", n)
	}
	open := func() string {
		w, _ := g.workload(g.alice, "web")["deployment"].(object)
		return str(w, "id") + " " + str(w, "state")
	}
	if got := open(); got != id+" sent" {
		t.Errorf("deployment of the workload: %q", got)
	}

	if s := g.claim(job); s != "running" {
		t.Fatalf("claim = %s", s)
	}
	logged("claim")
	// The answer was lost: the agent sees that it is running and asks again.
	if x, _ := g.listed("web"); str(x, "state") != "running" || g.claim(job) != "running" || open() != id+" running" {
		t.Errorf("claimed: %v, workload %q", x, open())
	}
	g.tell(job, object{"events": []object{kubeEvent(T0, "installing")}})
	if g.state(id) != "running" || g.steps(id) != "installing" {
		t.Errorf("while it runs: %s, steps %q", g.state(id), g.steps(id))
	}
	g.wait(2 * time.Minute)
	last := g.result(job, "done", "corp/web:1", "corp/web:2")
	last["notes"] = []string{"kube.note.helm"}
	g.tell(job, last)
	logged("result")
	d = g.admin.getMap("/deployments/" + id)
	if str(d, "state") != "done" || g.steps(id) != "installing done" || !strings.Contains(fmt.Sprint(d["notes"]), "kube.note.helm") {
		t.Errorf("finished: %v", d)
	}
	if n := len(g.agent.getItems("/agent/deploys")); n != 0 {
		t.Errorf("the agent still gets %d deployments", n)
	}

	// The way back. How the first one shows that is not fixed, only that it does.
	view := func() string {
		d := g.admin.getMap("/deployments/" + id)
		delete(d, "updated_at")
		return fmt.Sprint(d)
	}
	g.runs("web", "corp/web:2")
	seen := view()
	u := asMap(t, g.undo(g.admin, id).body)
	logged("undo")
	back := str(u, "id")
	if str(u, "state") != "sent" || str(u, "action") != "undo" || str(u, "undo_of") != id || str(u, "before_image") != "corp/web:2" || str(u, "image") != "corp/web:1" || str(u, "created_by") != "admin" || str(u, "comment") != "slow" {
		t.Fatalf("undo: %v", u)
	}
	x, doc = g.listed("web")
	if err := jobsig.CheckDeploy(doc, mH1, g.e.clock.Now(), nil); err != nil || doc.Action != "undo" || doc.Tx != txOf(job) || doc.Image != "" || doc.Expected != "corp/web:2" {
		t.Errorf("document of the undo: %+v, %v", doc, err)
	}
	r := g.result(job, "rolled-back", "corp/web:2", "corp/web:1") // the journal of the first one
	g.claim(str(x, "id"))
	g.tell(str(x, "id"), r)
	if g.state(back) != "rolled-back" || g.state(id) != "done" || view() == seen {
		t.Errorf("undo %s, first %s", g.state(back), view())
	}

	g.runs("web", "corp/web:1")
	id, _ = g.start(nil)
	logged("second start")
	answers(t, "cancel", g.cancel(id), http.StatusOK, "")
	logged("cancel")
	if s := g.state(id); s != "cancelled" || len(g.agent.getItems("/agent/deploys")) != 0 {
		t.Errorf("cancelled: %s", s)
	}
}

// ---------------------------------------------------------------- rules

// Each case breaks two rules or more: the first one has to answer.
func TestDeploymentRules(t *testing.T) {
	g := newGate(t)
	g.items = append(g.items, service("argo", "corp/argo:1", "kube.reason.gitops"), service("sick", "corp/sick:1", "kube.reason.unhealthy"),
		service("hub", "nginx:1", ""), service("new", "corp/new:2", ""), service("tag", "corp/tag:latest", ""), service("open", "corp/open:1", ""))
	g.items[5]["containers"].([]object)[0]["always"] = true
	g.report(nil)
	_, job := g.start(from("open", "corp/open:1", "corp/open:2"))
	g.claim(job) // it cannot expire any more

	for _, c := range []struct {
		what   string
		who    *apiClient
		stop   bool
		off    bool
		age    time.Duration // of the last report
		change func(object)
		status int
		code   string
	}{
		{"another team, bad image", g.bob, false, false, 0, with("image", "a b"), 404, ""},
		{"another team, emergency stop", g.bob, true, false, 0, nil, 404, ""},
		{"emergency stop, bad image", g.admin, true, false, 0, with("image", "a b"), 400, ""},
		{"emergency stop, not allowed", g.admin, true, true, 0, nil, 409, "emergency_stop"},
		{"not allowed, silent", g.admin, false, true, 16 * time.Minute, nil, 409, "deploy_off"},
		{"silent, no such workload", g.admin, false, false, 16 * time.Minute, with("name", "none"), 409, "gateway_silent"},
		{"15 minutes old, no such workload", g.admin, false, false, 15 * time.Minute, with("name", "none"), 404, ""},
		{"no such container", g.alice, false, false, 0, with("container", "none"), 404, ""},
		{"another kind", g.alice, false, false, 0, with("kind", "statefulset"), 404, ""},
		{"another namespace", g.alice, false, false, 0, with("namespace", "prod"), 404, ""},
		{"no such host", g.admin, false, false, 0, with("host_id", json.Number(missingID)), 404, ""},
		{"GitOps, another image now", g.alice, false, false, 0, from("argo", "corp/argo:0", "corp/argo:2"), 409, "workload_refused"},
		{"not healthy", g.alice, false, false, 0, from("sick", "corp/sick:1", "corp/sick:2"), 409, "workload_refused"},
		{"the new image already", g.alice, false, false, 0, from("new", "corp/new:1", "corp/new:2"), 409, "image_changed"},
		{"seen under another name", g.alice, false, false, 0, from("hub", "docker.io/library/nginx:1", "nginx:1.1"), 409, "image_changed"},
		{"same image", g.alice, false, false, 0, with("image", "corp/web:1"), 409, "same_image"},
		{"same image, another name", g.alice, false, false, 0, from("hub", "nginx:1", "docker.io/library/nginx:1"), 409, "same_image"},
		{"same image, busy", g.alice, false, false, 0, from("open", "corp/open:1", "corp/open:1"), 409, "same_image"},
		{"same tag, not always", g.alice, false, false, 0, with("image", ""), 409, "not_always"},
		{"another repository", g.alice, false, false, 0, from("hub", "nginx:1", "corp/nginx:1.1"), 409, "other_repository"},
		{"another repository, busy", g.alice, false, false, 0, from("open", "corp/open:1", "corp/other:1"), 409, "other_repository"},
		{"busy", g.alice, false, false, 0, from("open", "corp/open:1", "corp/open:3"), 409, "busy"},
	} {
		g.report(with("allow_deploy", !c.off))
		if c.stop {
			g.stop(true)
		}
		g.wait(c.age)
		answers(t, c.what, c.who.do("POST", "/deployments", g.ask(c.change)), c.status, c.code)
		if c.stop {
			g.stop(false)
		}
	}
	if n := len(g.admin.getItems("/deployments")); n != 1 {
		t.Fatalf("%d deployments after refused requests, want 1", n)
	}

	g.report(nil)
	for _, c := range [][3]string{
		{"hub", "nginx:1", "docker.io/library/nginx:1.1"},
		{"tag", "corp/tag:latest", ""},
		{"web", "corp/web:1", "docker.io/corp/web@sha256:" + strings.Repeat("a", 64)},
	} {
		g.start(from(c[0], c[1], c[2]))
		if _, doc := g.listed(c[0]); doc.Expected != c[1] || doc.Image != c[2] {
			t.Errorf("%v became %+v", c, doc)
		}
	}
	g.start(func(b object) {
		from("new", "corp/new:2", "mirror.corp/new:2")(b)
		b["other_repository"] = true
	})
}

func TestMalformedDeployments(t *testing.T) {
	g := newGate(t)
	for _, c := range []struct {
		key   string
		value any
	}{
		{"namespace", ""}, {"namespace", "--all"}, {"kind", ""}, {"kind", "pod"}, {"name", ""}, {"name", "--all"}, {"name", "Web x"},
		{"container", ""}, {"container", "--all"}, {"expected", ""}, {"expected", "a b"},
		{"image", "corp/web:2 --all"}, {"image", "--all"}, {"image", "corp/web:"}, {"image", "corp/web@sha256:12"},
		{"timeout", "59s"}, {"timeout", "61m"}, {"timeout", "-10m"}, {"timeout", "soon"},
		{"soak", "-1s"}, {"soak", "61m"}, {"soak", "soon"}, {"force", true},
	} {
		answers(t, fmt.Sprintf("%s %#v", c.key, c.value), g.admin.do("POST", "/deployments", g.ask(with(c.key, c.value))), 400, "")
	}
	answers(t, "no JSON", g.admin.do("POST", "/deployments", []byte("{")), 400, "")
	if got := history(g.admin, ""); got != "" {
		t.Errorf("deployments %s", got)
	}
	// The limits themselves are allowed.
	for _, c := range [][2]string{{"1m", "0s"}, {"60m", "60m"}} {
		id, _ := g.start(func(b object) { b["timeout"], b["soak"] = c[0], c[1] })
		g.cancel(id)
	}
}

func TestTwoDeploymentsAtOnce(t *testing.T) {
	g := newGate(t)
	got := make(chan resp, 2)
	for _, c := range []*apiClient{g.alice, g.admin} {
		go func() { got <- c.do("POST", "/deployments", g.ask(nil)) }()
	}
	a, b := <-got, <-got
	if a.status > b.status {
		a, b = b, a
	}
	answers(t, "the first", a, 201, "")
	answers(t, "the second", b, 409, "busy")
	if n := len(g.admin.getItems("/deployments")); n != 1 {
		t.Errorf("%d deployments, want 1", n)
	}
}

func TestDeploymentRoles(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	one := "/deployments/" + id
	missing := "/deployments/" + missingID

	for _, p := range []string{"/clusters", "/deployments"} {
		r := g.bob.want("GET", p, nil, http.StatusOK)
		noLeak(t, "bob GET "+p, r.body, []string{nH1, "corp/web"})
		if n := len(items(t, r.body)); n != 0 {
			t.Errorf("bob GET %s has %d entries", p, n)
		}
	}
	sameAsMissing(t, g.bob, "GET", one, missing, nil, nH1, "corp/web")
	sameAsMissing(t, g.bob, "POST", one+"/cancel", missing+"/cancel", nil, nH1)
	sameAsMissing(t, g.bob, "POST", one+"/undo", missing+"/undo", object{"comment": "x"}, nH1)

	read, act := g.e.withToken(g.admin.apiToken("read")), g.e.withToken(g.admin.apiToken("act"))
	for _, c := range []struct {
		who string
		cl  *apiClient
	}{{"auditor", g.audrey}, {"read token", read}} {
		if g.workload(c.cl, "web") == nil || history(c.cl, "") != id || str(c.cl.getMap(one), "state") != "sent" {
			t.Errorf("%s cannot read", c.who)
		}
		answers(t, c.who+" POST", c.cl.do("POST", "/deployments", g.ask(nil)), 403, "")
		answers(t, c.who+" POST, bad image", c.cl.do("POST", "/deployments", g.ask(with("image", "a b"))), 403, "")
		answers(t, c.who+" cancel", c.cl.do("POST", one+"/cancel", nil), 403, "")
		answers(t, c.who+" undo", g.undo(c.cl, id), 403, "")
	}

	// An agent reaches the deployments of its own host only, and nothing of people.
	other := g.e.withToken(g.cfg[mH3].Token)
	if n := len(other.getItems("/agent/deploys")); n != 0 {
		t.Errorf("another agent gets %d deployments", n)
	}
	answers(t, "claim of another agent", other.do("GET", "/agent/deploys/"+job, nil), 404, "")
	answers(t, "report of another agent", other.do("POST", "/agent/deploys/"+job+"/events", g.result(job, "refused", "", "")), 404, "")
	answers(t, "a deployment as a patch job", g.agent.do("GET", "/agent/jobs/"+job, nil), 404, "")
	for _, p := range []string{"/clusters", "/deployments", one} {
		answers(t, "agent GET "+p, g.agent.do("GET", p, nil), 403, "")
	}
	answers(t, "agent POST", g.agent.do("POST", "/deployments", g.ask(nil)), 403, "")
	answers(t, "agent cancel", g.agent.do("POST", one+"/cancel", nil), 403, "")
	for _, c := range []*apiClient{g.admin, act} {
		answers(t, "a person lists as an agent", c.do("GET", "/agent/deploys", nil), 403, "")
		answers(t, "a person claims", c.do("GET", "/agent/deploys/"+job, nil), 403, "")
		answers(t, "a person reports", c.do("POST", "/agent/deploys/"+job+"/events", g.result(job, "refused", "", "")), 403, "")
		answers(t, "a person sends workloads", g.post(c, object{"schema": "scve.workloads/v1"}), 403, "")
	}
	answers(t, "nobody sends workloads", g.post(g.e.anon(), object{"schema": "scve.workloads/v1"}), 401, "")
	if s := g.state(id); s != "sent" {
		t.Fatalf("state %s after refused requests", s)
	}

	// The team that has the host now decides.
	g.admin.want("PATCH", "/hosts/"+g.h1, object{"owner_team_id": jsonID(g.teamB)}, http.StatusOK)
	if g.workload(g.bob, "web") == nil || history(g.bob, "") != id || g.cluster(g.alice) != nil || history(g.alice, "") != "" {
		t.Error("the cluster did not move with its host")
	}
	answers(t, "cancel of the old team", g.cancel(id), 404, "")
	answers(t, "cancel of the new team", g.bob.do("POST", one+"/cancel", nil), 200, "")
}

// ---------------------------------------------------------------- claim

// Between the start and the claim everything can change. The answer is always
// 200, and the state stays in the database: a new start is not "busy".
func TestClaimChecksAgain(t *testing.T) {
	g := newGate(t)
	nothing := func(string) {}
	team := func(id string) func(string) {
		return func(string) {
			g.admin.want("PATCH", "/hosts/"+g.h1, object{"owner_team_id": jsonID(id)}, http.StatusOK)
		}
	}
	user := func(change object) func(string) {
		return func(id string) { g.admin.want("PATCH", "/users/"+id, change, http.StatusOK) }
	}
	later := func(d time.Duration) func(string) { return func(string) { g.wait(d) } }
	for i, c := range []struct {
		name          string
		before, after func(user string)
		state         string
	}{
		{"nothing changed", nothing, nothing, "running"},
		{"the host moved", team(g.teamB), team(g.teamA), "cancelled"},
		{"left the team", user(object{"team_ids": []any{}}), nothing, "cancelled"},
		{"now an auditor", user(object{"role": "auditor"}), nothing, "cancelled"},
		{"now an administrator", user(object{"role": "admin"}), nothing, "running"},
		{"disabled", user(object{"disabled": true}), nothing, "cancelled"},
		{"deleted", func(id string) { g.admin.want("DELETE", "/users/"+id, nil, http.StatusNoContent) }, nothing, "cancelled"},
		{"emergency stop", func(string) { g.stop(true) }, func(string) { g.stop(false) }, "cancelled"},
		{"last second", later(15*time.Minute - time.Second), nothing, "running"},
		{"exactly at the end", later(15 * time.Minute), nothing, "expired"},
	} {
		g.report(nil)
		name := fmt.Sprint("person", i)
		person := g.e.login(name, g.admin.createUser(name, "remediator", g.teamA))
		uid := ""
		for _, u := range g.admin.getItems("/users") {
			if str(u, "name") == name {
				uid = str(u, "id")
			}
		}
		r := person.do("POST", "/deployments", g.ask(nil))
		if r.status != http.StatusCreated {
			t.Fatalf("%s: POST = %s", c.name, r)
		}
		id := str(asMap(t, r.body), "id")
		x, _ := g.listed("web")
		job := str(x, "id")
		c.before(uid)
		if got := g.claim(job); got != c.state || g.state(id) != c.state || g.claim(job) != c.state {
			t.Errorf("%s: claim %s, then %s; want %s", c.name, got, g.state(id), c.state)
		}
		n := len(g.agent.getItems("/agent/deploys"))
		if c.state == "running" {
			g.tell(job, g.result(job, "refused", "", ""))
		} else if n != 0 {
			t.Errorf("%s: the agent still gets it", c.name)
		}
		c.after(uid)
	}

	// The emergency stop does not refuse the result of one that runs.
	g.report(nil)
	id, job := g.start(nil)
	g.claim(job)
	g.stop(true)
	g.tell(job, g.result(job, "done", "corp/web:1", "corp/web:2"))
	if s := g.state(id); s != "done" {
		t.Errorf("result during the emergency stop: %s", s)
	}
}

// ---------------------------------------------------------------- reports

func TestDeploymentResults(t *testing.T) {
	g := newGate(t)
	cases := []struct {
		before, report string
		status         int // 0 = not fixed by the spec
		after          string
	}{
		{"sent", "done", 409, "sent"},
		{"sent", "rolled-back", 409, "sent"},
		{"sent", "refused", 200, "refused"},
		{"running", "done", 200, "done"},
		{"running", "refused", 200, "refused"},
		{"running", "rolled-back", 200, "rolled-back"},
		{"running", "rollback-failed", 200, "rollback-failed"},
		{"running", "deleted", 400, "running"},
		{"done", "done", 200, "done"},
		{"done", "rollback-failed", 200, "done"},
		{"cancelled", "refused", 200, "cancelled"},
		{"cancelled", "done", 0, "cancelled"},
		{"expired", "refused", 0, "expired"},
		{"expired", "done", 0, "expired"},
		{"lost", "done", 200, "done"},
		{"lost", "rollback-failed", 200, "rollback-failed"},
	}
	for i := range cases {
		g.items = append(g.items, service(fmt.Sprint("w", i), "corp/x:1", ""))
	}
	for i, c := range cases {
		g.report(nil)
		id, job := g.start(from(fmt.Sprint("w", i), "corp/x:1", "corp/x:2"))
		switch c.before {
		case "running":
			g.claim(job)
		case "done":
			g.finish(job, "done", "corp/x:1", "corp/x:2")
		case "cancelled":
			g.cancel(id)
		case "expired":
			g.wait(15 * time.Minute)
			g.claim(job)
		case "lost":
			g.claim(job)
			g.wait(57 * time.Minute)
			g.cancel(id)
		}
		if s := g.state(id); s != c.before {
			t.Fatalf("state %s, want %s", s, c.before)
		}
		body := g.result(job, c.report, "corp/x:1", "corp/x:2")
		body["reason"], body["params"] = "kube.reason.rollout", []string{"10m0s"}
		r := g.agent.do("POST", "/agent/deploys/"+job+"/events", body)
		d := g.admin.getMap("/deployments/" + id)
		if c.status != 0 && r.status != c.status || r.status >= 500 || str(d, "state") != c.after {
			t.Errorf("%s + %s = %s, state %s; want %d, %s", c.before, c.report, r, str(d, "state"), c.status, c.after)
		}
		if c.before != c.after && c.after != "done" && (str(d, "reason") != "kube.reason.rollout" || !strings.Contains(fmt.Sprint(d["params"]), "10m0s")) {
			t.Errorf("%s + %s: reason %v %v", c.before, c.report, d["reason"], d["params"])
		}
	}
}

func TestDeploymentEvents(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil)
	g.claim(job)
	// As text, half a second later sorts before the full second.
	first, second := kubeEvent(T0, "installing"), kubeEvent(T0.Add(500*time.Millisecond), "checking")
	g.tell(job, object{"events": []object{second}})
	for range 2 {
		g.tell(job, object{"events": []object{first}})
	}
	g.tell(job, object{"events": []object{first, second}})
	if got := g.steps(id); got != "installing checking" {
		t.Errorf("steps %q, want each once and in order", got)
	}
	answers(t, "unknown field", g.agent.do("POST", "/agent/deploys/"+job+"/events", object{"events": []object{}, "force": true}), 400, "")

	// Long texts are cut between characters, and the result counts.
	long := strings.Repeat("가", 40000)
	g.wait(time.Minute)
	last := g.result(job, "rolled-back", "corp/web:1", "corp/web:2")
	last["reason"], last["params"], last["notes"] = "kube.reason.kubectl", []string{long}, []string{long}
	last["events"].([]object)[0]["key"], last["events"].([]object)[0]["params"] = "kube.reason.kubectl", []string{long}
	g.tell(job, last)
	r := g.admin.want("GET", "/deployments/"+id, nil, http.StatusOK)
	if s := str(asMap(t, r.body), "state"); s != "rolled-back" || len(r.body) > 100000 || strings.Contains(string(r.body), `\ufffd`) || strings.Contains(string(r.body), "\ufffd") {
		t.Errorf("%s, %d bytes: %s", s, len(r.body), r)
	}
	if got := g.steps(id); got != "installing checking rolled-back" {
		t.Errorf("steps %q", got)
	}
}

func TestGiveUpDeployment(t *testing.T) {
	g := newGate(t)
	id, job := g.start(nil) // 10 minutes and 1 minute of soak
	g.claim(job)
	answers(t, "cancel while it runs", g.cancel(id), 409, "")
	g.wait(30 * time.Minute)
	g.tell(job, object{"events": []object{kubeEvent(g.e.clock.Now(), "installing")}})
	for _, d := range []time.Duration{30 * time.Minute, 25 * time.Minute} {
		g.wait(d)
		g.report(nil) // the gateway lives; that says nothing about the deployment
		answers(t, "cancel within timeout + soak + 45 minutes", g.cancel(id), 409, "")
	}
	g.wait(2 * time.Minute)
	g.stop(true) // the emergency stop is no reason to keep it
	answers(t, "give up", g.cancel(id), 200, "")
	g.stop(false)
	if s := g.state(id); s != "lost" {
		t.Fatalf("given up: %s", s)
	}

	// Another one runs when the lost one is heard again.
	g.report(nil)
	next, job2 := g.start(nil)
	g.claim(job2)
	g.tell(job, object{"events": []object{kubeEvent(g.e.clock.Now(), "checking")}})
	if g.state(id) != "lost" || g.state(next) != "running" {
		t.Errorf("after a late event: %s, next %s", g.state(id), g.state(next))
	}
	g.tell(job, g.result(job, "done", "corp/web:1", "corp/web:2"))
	if g.state(id) != "done" || g.state(next) != "running" {
		t.Errorf("after a late result: %s, next %s", g.state(id), g.state(next))
	}
	answers(t, "cancel of a finished one", g.cancel(id), 409, "")
	if s := g.state(id); s != "done" {
		t.Errorf("cancelled after the end: %s", s)
	}
}

func TestUndoRules(t *testing.T) {
	g := newGate(t)
	back := func(id string) (string, string) {
		t.Helper()
		r := g.undo(g.alice, id)
		if r.status != http.StatusCreated {
			t.Fatalf("undo = %s, want 201", r)
		}
		x, _ := g.listed("web")
		return str(asMap(t, r.body), "id"), str(x, "id")
	}
	id, job := g.start(nil)
	answers(t, "undo of a sent one", g.undo(g.alice, id), 409, "")
	g.claim(job)
	answers(t, "undo of a running one", g.undo(g.alice, id), 409, "")
	g.tell(job, g.result(job, "rolled-back", "corp/web:1", "corp/web:2"))
	answers(t, "undo of a failed one", g.undo(g.alice, id), 409, "")

	id, job = g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	g.runs("web", "corp/web:2")
	g.stop(true)
	answers(t, "undo during the emergency stop", g.undo(g.alice, id), 409, "emergency_stop")
	answers(t, "undo of another team", g.undo(g.bob, id), 404, "")
	g.stop(false)
	g.report(with("allow_deploy", false))
	answers(t, "undo when not allowed", g.undo(g.alice, id), 409, "deploy_off")
	g.report(nil)
	g.wait(16 * time.Minute)
	answers(t, "undo when silent", g.undo(g.alice, id), 409, "gateway_silent")

	// A broken new image is the best reason to go back.
	g.items[0]["refusal"] = "kube.reason.unhealthy"
	g.report(nil)
	answers(t, "deploy to an unhealthy one", g.alice.do("POST", "/deployments", g.ask(from("web", "corp/web:2", "corp/web:3"))), 409, "workload_refused")
	u, job := back(id)
	answers(t, "undo twice at once", g.undo(g.alice, id), 409, "")
	g.finish(job, "refused", "corp/web:2", "corp/web:1")
	if g.state(u) != "refused" || g.state(id) != "done" {
		t.Errorf("refused undo: %s, first %s", g.state(u), g.state(id))
	}
	u, _ = back(id) // it was not undone
	g.cancel(u)
	delete(g.items[0], "refusal")
	g.report(nil)

	// A refused deployment changed nothing.
	later := from("web", "corp/web:2", "corp/web:3")
	_, job = g.start(later)
	g.tell(job, g.result(job, "refused", "", ""))
	u, _ = back(id)
	g.cancel(u)

	newer, job := g.start(later)
	answers(t, "undo while another one is open", g.undo(g.alice, id), 409, "busy")
	g.finish(job, "done", "corp/web:2", "corp/web:3")
	g.runs("web", "corp/web:3")
	answers(t, "undo of an older one", g.undo(g.alice, id), 409, "")
	u, job = back(newer)
	g.finish(job, "rolled-back", "corp/web:3", "corp/web:2")
	g.runs("web", "corp/web:2")
	answers(t, "undo again", g.undo(g.alice, newer), 409, "")
	answers(t, "undo of an undo", g.undo(g.alice, u), 409, "")
	answers(t, "undo of the one before", g.undo(g.alice, id), 409, "")
	if n := len(g.agent.getItems("/agent/deploys")); n != 0 {
		t.Errorf("the agent gets %d deployments", n)
	}
}

// ---------------------------------------------------------------- clusters

func TestClusterReports(t *testing.T) {
	g := newGate(t)
	g.items = append(g.items, service("argo", "corp/argo:1", "kube.reason.gitops"))
	g.report(nil)
	id, job := g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	check := func(what, problem string, allow bool, reported, listed time.Duration, workloads int) {
		t.Helper()
		c := g.cluster(g.alice)
		if c == nil {
			t.Fatalf("%s: no cluster", what)
		}
		if str(c, "hostname") != nH1 || str(c, "context") != "prod" || str(c, "problem") != problem || boolean(c, "allow_deploy") != allow ||
			!tm(t, c, "reported_at").Equal(T0.Add(reported)) || !tm(t, c, "listed_at").Equal(T0.Add(listed)) || len(toItems(t, c["workloads"])) != workloads {
			t.Errorf("%s: %v", what, c)
		}
	}
	check("list", "", true, 0, 0, 2)
	w := g.workload(g.alice, "argo")
	box := toItems(t, w["containers"])
	if str(w, "refusal") != "kube.reason.gitops" || !slices.Equal(strs(w["params"]), []string{"Argo CD"}) || str(w, "wanted") != "2" || str(w, "available") != "2" || len(box) != 1 || str(box[0], "image") != "corp/argo:1" || boolean(box[0], "always") {
		t.Errorf("workload: %v", w)
	}

	g.wait(5 * time.Minute)
	g.report(func(b object) {
		delete(b, "workloads")
		b["problem"] = "connection refused"
	})
	check("kubectl fails", "connection refused", true, 5*time.Minute, 0, 2)

	for _, c := range []struct {
		what string
		r    resp
	}{
		{"another schema", g.post(g.agent, object{"schema": "scve.workloads/v2", "context": "x", "workloads": []object{}})},
		{"no gzip", g.agent.do("POST", "/agent/workloads", object{"schema": "scve.workloads/v1", "context": "x", "workloads": []object{}})},
		{"more than 8 MiB", g.post(g.agent, object{"schema": "scve.workloads/v1", "context": "x", "problem": strings.Repeat("x", 9<<20)})},
	} {
		if c.r.status != 400 && c.r.status != 413 {
			t.Errorf("%s = %d, want 400 or 413", c.what, c.r.status)
		}
	}
	check("refused reports", "connection refused", true, 5*time.Minute, 0, 2)

	g.wait(5 * time.Minute)
	g.report(func(b object) { b["workloads"], b["allow_deploy"] = []object{}, false })
	check("empty cluster", "", false, 10*time.Minute, 10*time.Minute, 0)

	g.report(func(b object) {
		delete(b, "workloads")
		b["off"], b["allow_deploy"] = true, false
	})
	if g.cluster(g.admin) != nil || history(g.alice, "") != id || g.state(id) != "done" {
		t.Errorf("turned off: cluster %v, history %q", g.cluster(g.admin), history(g.alice, ""))
	}
	if r := g.alice.do("POST", "/deployments", g.ask(nil)); r.status != 404 && r.status != 409 {
		t.Errorf("deploy without a cluster = %s", r)
	}
	g.report(nil)
	check("turned on again", "", true, 10*time.Minute, 10*time.Minute, 2)
}

// Digests do not compress: the body is larger than that of other requests.
func TestLargeCluster(t *testing.T) {
	g := newGate(t)
	g.items = nil
	for i := range 5000 {
		w := service(fmt.Sprintf("w%04d", i), "", "")
		var boxes []object
		for j := range 8 {
			boxes = append(boxes, object{"name": fmt.Sprint("c", j), "image": fmt.Sprintf("corp/a@sha256:%x", sha256.Sum256(fmt.Append(nil, i, j))), "always": false})
		}
		w["containers"] = boxes
		g.items = append(g.items, w)
	}
	if n := len(gz(t, mustJSON(t, g.items))); n <= 1<<20 {
		t.Fatalf("the test sends only %d bytes", n)
	}
	g.report(nil)
	if n := len(toItems(t, g.cluster(g.alice)["workloads"])); n != 5000 {
		t.Errorf("%d workloads, want 5000", n)
	}
}

// "Not known" must never look like "nothing found".
func TestImageFindings(t *testing.T) {
	g := newGate(t)
	g.admin.want("PATCH", "/settings", object{"discovery": object{"containers": true}}, http.StatusOK)
	n := 0
	box := func(name, image string) container.Container {
		n++
		return container.Container{ID: fmt.Sprintf("%064x", n), Name: name, Image: image}
	}
	debian := func(pkgs []agent.Package, boxes ...container.Container) agent.Image {
		return agent.Image{Containers: boxes, ID: "debian", Version: "12", Pretty: "Debian 12", Packages: pkgs}
	}
	p1, p3 := toPayload(t, payloadMap(t, debian12, mH1, nH1)), toPayload(t, payloadMap(t, debian12, mH3, nH3))
	closed := debian([]agent.Package{}, box("closed", "corp/closed:1"))
	closed.Problem = "unreadable"
	alpine := agent.Image{Containers: []container.Container{box("alpine", "corp/alpine:1")}, ID: "alpine", Version: "3.22.1", Packages: []agent.Package{{Name: "musl", Version: "1.2.5-r0"}}}
	p1.Containers = []agent.Image{
		debian(p1.Packages, box("web-1", "corp/web:1"), box("web-2", "corp/web:1.4.1")), // one image, two names
		debian([]agent.Package{{Name: "nothing-known", Version: "1", Arch: "amd64", Manager: "dpkg"}}, box("clean", "corp/clean:1")),
		debian(p1.Packages, box("nginx", "")),
		debian(p1.Packages, box("redis", "docker.io/library/redis:latest")),
		closed,
		alpine, // no vulnerability data
	}
	p3.Containers = []agent.Image{
		debian(p3.Packages, box("web", "corp/web:1.4.1")),
		debian(p3.Packages, box("other", "corp/other:1")),
	}
	for m, p := range map[string]agent.Payload{mH1: p1, mH3: p3} {
		if err := g.e.trySend(g.cfg[m], p); err != nil {
			t.Fatal(err)
		}
	}
	g.items = []object{service("web", "corp/web:1.4.1", ""), service("old", "corp/web:1", ""), service("clean", "docker.io/corp/clean:1", ""), service("nginx", "nginx", ""),
		service("redis", "redis", ""), service("closed", "corp/closed:1", ""), service("alpine", "corp/alpine:1", ""), service("other", "corp/other:1", ""), service("absent", "corp/absent:1", "")}
	g.report(nil)

	count := func(c *apiClient, name string) string {
		boxes := toItems(t, g.workload(c, name)["containers"])
		if len(boxes) != 1 {
			return fmt.Sprint(len(boxes), " containers")
		}
		f, there := boxes[0]["findings"]
		if f == nil && there {
			return "not known"
		}
		m, _ := f.(object)
		return fmt.Sprint(str(m, "urgent"), "/", str(m, "high"), "/", str(m, "normal"))
	}
	// The packages of debian12Want: 2 urgent, 3 high and 5 normal findings.
	for _, c := range []struct{ name, alice, admin string }{
		{"web", "2/3/5", "2/3/5"}, // on two hosts, counted once
		{"old", "2/3/5", "2/3/5"},
		{"clean", "0/0/0", "0/0/0"},
		{"nginx", "not known", "not known"}, // only a container has this name
		{"redis", "2/3/5", "2/3/5"},
		{"closed", "not known", "not known"},
		{"alpine", "not known", "not known"},
		{"other", "not known", "2/3/5"}, // only on a host of team B
		{"absent", "not known", "not known"},
	} {
		if a, b := count(g.alice, c.name), count(g.admin, c.name); a != c.alice || b != c.admin {
			t.Errorf("%s: alice %s, admin %s; want %s, %s", c.name, a, b, c.alice, c.admin)
		}
	}

	g.admin.want("POST", "/exceptions", object{"cve_id": "CVE-2026-90002", "host_id": nil, "reason": "test", "until": T0.Add(day).Format(time.RFC3339)}, http.StatusCreated)
	if got := count(g.alice, "web"); got != "0/3/5" {
		t.Errorf("with an exception: %s, want only open findings, 0/3/5", got)
	}
}

func TestDeploymentHistory(t *testing.T) {
	g := newGate(t)
	g.items = append(g.items, service("db", "corp/db:1", ""))
	g.report(nil)
	first, job := g.start(nil)
	g.finish(job, "done", "corp/web:1", "corp/web:2")
	second, job := g.start(from("db", "corp/db:1", "corp/db:2"))
	g.claim(job)
	g.runs("web", "corp/web:2")
	third, _ := g.start(from("web", "corp/web:2", "corp/web:3"))
	all := third + " " + second + " " + first
	for _, c := range [][2]string{
		{"", all},
		{"?limit=2", third + " " + second},
		{"?name=web", third + " " + first},
		{"?name=web&limit=1", third},
		{"?namespace=shop&kind=deployment&name=db&host_id=" + g.h1, second},
		{"?namespace=prod", ""},
		{"?kind=statefulset", ""},
		{"?host_id=" + g.h3, ""},
	} {
		if got := history(g.alice, c[0]); got != c[1] {
			t.Errorf("%q lists %q, want %q", c[0], got, c[1])
		}
	}

	// The host goes, also with open deployments. Its history stays with the
	// team that had it last.
	g.admin.want("PATCH", "/hosts/"+g.h1, object{"owner_team_id": jsonID(g.teamB)}, http.StatusOK)
	g.admin.want("DELETE", "/hosts/"+g.h1, nil, http.StatusNoContent)
	for _, c := range [][2]string{{first, "done"}, {second, "lost"}, {third, "lost"}} {
		if d := g.bob.getMap("/deployments/" + c[0]); str(d, "state") != c[1] || str(d, "hostname") != nH1 {
			t.Errorf("after the host was deleted: %v, want %s", d, c[1])
		}
	}
	if g.steps(first) != "done" || history(g.bob, "") != all || history(g.admin, "") != all || history(g.alice, "") != "" {
		t.Errorf("steps %q, bob %q, admin %q, alice %q", g.steps(first), history(g.bob, ""), history(g.admin, ""), history(g.alice, ""))
	}
	sameAsMissing(t, g.alice, "GET", "/deployments/"+first, "/deployments/"+missingID, nil, nH1)
	if n := len(g.admin.getItems("/clusters")); n != 0 {
		t.Errorf("%d clusters", n)
	}
}

func TestOpenAPIDocumentsDeployments(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/clusters", "/deployments", "/deployments/{id}", "/deployments/{id}/undo", "/deployments/{id}/cancel",
		"/agent/workloads", "/agent/deploys", "/agent/deploys/{id}", "/agent/deploys/{id}/events"} {
		if !strings.Contains(string(b), "\n  "+p+":") {
			t.Errorf("api/openapi.yaml does not document %s", p)
		}
	}
}

// ---------------------------------------------------------------- real agent

// oneWorkload answers like kubectl for deployment web in namespace shop.
type oneWorkload struct {
	mu      sync.Mutex
	image   string
	version int
}

func (c *oneWorkload) kubectl(_ context.Context, _ []byte, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	current := func() object {
		box := object{"name": "app", "image": c.image, "imagePullPolicy": "IfNotPresent", "readinessProbe": object{}}
		return object{"kind": "Deployment", "metadata": object{"name": "web", "namespace": "shop", "generation": c.version, "resourceVersion": fmt.Sprint(c.version)},
			"spec":   object{"replicas": 1, "selector": object{"matchLabels": object{"app": "web"}}, "template": object{"spec": object{"containers": []object{box}}}},
			"status": object{"observedGeneration": c.version, "replicas": 1, "updatedReplicas": 1, "availableReplicas": 1}}
	}
	switch {
	case slices.Contains(args, "patch"):
		var p struct {
			Spec struct {
				Template struct {
					Spec struct{ Containers []struct{ Image string } }
				}
			}
		}
		if err := json.Unmarshal([]byte(args[slices.Index(args, "-p")+1]), &p); err != nil || len(p.Spec.Template.Spec.Containers) != 1 {
			return nil, fmt.Errorf("patch %q: %v", args, err)
		}
		c.image = p.Spec.Template.Spec.Containers[0].Image
		c.version++
		return json.Marshal(current())
	case slices.Contains(args, "pods"):
		status := object{"name": "app", "imageID": fmt.Sprintf("corp/web@sha256:%x", sha256.Sum256([]byte(c.image))), "ready": true}
		return json.Marshal(object{"items": []object{{"metadata": object{"name": "web-0", "uid": fmt.Sprint(c.version)}, "status": object{"containerStatuses": []object{status}}}}})
	case slices.Contains(args, "web"):
		return json.Marshal(current())
	case strings.Contains(strings.Join(args, " "), "deploy"):
		return json.Marshal(object{"kind": "List", "items": []object{current()}})
	}
	return json.Marshal(object{"kind": "List", "items": []object{}})
}

// agentOf returns a function that runs the real agent of the gateway until a
// condition holds. Its files stay between two runs.
func (g *gate) agentOf(web *oneWorkload) func(until func() bool) {
	g.t.Helper()
	root, dir := copyFixture(g.t, debian12).root, g.t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "etc", "machine-id"), []byte(mH1+"\n"), 0o644); err != nil {
		g.t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.json")
	c := g.cfg[mH1]
	c.Kubeconfig, c.KubeContext, c.AllowDeploy = filepath.Join(dir, "kubeconfig"), "prod", true
	if err := agent.Save(path, c); err != nil {
		g.t.Fatal(err)
	}
	sleep := func(ctx context.Context, d time.Duration) error {
		g.wait(d)
		return ctx.Err()
	}
	opt := agent.RunOptions{Collector: &agent.Collector{Root: root}, Engine: &stubEngine{clock: g.e.clock}, EngineName: "apt", Now: g.e.clock.Now}
	opt.LoadLocal = func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil }
	opt.SeenFile = filepath.Join(dir, "jobs-seen.json")
	opt.Logf = func(string, ...any) {}
	opt.Kube = &kube.Engine{Kubectl: web.kubectl, Dir: filepath.Join(dir, "kube"), Now: g.e.clock.Now, Sleep: sleep}
	return func(until func() bool) {
		g.t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var mu sync.Mutex
		reached := false
		opt := opt
		opt.Sleep = func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			if !reached && until() {
				reached = true
				cancel()
			}
			return sleep(ctx, d)
		}
		err := agent.RunWith(ctx, path, false, 6*time.Hour, opt)
		mu.Lock()
		defer mu.Unlock()
		if !reached {
			g.t.Fatalf("the agent ended before the condition held: %v", err)
		}
	}
}

func TestDeploymentWithAgent(t *testing.T) {
	g := newGate(t)
	web := &oneWorkload{image: "corp/web:1", version: 1}
	run := g.agentOf(web)
	shows := func(image string) bool {
		box := toItems(t, g.workload(g.alice, "web")["containers"])
		return len(box) == 1 && str(box[0], "image") == image
	}

	id, _ := g.start(nil)
	run(func() bool { return g.state(id) == "done" && shows("corp/web:2") })
	if web.image != "corp/web:2" || g.steps(id) != "installing checking done" {
		t.Errorf("%s runs, steps %q", web.image, g.steps(id))
	}

	r := g.undo(g.alice, id)
	if r.status != http.StatusCreated {
		t.Fatalf("undo = %s", r)
	}
	back := str(asMap(t, r.body), "id")
	run(func() bool { return g.state(back) == "rolled-back" && shows("corp/web:1") })
	if web.image != "corp/web:1" || g.steps(back) != "rolling-back rolled-back" || g.state(id) != "done" {
		t.Errorf("%s runs, steps %q, first %s", web.image, g.steps(back), g.state(id))
	}

	// Somebody was faster: nothing is changed, and the person sees why.
	id, _ = g.start(nil)
	web.image = "corp/web:7"
	run(func() bool { return g.state(id) == "refused" })
	if d := g.admin.getMap("/deployments/" + id); str(d, "reason") != kube.ReasonExpected || web.image != "corp/web:7" {
		t.Errorf("%s runs, %v", web.image, d)
	}
}
