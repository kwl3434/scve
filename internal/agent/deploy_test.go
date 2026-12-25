package agent_test

// Deployments started from the manager (.internal/spec/m6-manager-k8s.md,
// "Host side"), with a fake manager and a fake kubectl. Nothing here reaches a
// cluster. The clock is a fake one too: only waiting on HTTP takes real time.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/patch"
)

type gatewayClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *gatewayClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *gatewayClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// soon waits up to d of real time.
func soon(d time.Duration, cond func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

// ---------------------------------------------------------------- cluster

// webCluster answers like kubectl for deployment web in namespace shop.
type webCluster struct {
	t *testing.T

	mu      sync.Mutex
	image   string
	env     string // another part of the pod template
	version int
	patches []string
	ready   func(image string) bool // nil = always
	waiting string                  // waiting reason of an unready pod
	argo    bool                    // managed by Argo CD
	broken  string                  // every question fails with this text
	denied  string                  // every change fails with this text
	hangs   bool                    // every question waits for its time limit
	more    int                     // other workloads in the list
	asked   func(verb string)       // called before each answer, may wait
}

func imageDigest(image string) string {
	if _, d, ok := strings.Cut(image, "@"); ok {
		return d
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(image)))
}

// readKubectl returns what is asked for, "get", "pods", "list", "patch" or
// "delete", its words without options, and the patch.
func readKubectl(args []string) (verb string, words []string, doc string) {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-p", "--patch":
			i++
			doc = args[i]
		case "-o", "-l", "-n", "--output", "--selector", "--namespace", "--context", "--kubeconfig", "--request-timeout":
			i++
		default:
			if !strings.HasPrefix(a, "-") {
				words = append(words, a)
			}
		}
	}
	verb = words[0]
	switch {
	case verb == "get" && words[1] == "pods":
		verb = "pods"
	case verb == "get" && len(words) == 2:
		verb = "list"
	}
	return verb, words, doc
}

func (c *webCluster) object() map[string]any {
	ready := 1
	if c.ready != nil && !c.ready(c.image) {
		ready = 0
	}
	env := []any{map[string]any{"name": "PASSWORD", "value": c.env}}
	box := map[string]any{"name": "app", "image": c.image, "imagePullPolicy": "IfNotPresent", "readinessProbe": map[string]any{}, "env": env}
	meta := map[string]any{"name": "web", "namespace": "shop", "generation": c.version, "resourceVersion": fmt.Sprint(c.version)}
	if c.argo {
		meta["labels"] = map[string]string{"argocd.argoproj.io/instance": "web"}
	}
	return map[string]any{
		"kind":     "Deployment",
		"metadata": meta,
		"spec": map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"template": map[string]any{"spec": map[string]any{"containers": []any{box}}}},
		"status": map[string]any{"observedGeneration": c.version, "replicas": 1, "updatedReplicas": 1, "availableReplicas": ready},
	}
}

func (c *webCluster) kubectl(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
	verb, words, doc := readKubectl(args)
	if c.asked != nil {
		c.asked(verb)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(text string) ([]byte, error) {
		return nil, &kube.Problem{Key: kube.ReasonKubectl, Params: []string{text}}
	}
	if c.hangs {
		// The time limit has to come with the context. Do not wait for it here.
		if _, ok := ctx.Deadline(); !ok {
			c.t.Errorf("kubectl %q has no time limit", words)
		}
		return fail("context deadline exceeded")
	}
	if c.broken != "" {
		return fail(c.broken)
	}
	var out any
	switch verb {
	case "list":
		items := []any{}
		if strings.Contains(words[1], "deploy") {
			items = append(items, c.object())
			for i := range c.more {
				o := c.object()
				o["metadata"] = map[string]any{"name": fmt.Sprintf("w%05d", i), "namespace": "many", "generation": c.version}
				items = append(items, o)
			}
		}
		out = map[string]any{"kind": "List", "items": items}
	case "get":
		if words[2] != "web" {
			return fail("Error from server (NotFound): deployments.apps not found")
		}
		out = c.object()
	case "pods":
		status := map[string]any{"name": "app", "imageID": "corp/web@" + imageDigest(c.image), "ready": c.ready == nil || c.ready(c.image)}
		if status["ready"] == false && c.waiting != "" {
			status["state"] = map[string]any{"waiting": map[string]string{"reason": c.waiting}}
		}
		out = map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "web-0", "uid": fmt.Sprint(len(c.patches))},
			"status": map[string]any{"containerStatuses": []any{status}}}}}
	case "patch":
		if c.denied != "" {
			return fail(c.denied)
		}
		var p struct {
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct{ Name, Image string }
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(doc), &p); err != nil || len(p.Spec.Template.Spec.Containers) != 1 {
			c.t.Errorf("patch %s: %v", doc, err)
			return fail("bad patch")
		}
		c.image = p.Spec.Template.Spec.Containers[0].Image
		c.version++
		c.patches = append(c.patches, c.image)
		out = c.object()
	default:
		c.t.Errorf("kubectl %q", args)
		return fail("not expected")
	}
	return json.Marshal(out)
}

func (c *webCluster) set(change func(*webCluster)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(c)
}

func (c *webCluster) patched() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.patches)
}

// ---------------------------------------------------------------- manager

type workloadPost struct {
	at   time.Time
	raw  map[string]any
	body agent.Workloads
}

// deployManager is a fake manager for all endpoints of an agent.
type deployManager struct {
	t     *testing.T
	token string
	clock *gatewayClock
	jobs  *jobServer

	mu          sync.Mutex
	order       []string
	docs        map[string][2][]byte
	state       map[string]string
	reports     map[string][]agent.DeployReport
	finishedAt  map[string]time.Time
	workloads   []workloadPost
	tries       int // reports of workloads, also those that were not taken
	inventories int
	answer      func(path string) int // another status than 200, 0 = as usual
	onClaim     func(id string)
	hold        chan struct{} // reports of deployments wait for it
}

func finished(state string) bool {
	return slices.Contains([]string{kube.StateDone, kube.StateRefused, kube.StateRolledBack, kube.StateRollbackFailed}, state)
}

func (m *deployManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	token := m.token
	m.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var rd io.Reader = r.Body
	zipped := r.Header.Get("Content-Encoding") == "gzip"
	if zipped {
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			m.t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rd = z
	}
	body, err := io.ReadAll(rd)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/agent/")
	m.mu.Lock()
	answer, hold, onClaim := m.answer, m.hold, m.onClaim
	if path == "workloads" {
		m.tries++
	}
	m.mu.Unlock()
	if answer != nil {
		if code := answer(path); code != 0 {
			w.WriteHeader(code)
			return
		}
	}
	base, rest, _ := strings.Cut(path, "/")
	id, sub, _ := strings.Cut(rest, "/")
	if base == "jobs" {
		if m.stateOf(id) != "" {
			m.t.Errorf("%s %s for a deployment", r.Method, path)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		m.jobs.ServeHTTP(w, r)
		return
	}
	if sub == "events" && hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():
		case <-time.After(8 * time.Second):
		}
	}
	if base == "deploys" && id != "" && sub == "" && onClaim != nil {
		onClaim(id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case path == "inventory":
		m.inventories++
	case path == "settings":
		w.Write([]byte(`{"discovery":{"libraries":false,"containers":false}}`))
	case path == "workloads" && r.Method == "POST":
		p := workloadPost{at: m.clock.now()}
		if err := errors.Join(json.Unmarshal(body, &p.raw), json.Unmarshal(body, &p.body)); err != nil || !zipped {
			m.t.Errorf("workloads: gzip %v, %v", zipped, err)
		}
		m.workloads = append(m.workloads, p)
		w.Write([]byte("{}"))
	case path == "deploys" && r.Method == "GET":
		out := []map[string]any{}
		for _, id := range m.order {
			if s := m.state[id]; s == "sent" || s == "running" {
				out = append(out, map[string]any{"id": id, "state": s, "job": m.docs[id][0], "sig": m.docs[id][1]})
			}
		}
		json.NewEncoder(w).Encode(out)
	case base == "deploys" && m.state[id] != "" && sub == "" && r.Method == "GET":
		if m.state[id] == "sent" {
			m.state[id] = "running"
		}
		json.NewEncoder(w).Encode(map[string]string{"id": id, "state": m.state[id]})
	case base == "deploys" && m.state[id] != "" && sub == "events" && r.Method == "POST":
		var rep agent.DeployReport
		if err := json.Unmarshal(body, &rep); err != nil {
			m.t.Errorf("report %s: %v", body, err)
		}
		m.reports[id] = append(m.reports[id], rep)
		if finished(rep.State) {
			m.finishedAt[id] = m.clock.now()
			if !finished(m.state[id]) {
				m.state[id] = rep.State
			}
		}
		json.NewEncoder(w).Encode(map[string]string{"id": id, "state": m.state[id]})
	default:
		m.t.Errorf("%s %s", r.Method, path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *deployManager) set(change func(*deployManager)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	change(m)
}

func (m *deployManager) stateOf(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state[id]
}

// finals are the reports of a deployment that name its result.
func (m *deployManager) finals(id string) []agent.DeployReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.reports[id]), func(r agent.DeployReport) bool { return !finished(r.State) })
}

// steps are the states of all reported events of a deployment.
func (m *deployManager) steps(id string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.reports[id] {
		for _, e := range r.Events {
			if !slices.Contains(out, e.State) {
				out = append(out, e.State)
			}
		}
	}
	return out
}

func (m *deployManager) posts() []workloadPost {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.workloads)
}

func (m *deployManager) counts() (tries, inventories int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tries, m.inventories
}

// ---------------------------------------------------------------- gateway

// gatewayHost is a host whose agent may deploy to webCluster.
type gatewayHost struct {
	t     *testing.T
	m     *deployManager
	web   *webCluster
	clock *gatewayClock
	eng   *fakeEngine // patch jobs
	priv  ed25519.PrivateKey
	root  string
	dir   string // the disk: settings, lists and journals

	mu   sync.Mutex
	logs []string
}

func newGateway(t *testing.T) *gatewayHost {
	t.Helper()
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := &gatewayHost{t: t, priv: priv, eng: &fakeEngine{}, clock: &gatewayClock{t: jobNow}, root: copyHost(t, "debian12"), dir: t.TempDir()}
	g.web = &webCluster{t: t, image: "corp/web:1", version: 1}
	token := randomToken(t)
	g.m = &deployManager{t: t, token: token, clock: g.clock, docs: map[string][2][]byte{}, state: map[string]string{}, reports: map[string][]agent.DeployReport{}, finishedAt: map[string]time.Time{}}
	g.m.jobs = &jobServer{t: t, token: token, state: map[string]string{}, reports: map[string][]agent.Report{}, failCode: http.StatusServiceUnavailable}
	ts, fp := tlsServer(t, g.m)
	c := agent.Config{Server: ts.URL, Token: token, Fingerprint: fp, ServerKey: base64.StdEncoding.EncodeToString(pub)}
	c.AllowPatch, c.AllowDeploy = true, true
	c.Kubeconfig, c.KubeContext = filepath.Join(g.dir, "kubeconfig"), "prod"
	if err := agent.Save(g.path(), c); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *gatewayHost) path() string { return filepath.Join(g.dir, "agent.json") }

func (g *gatewayHost) logf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.logs = append(g.logs, fmt.Sprintf(format, args...))
}

func (g *gatewayHost) logged() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.logs)
}

func (g *gatewayHost) allowDeploy(on bool) {
	if err := agent.SetAllowDeploy(g.path(), on); err != nil {
		g.t.Errorf("SetAllowDeploy(%v): %v", on, err)
	}
}

func (g *gatewayHost) options(kubectl kube.Kubectl) agent.RunOptions {
	opt := agent.RunOptions{Collector: &agent.Collector{Root: g.root}, Engine: g.eng, EngineName: "apt", Now: g.clock.now, Logf: g.logf}
	opt.LoadLocal = func() (patch.LocalConfig, error) { return patch.LocalConfig{}, nil }
	opt.SeenFile = filepath.Join(g.dir, "jobs-seen.json")
	opt.Sleep = func(ctx context.Context, d time.Duration) error {
		g.clock.add(d)
		return ctx.Err()
	}
	opt.Kube = &kube.Engine{Kubectl: kubectl, Dir: filepath.Join(g.dir, "kube"), Now: g.clock.now, Sleep: opt.Sleep}
	return opt
}

// run starts the agent and stops it between two steps, once until holds.
func (g *gatewayHost) run(until func() bool) {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	opt := g.options(g.web.kubectl)
	var mu sync.Mutex
	steps, reached := 0, false
	opt.Sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		if steps++; !reached {
			reached = until()
		}
		if reached || steps > 4000 {
			cancel()
		}
		g.clock.add(d)
		return ctx.Err()
	}
	err := agent.RunWith(ctx, g.path(), false, 6*time.Hour, opt)
	mu.Lock()
	defer mu.Unlock()
	if !reached || !errors.Is(err, context.Canceled) {
		g.t.Fatalf("the agent ended with %v after %d steps, reached %v\n%s", err, steps, reached, strings.Join(g.logged(), "\n"))
	}
}

// after holds when d has passed on the clock of the agent.
func (g *gatewayHost) after(d time.Duration) func() bool {
	end := g.clock.now().Add(d)
	return func() bool { return !g.clock.now().Before(end) }
}

func (g *gatewayHost) reported(id string, n int) func() bool {
	return func() bool { return len(g.m.finals(id)) >= n }
}

// crash starts the agent and freezes it when kubectl is asked the way at
// describes. The gateway then goes on with a copy of its disk: that is what a
// killed process leaves.
func (g *gatewayHost) crash(at func(verb string, patches int) bool) {
	g.t.Helper()
	frozen, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	opt := g.options(func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		verb, _, _ := readKubectl(args)
		if at(verb, len(g.web.patched())) {
			once.Do(func() { close(frozen) })
		}
		select {
		case <-frozen:
			<-release
			return nil, errors.New("killed")
		default:
		}
		return g.web.kubectl(ctx, stdin, args...)
	})
	ctx, cancel := context.WithCancel(context.Background())
	path := g.path()
	go func() {
		defer close(done)
		agent.RunWith(ctx, path, false, 6*time.Hour, opt)
	}()
	g.t.Cleanup(func() {
		cancel()
		close(release)
		<-done
	})
	select {
	case <-frozen:
	case <-done:
		g.t.Fatalf("the agent ended before the crash\n%s", strings.Join(g.logged(), "\n"))
	case <-time.After(30 * time.Second):
		g.t.Fatalf("the moment of the crash never came\n%s", strings.Join(g.logged(), "\n"))
	}
	old := g.dir
	g.dir = g.t.TempDir()
	err := filepath.WalkDir(old, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) || strings.HasSuffix(p, ".lock") {
			return nil // a temporary file of a report that is on its way
		}
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(old, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(g.dir, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(g.dir, rel), b, 0o600)
	})
	if err != nil {
		g.t.Fatal(err)
	}
}

// watching is the first look at the cluster after the n-th patch.
func watching(n int) func(string, int) bool {
	return func(verb string, patches int) bool { return verb == "get" && patches == n }
}

// deploy lets the manager send one signed deployment of web.
func (g *gatewayHost) deploy(change func(*jobsig.Deploy)) string {
	g.t.Helper()
	id, err := jobsig.NewID()
	if err != nil {
		g.t.Fatal(err)
	}
	now := g.clock.now()
	d := jobsig.Deploy{Schema: jobsig.DeploySchema, ID: id, MachineID: machineID, IssuedAt: now, NotAfter: now.Add(jobsig.DeployStart), Action: "redeploy"}
	d.Namespace, d.Kind, d.Name, d.Container = "shop", "deployment", "web", "app"
	d.Expected, d.Image, d.Timeout, d.Soak = "corp/web:1", "corp/web:2", "5m", "1m"
	if change != nil {
		change(&d)
	}
	doc, err := jobsig.EncodeDeploy(d)
	if err != nil {
		g.t.Fatal(err)
	}
	g.send(id, doc, jobsig.Sign(g.priv, doc))
	return id
}

func (g *gatewayHost) send(id string, doc, sig []byte) {
	g.m.set(func(m *deployManager) {
		m.order = append(m.order, id)
		m.docs[id], m.state[id] = [2][]byte{doc, sig}, "sent"
	})
}

// deployed runs a deployment to its end and returns its ID and its journal.
func (g *gatewayHost) deployed() (id, tx string) {
	g.t.Helper()
	id = g.deploy(nil)
	g.run(g.reported(id, 1))
	got := g.m.finals(id)[0]
	if got.State != kube.StateDone || got.Tx == "" {
		g.t.Fatalf("deployment: %+v", got)
	}
	return id, got.Tx
}

func (g *gatewayHost) undo(tx string) string {
	g.t.Helper()
	return g.deploy(func(d *jobsig.Deploy) {
		d.Action, d.Tx, d.Expected, d.Image, d.Soak = "undo", tx, "corp/web:2", "", "0s"
	})
}

func (g *gatewayHost) journal() []kube.Tx {
	g.t.Helper()
	list, err := (&kube.Engine{Dir: filepath.Join(g.dir, "kube")}).List()
	if err != nil {
		g.t.Fatal(err)
	}
	return list
}

// ends checks that a deployment has one result.
func (g *gatewayHost) ends(id, state, why string) agent.DeployReport {
	g.t.Helper()
	got := g.m.finals(id)
	if len(got) != 1 || got[0].State != state || why != "" && got[0].Reason != why {
		g.t.Fatalf("results %+v, want one %s (%s)", got, state, why)
	}
	return got[0]
}

func (g *gatewayHost) wantPatches(want ...string) {
	g.t.Helper()
	if got := g.web.patched(); !slices.Equal(got, want) {
		g.t.Errorf("patches %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------- tests

func TestDeploymentFromManager(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	var once sync.Once
	g.web.asked = func(verb string) {
		if verb == "get" && len(g.web.patched()) == 1 {
			once.Do(func() {
				if !soon(5*time.Second, func() bool { return slices.Contains(g.m.steps(id), kube.StateStarted) }) {
					t.Error("nothing is reported while the deployment runs")
				}
			})
		}
	}
	shown := func() string {
		posts := g.m.posts()
		if len(posts) == 0 || len(posts[len(posts)-1].body.Workloads) != 1 {
			return ""
		}
		return posts[len(posts)-1].body.Workloads[0].Containers[0].Image
	}
	g.run(func() bool { return len(g.m.finals(id)) > 0 && shown() == "corp/web:2" })
	r := g.ends(id, kube.StateDone, "")
	list := g.journal()
	if len(list) != 1 || r.Tx != list[0].ID || r.Before != "corp/web:1" || r.After != "corp/web:2" {
		t.Errorf("result %+v, journal %+v", r, list)
	}
	if steps := g.m.steps(id); !slices.Equal(steps, []string{kube.StateStarted, kube.StateChecking, kube.StateDone}) {
		t.Errorf("steps %v", steps)
	}
	g.wantPatches("corp/web:2")
	// The list is sent again after a deployment, not only every 5 minutes.
	posts := g.m.posts()
	if late := posts[len(posts)-1].at.Sub(g.m.finishedAt[id]); late > time.Minute {
		t.Errorf("the new list came %s after the result", late)
	}

	// The manager lost its memory and sends the same document again.
	g.m.set(func(m *deployManager) { m.state[id] = "sent" })
	g.run(g.reported(id, 2))
	if r := g.m.finals(id)[1]; r.State != kube.StateRefused || r.Reason != jobsig.ReasonReplayed {
		t.Errorf("sent again: %+v", r)
	}
	g.wantPatches("corp/web:2")
}

func TestDeploymentRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*gatewayHost) string
		why     string // "" = any
	}{
		{"another image now", func(g *gatewayHost) string {
			g.web.image = "corp/web:3"
			return g.deploy(nil)
		}, kube.ReasonExpected},
		{"the new image already", func(g *gatewayHost) string {
			g.web.image = "corp/web:2"
			return g.deploy(nil)
		}, kube.ReasonExpected},
		{"nothing expected", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Expected = "" })
		}, ""},
		{"too late", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) {
				d.IssuedAt, d.NotAfter = d.IssuedAt.Add(-jobsig.DeployStart), d.IssuedAt
			})
		}, jobsig.ReasonExpired},
		{"schema of a patch job", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Schema = jobsig.Schema })
		}, jobsig.ReasonSchema},
		{"a patch job", func(g *gatewayHost) string {
			id, doc, sig := signJobFor(g.t, g.priv, machineID, g.clock.now())
			g.send(id, doc, sig)
			return id
		}, jobsig.ReasonMalformed},
		// The answer to the claim was lost, or the agent died before it began.
		{"claimed without a journal", func(g *gatewayHost) string {
			id := g.deploy(nil)
			g.m.state[id] = "running"
			return id
		}, kube.ReasonInterrupt},
		{"no right to change", func(g *gatewayHost) string {
			g.web.denied = `Error from server (Forbidden): deployments.apps "web" is forbidden: User "secret-user" cannot patch`
			return g.deploy(nil)
		}, kube.ReasonForbidden},
		{"sign-in expired", func(g *gatewayHost) string {
			g.web.broken = "error: You must be logged in to the server (Unauthorized)"
			return g.deploy(nil)
		}, kube.ReasonLogin},
		{"not healthy", func(g *gatewayHost) string {
			g.web.ready = func(string) bool { return false }
			return g.deploy(nil)
		}, kube.ReasonUnhealthy},
		{"not allowed", func(g *gatewayHost) string {
			g.allowDeploy(false)
			return g.deploy(nil)
		}, ""},
		{"image of another repository", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Image = "docker.io/evil/web:2" })
		}, "deploy.reason.image-source"},
		{"similar name", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Image = "corp/web-evil:2" })
		}, "deploy.reason.image-source"},
		{"same path in another registry", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Image = "evil.example/corp/web:2" })
		}, "deploy.reason.image-source"},
		{"image of another repository as a repair", func(g *gatewayHost) string {
			g.web.ready = func(string) bool { return false }
			return g.deploy(func(d *jobsig.Deploy) { d.Image, d.Repair = "evil/web:2", true })
		}, "deploy.reason.image-source"},
		// A manager in the wrong hands invents the image in use.
		{"another repository, with a false image in use", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.Expected, d.Image = "evil/web:1", "evil/web:2" })
		}, kube.ReasonExpected},
		{"forbidden during the claim", func(g *gatewayHost) string {
			g.m.onClaim = func(string) { g.allowDeploy(false) }
			return g.deploy(nil)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateway(t)
			id := tc.prepare(g)
			g.run(g.reported(id, 1))
			r := g.ends(id, kube.StateRefused, tc.why)
			if r.Reason == "" {
				t.Errorf("no reason: %+v", r)
			}
			// Our own words, never those of the cluster.
			if want := []string{"patch deployment"}; tc.why == kube.ReasonForbidden && !slices.Equal(r.Params, want) {
				t.Errorf("params %q, want %q", r.Params, want)
			}
			g.wantPatches()
			if n := len(g.eng.requests()); n != 0 {
				t.Errorf("%d patch jobs ran", n)
			}
		})
	}
}

func TestDeployImageFromAllowedSource(t *testing.T) {
	g := newGateway(t)
	if err := agent.SetAllowDeploy(g.path(), true, "Registry.Corp:5000/shop/"); err != nil {
		t.Fatal(err)
	}
	refused := g.deploy(func(d *jobsig.Deploy) { d.Image = "registry.corp:5000/shopping/web:2" })
	g.run(g.reported(refused, 1))
	if r := g.ends(refused, kube.StateRefused, "deploy.reason.image-source"); !slices.Equal(r.Params, []string{"registry.corp:5000/shopping/web"}) {
		t.Errorf("params %q", r.Params)
	}
	moved := g.deploy(func(d *jobsig.Deploy) { d.Image = "registry.corp:5000/shop/web:2" })
	g.run(g.reported(moved, 1))
	tx := g.ends(moved, kube.StateDone, "").Tx
	// The way back needs no permission: the image comes from the journal.
	if err := agent.SetAllowDeploy(g.path(), false); err != nil {
		t.Fatal(err)
	}
	if err := agent.SetAllowDeploy(g.path(), true); err != nil {
		t.Fatal(err)
	}
	back := g.deploy(func(d *jobsig.Deploy) {
		d.Action, d.Tx, d.Expected, d.Image, d.Soak = "undo", tx, "registry.corp:5000/shop/web:2", "", "0s"
	})
	g.run(g.reported(back, 1))
	g.ends(back, kube.StateRolledBack, "")
	if got := g.web.patched(); len(got) != 2 || got[0] != "registry.corp:5000/shop/web:2" {
		t.Errorf("patches %q", got)
	}
}

func TestRepairFromManager(t *testing.T) {
	g := newGateway(t)
	g.web.ready = func(image string) bool { return image == "corp/web:2" }
	id := g.deploy(func(d *jobsig.Deploy) { d.Repair = true })
	g.run(g.reported(id, 1))
	if r := g.ends(id, kube.StateDone, ""); !slices.Contains(r.Notes, kube.NoteRepair) {
		t.Errorf("notes %q", r.Notes)
	}
	g.wantPatches("corp/web:2")
}

// Nothing about these is told to the manager.
func TestDeploymentIgnored(t *testing.T) {
	_, other, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		prepare func(*gatewayHost) string
		logged  bool
	}{
		{"another key", func(g *gatewayHost) string {
			g.priv = other
			return g.deploy(nil)
		}, true},
		{"changed on the way", func(g *gatewayHost) string {
			id := g.deploy(nil)
			doc := bytes.Replace(g.m.docs[id][0], []byte("corp/web:2"), []byte("evil/web:2"), 1)
			g.m.docs[id] = [2][]byte{doc, g.m.docs[id][1]}
			return id
		}, true},
		{"another machine", func(g *gatewayHost) string {
			return g.deploy(func(d *jobsig.Deploy) { d.MachineID = strings.Repeat("f", 32) })
		}, true},
		{"cancelled at the claim", func(g *gatewayHost) string {
			id := g.deploy(nil)
			g.m.onClaim = func(string) { g.m.set(func(m *deployManager) { m.state[id] = "cancelled" }) }
			return id
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateway(t)
			id := tc.prepare(g)
			g.run(g.after(3 * time.Minute))
			g.m.mu.Lock()
			reports := len(g.m.reports[id])
			g.m.mu.Unlock()
			if reports != 0 || tc.logged && len(g.logged()) == 0 {
				t.Errorf("%d reports, log %q", reports, g.logged())
			}
			g.wantPatches()
		})
	}
}

// A signed deployment in the list of patch jobs changes nothing.
func TestDeploymentIsNoPatchJob(t *testing.T) {
	f := newJobFixture(t)
	id, err := jobsig.NewID()
	if err != nil {
		t.Fatal(err)
	}
	d := jobsig.Deploy{Schema: jobsig.DeploySchema, ID: id, MachineID: jobMachine, IssuedAt: jobNow, NotAfter: jobNow.Add(jobsig.DeployStart), Action: "redeploy"}
	d.Namespace, d.Kind, d.Name, d.Container = "shop", "deployment", "web", "app"
	d.Expected, d.Image, d.Timeout, d.Soak = "corp/web:1", "corp/web:2", "5m", "1m"
	doc, err := jobsig.EncodeDeploy(d)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.add(doc, jobsig.Sign(f.priv, doc), id)
	f.poll(t)
	if n := len(f.eng.requests()); n != 0 {
		t.Fatalf("Apply called %d times", n)
	}
	refusedWith(t, f.srv.got(id), jobsig.ReasonMalformed)
}

func TestUndoFromManager(t *testing.T) {
	t.Run("the previous image comes back", func(t *testing.T) {
		g := newGateway(t)
		first, tx := g.deployed()
		id := g.undo(tx)
		g.run(g.reported(id, 1))
		if r := g.ends(id, kube.StateRolledBack, ""); r.Before != "corp/web:2" || r.After != "corp/web:1" || r.Tx != tx {
			t.Errorf("undo: %+v", r)
		}
		// The events of the first deployment are not those of the undo.
		if steps := g.m.steps(id); !slices.Equal(steps, []string{kube.StateRollingBack, kube.StateRolledBack}) {
			t.Errorf("steps %v", steps)
		}
		g.ends(first, kube.StateDone, "")
		g.wantPatches("corp/web:2", "corp/web:1")

		again := g.undo(tx)
		g.run(g.reported(again, 1))
		g.ends(again, kube.StateRefused, "")
		g.wantPatches("corp/web:2", "corp/web:1")
	})
	t.Run("someone changed the workload", func(t *testing.T) {
		g := newGateway(t)
		_, tx := g.deployed()
		g.web.env = "changed"
		id := g.undo(tx)
		g.run(g.reported(id, 1))
		g.ends(id, kube.StateRefused, kube.ReasonChanged)
		g.wantPatches("corp/web:2")
		if list := g.journal(); len(list) != 1 || list[0].State != kube.StateDone {
			t.Errorf("journal %+v", list)
		}
	})
	t.Run("no journal", func(t *testing.T) {
		g := newGateway(t)
		g.web.image = "corp/web:2"
		id := g.undo("20261219T090000Z-0a1b2c3d")
		g.run(g.reported(id, 1))
		if r := g.ends(id, kube.StateRefused, ""); r.Reason == "" {
			t.Errorf("no reason: %+v", r)
		}
		g.wantPatches()
	})
}

func TestAgentKilledDuringDeployment(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      func(string, int) bool
		state   string
		patches []string
	}{
		{"before the first look", watching(0), kube.StateRefused, nil},
		{"before the patch", func(verb string, _ int) bool { return verb == "patch" }, kube.StateRefused, nil},
		{"while watching", watching(1), kube.StateRolledBack, []string{"corp/web:2", "corp/web:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateway(t)
			id := g.deploy(nil)
			g.crash(tc.at)
			if s := g.m.stateOf(id); s != "running" {
				t.Fatalf("state %s at the crash", s)
			}
			g.run(g.reported(id, 1))
			g.ends(id, tc.state, kube.ReasonInterrupt)
			g.run(g.after(10 * time.Minute)) // nothing starts a second time
			g.ends(id, tc.state, kube.ReasonInterrupt)
			g.wantPatches(tc.patches...)
		})
	}
}

// The journal belongs to the first deployment, the result to the undo.
func TestAgentKilledDuringUndo(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   func(string, int) bool
	}{
		{"before the patch", func(verb string, patches int) bool { return verb == "patch" && patches == 1 }},
		{"while watching", watching(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newGateway(t)
			first, tx := g.deployed()
			id := g.undo(tx)
			g.crash(tc.at)
			g.run(g.reported(id, 1))
			g.ends(id, kube.StateRolledBack, "")
			g.run(g.after(10 * time.Minute))
			g.ends(id, kube.StateRolledBack, "")
			g.ends(first, kube.StateDone, "")
			g.wantPatches("corp/web:2", "corp/web:1")
		})
	}
}

// The previous image comes back also while the manager cannot be reached.
func TestRecoverWithoutManager(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	g.crash(watching(1))
	g.m.set(func(m *deployManager) { m.answer = func(string) int { return http.StatusServiceUnavailable } })
	back := make(chan bool, 1)
	go func() {
		back <- soon(20*time.Second, func() bool { return len(g.web.patched()) == 2 })
		g.m.set(func(m *deployManager) { m.answer = nil })
	}()
	g.run(g.reported(id, 1))
	if !<-back {
		t.Error("the agent waited for the manager")
	}
	g.ends(id, kube.StateRolledBack, kube.ReasonInterrupt)
	g.wantPatches("corp/web:2", "corp/web:1")
}

// As long as one deployment is not settled, no other one begins. The rest of
// the agent goes on.
func TestNoDeploymentBeforeRecovery(t *testing.T) {
	g := newGateway(t)
	first := g.deploy(nil)
	g.crash(watching(1))
	g.web.broken = "The connection to the server 10.0.0.1:6443 was refused - did you specify the right host or port?"
	second := g.deploy(func(d *jobsig.Deploy) { d.Image = "corp/web:3" })
	job, doc, sig := signJobFor(t, g.priv, machineID, g.clock.now())
	g.m.jobs.add(doc, sig, job)
	_, inventories := g.m.counts()
	waited, late := false, g.after(3*time.Minute)
	g.run(func() bool {
		if !waited && late() {
			waited = true
			if s := g.m.stateOf(second); s != "sent" || len(g.m.finals(first)) != 0 {
				t.Errorf("without the cluster: second %s, first %+v", s, g.m.finals(first))
			}
			if _, n := g.m.counts(); n == inventories || len(g.eng.requests()) != 1 {
				t.Errorf("%d inventories, %d patch jobs", n-inventories, len(g.eng.requests()))
			}
			g.web.set(func(c *webCluster) { c.broken = "" })
		}
		return waited && len(g.m.finals(second)) > 0
	})
	g.ends(first, kube.StateRolledBack, kube.ReasonInterrupt)
	g.ends(second, kube.StateDone, "")
	g.wantPatches("corp/web:2", "corp/web:1", "corp/web:3")
}

func TestResultSurvivesRestart(t *testing.T) {
	g := newGateway(t)
	g.m.answer = func(path string) int {
		if strings.HasSuffix(path, "/events") {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	id := g.deploy(nil)
	late := g.after(10 * time.Minute)
	g.run(func() bool { return late() && len(g.web.patched()) == 1 })
	if got := g.m.finals(id); len(got) != 0 {
		t.Fatalf("results %+v", got)
	}
	g.m.answer = nil
	g.run(g.reported(id, 1))
	r := g.ends(id, kube.StateDone, "")
	if r.Before != "corp/web:1" || r.After != "corp/web:2" || r.Tx == "" {
		t.Errorf("result %+v", r)
	}
	// Once told is enough, and no file is left behind.
	g.run(g.after(10 * time.Minute))
	g.ends(id, kube.StateDone, "")
	g.wantPatches("corp/web:2")
	filepath.WalkDir(g.dir, func(p string, _ fs.DirEntry, err error) error {
		if strings.Contains(filepath.Base(p), id) {
			t.Errorf("%s is still there", p)
		}
		return err
	})
}

// A manager that takes a request and never answers must not keep scve from
// looking at the pods.
func TestManagerHangs(t *testing.T) {
	g := newGateway(t)
	hold := make(chan struct{})
	g.m.hold = hold
	var (
		mu      sync.Mutex
		last    time.Time // real time of the previous question
		longest time.Duration
		looks   []time.Time // at the new image
		over    bool
	)
	g.web.asked = func(verb string) {
		mu.Lock()
		defer mu.Unlock()
		if over || last.IsZero() && verb != "get" {
			return
		}
		if !last.IsZero() {
			longest = max(longest, time.Since(last))
		}
		last = time.Now()
		if verb != "get" || len(g.web.patched()) == 0 {
			return
		}
		looks = append(looks, g.clock.now())
		if looks[len(looks)-1].Sub(looks[0]) >= time.Minute {
			over = true
			close(hold)
		}
	}
	id := g.deploy(func(d *jobsig.Deploy) { d.Timeout = "1m" })
	g.run(g.reported(id, 1))
	g.ends(id, kube.StateDone, "")
	g.wantPatches("corp/web:2")
	mu.Lock()
	defer mu.Unlock()
	if !over {
		t.Fatalf("scve did not watch for a minute: %v", looks)
	}
	if longest > 5*time.Second {
		t.Errorf("no look at the cluster for %s", longest)
	}
	for i := 1; i < len(looks); i++ {
		if d := looks[i].Sub(looks[i-1]); d > 5*time.Second {
			t.Errorf("looks %s apart", d)
		}
	}
}

// kubectl can wait forever, for example for a sign-in. The agent cannot.
func TestKubectlHangs(t *testing.T) {
	g := newGateway(t)
	g.web.hangs = true
	job, doc, sig := signJobFor(t, g.priv, machineID, g.clock.now())
	g.m.jobs.add(doc, sig, job)
	told := false
	g.run(func() bool {
		posts := g.m.posts()
		if len(posts) == 0 {
			return false
		}
		last := posts[len(posts)-1]
		_, listed := last.raw["workloads"]
		if !told && last.body.Problem != "" && len(g.eng.requests()) == 1 {
			told = true
			if _, n := g.m.counts(); n == 0 || listed || !last.body.AllowDeploy || last.body.Context != "prod" {
				t.Errorf("%d inventories, report %+v", n, last.raw)
			}
			g.web.set(func(c *webCluster) { c.hangs = false })
		}
		return told && last.body.Problem == "" && listed
	})
}

func TestWorkloadReports(t *testing.T) {
	g := newGateway(t)
	g.web.env = "s3cret"
	g.run(g.after(21 * time.Minute))
	posts := g.m.posts()
	if len(posts) < 4 || len(posts) > 6 {
		t.Fatalf("%d reports in 21 minutes, want one every 5", len(posts))
	}
	for i := 1; i < len(posts); i++ {
		if d := posts[i].at.Sub(posts[i-1].at); d < 4*time.Minute || d > 6*time.Minute {
			t.Errorf("reports %s apart", d)
		}
	}
	want := agent.Workloads{Schema: "scve.workloads/v1", Context: "prod", AllowDeploy: true}
	got := posts[0].body
	if len(got.Workloads) != 1 || got.Schema != want.Schema || got.Context != want.Context || !got.AllowDeploy || got.Problem != "" || got.Off {
		t.Fatalf("report %+v", got)
	}
	w := got.Workloads[0]
	if w.Namespace != "shop" || w.Kind != "deployment" || w.Name != "web" || w.Wanted != 1 || w.Available != 1 || w.Refusal != "" || !slices.Equal(w.Containers, []kube.WorkloadContainer{{Name: "app", Image: "corp/web:1"}}) {
		t.Errorf("workload %+v", w)
	}
	for _, key := range []string{"schema", "context", "allow_deploy", "workloads"} {
		if _, ok := posts[0].raw[key]; !ok {
			t.Errorf("no %q in %v", key, posts[0].raw)
		}
	}
	if strings.Contains(fmt.Sprint(posts[0].raw), "s3cret") {
		t.Errorf("a secret leaves the host: %v", posts[0].raw)
	}

	many := newGateway(t)
	many.web.more = 5001
	many.run(func() bool { return len(many.m.posts()) > 0 })
	if n := len(many.m.posts()[0].body.Workloads); n != 5000 {
		t.Errorf("%d workloads, want 5000", n)
	}
}

// An older manager does not know the report. The agent says so once and goes on.
func TestManagerWithoutDeployments(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			g := newGateway(t)
			g.m.answer = func(path string) int {
				if path == "workloads" || strings.HasPrefix(path, "deploys") {
					return code
				}
				return 0
			}
			g.run(g.after(5 * time.Hour))
			tries, inventories := g.m.counts()
			if tries != 1 || inventories == 0 {
				t.Errorf("%d reports, %d inventories in 5 hours", tries, inventories)
			}
			lines := g.logged()
			if len(lines) == 0 {
				t.Error("nothing in the log")
			}
			for i, l := range lines {
				if slices.Contains(lines[:i], l) {
					t.Fatalf("logged again: %s", l)
				}
			}
			// Again at the next start, and after 6 hours.
			g.run(g.after(7 * time.Hour))
			if tries, _ := g.m.counts(); tries != 3 {
				t.Errorf("%d reports after a restart and 7 hours, want 3", tries)
			}
		})
	}
}

// The setting is removed while the agent does not run.
func TestGatewayTurnedOff(t *testing.T) {
	g := newGateway(t)
	g.run(func() bool { return len(g.m.posts()) > 0 })
	if err := agent.SetKubernetes(g.path(), "", ""); err != nil {
		t.Fatal(err)
	}
	if c, err := agent.Load(g.path()); err != nil || c.Kubeconfig != "" || c.KubeContext != "" || c.AllowDeploy || !c.AllowPatch {
		t.Fatalf("%+v, %v", c, err)
	}
	before := len(g.m.posts())
	g.web.asked = func(verb string) { t.Errorf("kubectl %s without a setting", verb) }
	g.m.answer = func(path string) int {
		if path == "workloads" {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	g.run(g.after(2 * time.Minute))
	g.m.answer = nil
	g.run(func() bool { return len(g.m.posts()) > before })
	last := g.m.posts()[before]
	if _, listed := last.raw["workloads"]; !last.body.Off || last.raw["off"] != true || last.body.Problem != "" || last.body.AllowDeploy || listed {
		t.Errorf("report %v", last.raw)
	}
	// Said once, also over a restart.
	g.run(g.after(20 * time.Minute))
	if n := len(g.m.posts()); n != before+1 {
		t.Errorf("%d reports after the gateway was turned off, want 1", n-before)
	}
}

func TestGatewaySettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := agent.SetAllowDeploy(path, false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("not enrolled: %v", err)
	}
	c := agent.Config{Server: "https://scve.example.test", Token: randomToken(t)}
	if err := agent.Save(path, c); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		b, err := os.ReadFile(path)
		var m map[string]any
		if err := errors.Join(err, json.Unmarshal(b, &m)); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, key := range []string{"kubeconfig", "kube_context", "allow_deploy"} {
		if v, ok := read()[key]; ok {
			t.Errorf("%s is %v on a host that is no gateway", key, v)
		}
	}
	if err := agent.SetAllowDeploy(path, true); err == nil || read()["allow_deploy"] == true {
		t.Errorf("allowed without a kubeconfig: %v", err)
	}
	c.Kubeconfig, c.KubeContext = filepath.Join(filepath.Dir(path), "kubeconfig"), "prod"
	if err := agent.Save(path, c); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		if err := agent.SetAllowDeploy(path, on); err != nil {
			t.Fatal(err)
		}
		if got, err := agent.Load(path); err != nil || got.AllowDeploy != on || got.Kubeconfig != c.Kubeconfig || got.KubeContext != "prod" || got.Token != c.Token {
			t.Errorf("allow-deploy %v: %+v, %v", on, got, err)
		}
	}
	sources := func() string {
		c, err := agent.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c.ImageSources
	}
	for _, step := range []struct {
		on   bool
		add  []string
		want string
	}{
		{true, []string{"registry.corp", "docker.io/library/nginx"}, "registry.corp docker.io/library/nginx"},
		{true, nil, "registry.corp docker.io/library/nginx"},
		{true, []string{"localhost:5000/a", "registry.corp/"}, "registry.corp docker.io/library/nginx localhost:5000/a"},
		{false, nil, ""},
		{true, nil, ""},
	} {
		if err := agent.SetAllowDeploy(path, step.on, step.add...); err != nil || sources() != step.want {
			t.Errorf("allow-deploy %v %q: %q, %v; want %q", step.on, step.add, sources(), err, step.want)
		}
	}
	for _, bad := range []string{"", "corp", "nginx:1.27", "corp/web", "registry.corp/web:1", "registry.corp/web@sha256:" + strings.Repeat("a", 64), "registry.corp/a b", "https://registry.corp", "registry.corp//a", "*.corp", "/"} {
		if err := agent.SetAllowDeploy(path, true, "good.corp", bad); !errors.Is(err, agent.ErrImageSource) || sources() != "" {
			t.Errorf("source %q: %v, saved %q", bad, err, sources())
		}
	}
	if err := agent.SetAllowDeploy(path, false); err != nil {
		t.Fatal(err)
	}
	if m := read(); m["kubeconfig"] != c.Kubeconfig || m["kube_context"] != "prod" {
		t.Errorf("saved as %v", m)
	}
}

func TestPatchAndDeploymentNeverOverlap(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	job, doc, sig := signJobFor(t, g.priv, machineID, g.clock.now())
	g.m.jobs.add(doc, sig, job)
	g.eng.during = func() {
		if s := g.m.stateOf(id); s == "running" {
			t.Error("a patch job began during a deployment")
		}
	}
	g.web.asked = func(verb string) {
		g.eng.mu.Lock()
		defer g.eng.mu.Unlock()
		if verb == "patch" && g.eng.running != 0 {
			t.Error("a deployment began during a patch job")
		}
	}
	g.run(func() bool { return len(g.m.finals(id)) > 0 && len(g.m.jobs.got(job)) > 0 })
	g.ends(id, kube.StateDone, "")
	if n := len(g.eng.requests()); n != 1 {
		t.Errorf("%d patch jobs ran, want 1", n)
	}
}
