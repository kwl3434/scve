package kube

// What the engine needs for deployments started from the manager
// (.internal/spec/m6-manager-k8s.md): Recover, Expected, the list of workloads
// and image names.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Moments around a patch at which the process can die.
const (
	beforePatch   = "before the patch"
	withoutAnswer = "patched, before the answer"
	whileWatching = "while watching"
)

type killed struct{}

// killAt runs do with an engine that dies around the n-th patch. The cluster
// and the journal of e stay as a killed process leaves them.
func killAt(t *testing.T, c *cluster, e *Engine, n int, moment string, do func(*Engine)) {
	t.Helper()
	k := &Engine{Dir: e.Dir, Now: e.Now}
	k.Sleep = func(ctx context.Context, d time.Duration) error {
		if moment == whileWatching && len(c.patches) == n {
			panic(killed{})
		}
		return e.Sleep(ctx, d)
	}
	k.Kubectl = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		patch := slices.Contains(args, "patch") && len(c.patches) == n-1
		if patch && moment == beforePatch {
			panic(killed{})
		}
		out, err := c.kubectl(ctx, stdin, args...)
		if patch && moment == withoutAnswer {
			panic(killed{})
		}
		return out, err
	}
	defer func() {
		if r := recover(); r != nil && r != (killed{}) {
			panic(r)
		}
	}()
	do(k)
	t.Errorf("patch %d was not interrupted %s", n, moment)
}

// onlyTx is the one deployment in the journal.
func onlyTx(t *testing.T, e *Engine) Tx {
	t.Helper()
	list, err := e.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("journal: %+v, %v", list, err)
	}
	return list[0]
}

func TestRecover(t *testing.T) {
	notNew := func(c *cluster) { c.ready = func(image string, _ int) bool { return image != "shop:2" } }
	always := func(c *cluster) { c.policy = "Always" }
	slowBack := func(c *cluster) {
		c.ready = func(image string, n int) bool { return len(c.patches) == 0 || image != "shop:2" && n > 3 }
	}
	pinned := "shop@" + digestOld
	for _, tc := range []struct {
		name    string
		change  func(*cluster)
		image   string
		patch   int
		moment  string
		journal string // state that the killed process left
		// meanwhile happens before scve starts again.
		meanwhile func(*cluster)
		state     string
		why       string // "" = not checked
		patches   string
		deleted   int
	}{
		// The image from before, nothing changed.
		{"not patched", func(*cluster) {}, "shop:2", 1, beforePatch, StateStarted, nil, StateRefused, ReasonInterrupt, "", 0},
		{"same tag, not patched", always, "", 1, beforePatch, StateStarted, nil, StateRefused, ReasonInterrupt, "", 0},

		// The new image and the template that scve wrote.
		{"starting", notNew, "shop:2", 1, whileWatching, StateStarted, nil, StateRolledBack, ReasonInterrupt, "shop:2 shop:1", 0},
		{"soaking", func(*cluster) {}, "shop:2", 1, whileWatching, StateChecking, nil, StateRolledBack, ReasonInterrupt, "shop:2 shop:1", 0},
		{"same tag, starting", func(c *cluster) {
			c.policy = "Always"
			c.ready = func(image string, _ int) bool { return c.digest[image] == digestOld }
		}, "", 1, whileWatching, StateStarted, nil, StateRolledBack, ReasonInterrupt, "shop:1 " + pinned, 0},
		{"same tag, soaking", always, "", 1, whileWatching, StateChecking, nil, StateRolledBack, ReasonInterrupt, "shop:1 " + pinned, 0},
		{"moving tag", func(c *cluster) { always(c); notNew(c) }, "shop:2", 1, whileWatching, StateStarted, nil, StateRolledBack, ReasonInterrupt, "shop:2 " + pinned, 0},

		// Kubernetes leaves the broken pod of a StatefulSet alone.
		{"stuck statefulset", func(c *cluster) {
			notNew(c)
			c.kind = "statefulset"
			c.waiting = map[string]string{"shop:2": "ImagePullBackOff"}
		}, "shop:2", 1, whileWatching, StateStarted, nil, StateRolledBack, ReasonInterrupt, "shop:2 shop:1", 1},

		// The way back was interrupted.
		{"back, not patched", slowBack, "shop:2", 2, beforePatch, StateRollingBack, nil, StateRolledBack, "", "shop:2 shop:1", 0},
		{"back, not written down", slowBack, "shop:2", 2, withoutAnswer, StateRollingBack, nil, StateRolledBack, "", "shop:2 shop:1", 0},
		{"back, watching", slowBack, "shop:2", 2, whileWatching, StateRollingBack, nil, StateRolledBack, "", "shop:2 shop:1", 0},
		{"back to a digest, not written down", func(c *cluster) { always(c); slowBack(c) }, "shop:2", 2, withoutAnswer, StateRollingBack, nil, StateRolledBack, "", "shop:2 " + pinned, 0},
		{"back to a digest, watching", func(c *cluster) { always(c); slowBack(c) }, "shop:2", 2, whileWatching, StateRollingBack, nil, StateRolledBack, "", "shop:2 " + pinned, 0},
		{"back, the old image fails too", func(c *cluster) {
			c.ready = func(string, int) bool { return len(c.patches) == 0 }
		}, "shop:2", 2, whileWatching, StateRollingBack, nil, StateRollbackFailed, "", "shop:2 shop:1", 0},

		// A template that the journal does not know: a person must look.
		{"not written down", func(*cluster) {}, "shop:2", 1, withoutAnswer, StateStarted, nil, StateRollbackFailed, ReasonChanged, "shop:2", 0},
		{"same tag, not written down", always, "", 1, withoutAnswer, StateStarted, nil, StateRollbackFailed, ReasonChanged, "shop:1", 0},
		{"another image meanwhile", notNew, "shop:2", 1, whileWatching, StateStarted, func(c *cluster) { c.image = "shop:3" }, StateRollbackFailed, ReasonChanged, "shop:2", 0},
		{"another template meanwhile", notNew, "shop:2", 1, whileWatching, StateStarted, func(c *cluster) { c.stamp = m{"x": "y"} }, StateRollbackFailed, ReasonChanged, "shop:2", 0},
		{"another image on the way back", slowBack, "shop:2", 2, whileWatching, StateRollingBack, func(c *cluster) { c.image = "shop:3" }, StateRollbackFailed, ReasonChanged, "shop:2 shop:1", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCluster(t)
			c.digest["shop:3"] = digestNew
			tc.change(c)
			r := ask(tc.image)
			r.Kind, r.Origin = c.kind, "deploy:1"
			e := setup(t, c)
			killAt(t, c, e, tc.patch, tc.moment, func(k *Engine) { k.Deploy(t.Context(), r) })
			if tx := onlyTx(t, e); tx.State != tc.journal {
				t.Fatalf("the process left %s, want %s", tx.State, tc.journal)
			}
			if tc.meanwhile != nil {
				tc.meanwhile(c)
			}
			got, err := e.Recover(t.Context())
			tx := onlyTx(t, e)
			if err != nil || tx.State != tc.state || tc.why != "" && tx.Reason != tc.why {
				t.Errorf("%s (%s %v), %v; want %s (%s)", tx.State, tx.Reason, tx.Params, err, tc.state, tc.why)
			}
			if patches := strings.Join(c.patches, " "); patches != tc.patches || c.deleted != tc.deleted {
				t.Errorf("patches %q, %d pods deleted; want %q, %d", patches, c.deleted, tc.patches, tc.deleted)
			}
			// The agent reports what it gets back.
			if !slices.ContainsFunc(got, func(x Tx) bool { return x.ID == tx.ID && x.State == tx.State && x.Request.Origin == "deploy:1" }) {
				t.Errorf("returned %+v", got)
			}
			again, err := e.Recover(t.Context())
			if err != nil || len(again) != 0 || onlyTx(t, e).State != tc.state || strings.Join(c.patches, " ") != tc.patches {
				t.Errorf("a second time: %+v, %v, patches %v", again, err, c.patches)
			}
		})
	}
}

// An undo writes into the journal of the deployment that it takes back.
func TestRecoverUndo(t *testing.T) {
	for _, moment := range []string{beforePatch, withoutAnswer, whileWatching} {
		t.Run(moment, func(t *testing.T) {
			c := newCluster(t)
			c.ready = func(_ string, n int) bool { return len(c.patches) < 2 || n > 3 }
			e := setup(t, c)
			tx, err := e.Deploy(t.Context(), ask("shop:2"))
			if err != nil || tx.State != StateDone {
				t.Fatalf("%+v, %v", tx, err)
			}
			killAt(t, c, e, 2, moment, func(k *Engine) { k.Undo(t.Context(), tx.ID) })
			if got := onlyTx(t, e); got.State != StateRollingBack {
				t.Fatalf("the process left %s", got.State)
			}
			got, err := e.Recover(t.Context())
			if err != nil || len(got) != 1 || got[0].ID != tx.ID || onlyTx(t, e).State != StateRolledBack || strings.Join(c.patches, " ") != "shop:2 shop:1" {
				t.Errorf("%+v, %v, patches %v", got, err, c.patches)
			}
		})
	}
}

// Without an answer nothing is known, so nothing is decided.
func TestRecoverWithoutCluster(t *testing.T) {
	c := newCluster(t)
	c.ready = func(image string, _ int) bool { return image != "shop:2" }
	e := setup(t, c)
	killAt(t, c, e, 1, whileWatching, func(k *Engine) { k.Deploy(t.Context(), ask("shop:2")) })
	file := e.file(onlyTx(t, e).ID)
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"The connection to the server 10.0.0.1:6443 was refused - did you specify the right host or port?",
		"Unable to connect to the server: dial tcp: lookup k8s.corp: no such host",
	} {
		e.Kubectl = func(context.Context, []byte, ...string) ([]byte, error) {
			return nil, problem(ReasonKubectl, text)
		}
		e.Recover(t.Context()) // the journal tells, not the error
		if after, err := os.ReadFile(file); err != nil || string(after) != string(before) {
			t.Fatalf("%s: the journal changed to %s, %v", text, after, err)
		}
	}
	e.Kubectl = c.kubectl
	if _, err := e.Recover(t.Context()); err != nil || onlyTx(t, e).State != StateRolledBack || c.image != "shop:1" {
		t.Errorf("reachable again: %+v, %v", onlyTx(t, e), err)
	}
}

// A workload that is gone never comes back: waiting for it would block every
// later deployment.
func TestRecoverMissingWorkload(t *testing.T) {
	c := newCluster(t)
	c.ready = func(image string, _ int) bool { return image != "shop:2" }
	e := setup(t, c)
	killAt(t, c, e, 1, whileWatching, func(k *Engine) { k.Deploy(t.Context(), ask("shop:2")) })
	e.Kubectl = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if !slices.Contains(args, "get") {
			t.Errorf("kubectl %q", args)
		}
		return nil, problem(ReasonKubectl, `Error from server (NotFound): deployments.apps "shop" not found`)
	}
	_, err := e.Recover(t.Context())
	if tx := onlyTx(t, e); err != nil || tx.State != StateRollbackFailed || tx.Reason != ReasonChanged {
		t.Errorf("%s %s, %v", tx.State, tx.Reason, err)
	}
}

func TestRecoverLeavesFinished(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	if got, err := e.Recover(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("without a journal: %+v, %v", got, err)
	}
	if tx, err := e.Deploy(t.Context(), ask("shop:2")); err != nil || tx.State != StateDone {
		t.Fatalf("%+v, %v", tx, err)
	}
	e.Kubectl = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		t.Errorf("kubectl %q", args)
		return nil, problem(ReasonKubectl, "not now")
	}
	if got, err := e.Recover(t.Context()); err != nil || len(got) != 0 || onlyTx(t, e).State != StateDone {
		t.Errorf("%+v, %v", got, err)
	}
}

// The cluster has the new image although kubectl reported a failure. That is
// not "refused", which says that nothing changed.
func TestAnswerOfPatchLost(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	e.Kubectl = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		first := len(c.patches) == 0
		out, err := c.kubectl(ctx, stdin, args...)
		if first && len(c.patches) == 1 {
			return nil, problem(ReasonKubectl, "unexpected EOF")
		}
		return out, err
	}
	tx, err := e.Deploy(t.Context(), ask("shop:2"))
	if err != nil {
		t.Fatal(err)
	}
	switch tx.State {
	case StateDone:
		if c.image != "shop:2" {
			t.Errorf("done with %s", c.image)
		}
	case StateRolledBack:
		if c.image != "shop:1" {
			t.Errorf("rolled back with %s", c.image)
		}
	case StateRollbackFailed:
	default:
		t.Errorf("%s (%s) with %s", tx.State, tx.Reason, c.image)
	}
}

func TestExpected(t *testing.T) {
	for _, tc := range []struct{ name, running, expected, image, state, why string }{
		{"as seen", "shop:1", "shop:1", "shop:2", StateDone, ""},
		{"another image now", "shop:3", "shop:1", "shop:2", StateRefused, ReasonExpected},
		{"the new image already", "shop:2", "shop:1", "shop:2", StateRefused, ReasonExpected},
		{"same tag, another image now", "shop:3", "shop:1", "", StateRefused, ReasonExpected},
		{"not checked", "shop:2", "", "shop:2", StateRefused, ReasonSame},
	} {
		c := newCluster(t)
		c.image, c.policy, c.digest["shop:3"] = tc.running, "Always", digestNew
		r := ask(tc.image)
		r.Expected = tc.expected
		tx, err := setup(t, c).Deploy(t.Context(), r)
		if err != nil || tx.State != tc.state || tx.Reason != tc.why || (len(c.patches) != 0) != (tc.state == StateDone) {
			t.Errorf("%s: %s (%s), patches %v, %v", tc.name, tx.State, tx.Reason, c.patches, err)
		}
	}
	if ReasonExpected != "deploy.reason.changed" {
		t.Errorf("reason %q", ReasonExpected)
	}
}

// The image changes after Plan has looked, up to the last look before the patch.
func TestExpectedUntilTheChange(t *testing.T) {
	for _, look := range []int{2, 3} {
		for _, tc := range [][2]string{{"shop:1", ReasonExpected}, {"", ReasonChanged}} {
			c := newCluster(t)
			c.digest["shop:3"] = digestNew
			changed := false
			c.onAsk = func(c *cluster) {
				if c.asks == look && len(c.patches) == 0 {
					c.image, changed = "shop:3", true
					c.version++
				}
			}
			r := ask("shop:2")
			r.Expected = tc[0]
			tx, err := setup(t, c).Deploy(t.Context(), r)
			if !changed {
				continue // the engine looks less often
			}
			if err != nil || tx.State != StateRefused || tx.Reason != tc[1] || len(c.patches) != 0 {
				t.Errorf("look %d, expected %q: %s (%s), patches %v, %v", look, tc[0], tx.State, tx.Reason, c.patches, err)
			}
		}
	}
}

func TestOriginIsInTheJournal(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	r := ask("shop:2")
	r.Origin, r.Expected = "deploy:7", "shop:1"
	if _, err := e.Deploy(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	if got := onlyTx(t, e).Request; got.Origin != "deploy:7" || got.Expected != "shop:1" {
		t.Errorf("journal: %+v", got)
	}
	// Journals of the command line stay as they were.
	b, err := json.Marshal(ask("shop:2"))
	if err != nil || strings.Contains(string(b), "origin") || strings.Contains(string(b), "expected") {
		t.Errorf("%s, %v", b, err)
	}
}

// listed is a healthy workload with two pods and a secret that must not leave.
func listed(kind, namespace, name string, change func(meta, spec, status m)) m {
	meta := m{"namespace": namespace, "name": name, "generation": 3, "resourceVersion": "9", "annotations": m{"note": "s3cret"}}
	box := m{"name": "app", "image": "corp/" + name + ":1", "imagePullPolicy": "IfNotPresent", "env": []any{m{"name": "PASSWORD", "value": "s3cret"}}}
	template := m{"spec": m{"containers": []any{box, m{"name": "log", "image": "log", "imagePullPolicy": "Always"}}}}
	spec := m{"replicas": 2, "selector": m{"matchLabels": m{"app": name}}, "template": template}
	status := m{"observedGeneration": 3, "replicas": 2, "updatedReplicas": 2, "availableReplicas": 2}
	if kind == "DaemonSet" {
		delete(spec, "replicas")
		status = m{"observedGeneration": 3, "desiredNumberScheduled": 2, "updatedNumberScheduled": 2, "numberAvailable": 2}
	}
	if change != nil {
		change(meta, spec, status)
	}
	return m{"kind": kind, "metadata": meta, "spec": spec, "status": status}
}

func TestWorkloads(t *testing.T) {
	items := []m{
		listed("StatefulSet", "shop", "db", nil),
		listed("Deployment", "shop", "web", nil),
		listed("Deployment", "shop", "argo", func(meta, _, _ m) { meta["annotations"] = m{"argocd.argoproj.io/tracking-id": "s3cret"} }),
		listed("Deployment", "shop", "owned", func(meta, _, _ m) {
			meta["ownerReferences"] = []any{m{"kind": "Shop", "name": "x", "controller": true}}
		}),
		listed("Deployment", "shop", "paused", func(_, spec, _ m) { spec["paused"] = true }),
		listed("Deployment", "shop", "empty", func(_, spec, status m) {
			spec["replicas"] = 0
			clear(status)
			status["observedGeneration"] = 3
		}),
		listed("Deployment", "shop", "sick", func(_, _, status m) { status["availableReplicas"] = 1 }),
		listed("DaemonSet", "shop", "hand", func(_, spec, _ m) { spec["updateStrategy"] = m{"type": "OnDelete"} }),
		listed("DaemonSet", "shop", "agent", nil),
		listed("Deployment", "prod", "web", nil),
	}
	e := &Engine{Kubectl: func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		line := strings.ReplaceAll(strings.Join(args, " "), "--context ", "--context=")
		get := slices.Index(args, "get")
		if get < 0 || !strings.Contains(line, "--context=dev") || !strings.Contains(line, "-A") && !strings.Contains(line, "--all-namespaces") {
			t.Fatalf("kubectl %q", args)
		}
		out := []m{}
		what := get + 1
		for strings.HasPrefix(args[what], "-") {
			what++
		}
		for name := range strings.SplitSeq(args[what], ",") {
			kind := kinds[strings.TrimSuffix(strings.ToLower(name), ".apps")]
			if kind == "" {
				t.Errorf("asked for %s", name)
			}
			for _, x := range items {
				if strings.ToLower(x["kind"].(string)) == kind {
					out = append(out, x)
				}
			}
		}
		return json.Marshal(m{"kind": "List", "items": out})
	}}
	list, err := e.Workloads(t.Context(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range list {
		got = append(got, strings.TrimSpace(fmt.Sprintf("%s/%s/%s %d/%d %s %s", w.Namespace, w.Kind, w.Name, w.Available, w.Wanted, w.Refusal, strings.Join(w.Params, ","))))
		want := []WorkloadContainer{{Name: "app", Image: "corp/" + w.Name + ":1"}, {Name: "log", Image: "log", Always: true}}
		if !slices.Equal(w.Containers, want) {
			t.Errorf("%s: containers %+v", w.Name, w.Containers)
		}
	}
	want := []string{
		"prod/deployment/web 2/2",
		"shop/daemonset/agent 2/2",
		"shop/daemonset/hand 2/2 " + ReasonOnDelete,
		"shop/deployment/argo 2/2 " + ReasonGitOps + " Argo CD",
		"shop/deployment/empty 0/0 " + ReasonEmpty,
		"shop/deployment/owned 2/2 " + ReasonOwned + " Shop/x",
		"shop/deployment/paused 2/2 " + ReasonPaused,
		"shop/deployment/sick 1/2 " + ReasonUnhealthy,
		"shop/deployment/web 2/2",
		"shop/statefulset/db 2/2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	b, err := json.Marshal(list)
	if err != nil || strings.Contains(string(b), "s3cret") {
		t.Errorf("a secret leaves the host: %s, %v", b, err)
	}
	for _, field := range []string{`"namespace":"prod"`, `"kind":"deployment"`, `"name":"web"`, `"wanted":2`, `"available":2`, `"containers":[{"name":"app","image":"corp/web:1","always":false}`, `"refusal":"kube.reason.gitops"`, `"params":["Argo CD"]`} {
		if !strings.Contains(string(b), field) {
			t.Errorf("%s misses %s", b, field)
		}
	}

	e.Kubectl = func(context.Context, []byte, ...string) ([]byte, error) {
		return nil, problem(ReasonKubectl, "connection refused")
	}
	if list, err := e.Workloads(t.Context(), "dev"); err == nil {
		t.Errorf("no cluster: %+v", list)
	}
}

func TestImageNames(t *testing.T) {
	for _, tc := range [][3]string{
		{"nginx", "docker.io/library/nginx:latest", "docker.io/library/nginx"},
		{"nginx:1", "docker.io/library/nginx:1", "docker.io/library/nginx"},
		{"docker.io/library/nginx:1", "docker.io/library/nginx:1", "docker.io/library/nginx"},
		{"nginx:5000", "docker.io/library/nginx:5000", "docker.io/library/nginx"},
		{"web.v2:1", "docker.io/library/web.v2:1", "docker.io/library/web.v2"},
		{"localhost/app", "localhost/app:latest", "localhost/app"},
		{"reg:5000/app", "reg:5000/app:latest", "reg:5000/app"},
		{"reg:5000/a/b:v1", "reg:5000/a/b:v1", "reg:5000/a/b"},
		{"registry.corp/web:1.4.1", "registry.corp/web:1.4.1", "registry.corp/web"},
		{"grafana/grafana:10", "docker.io/grafana/grafana:10", "docker.io/grafana/grafana"},
		{"corp/nginx:1.1", "docker.io/corp/nginx:1.1", "docker.io/corp/nginx"},
		{"nginx@" + digestOld, "docker.io/library/nginx@" + digestOld, "docker.io/library/nginx"},
	} {
		in, name := tc[0], NormalizeImage(tc[0])
		if name != tc[1] || NormalizeImage(name) != name {
			t.Errorf("%s: %s, then %s; want %s", in, name, NormalizeImage(name), tc[1])
		}
		if repo := Repository(in); repo != tc[2] {
			t.Errorf("%s: repository %s, want %s", in, repo, tc[2])
		}
		if !ValidImage(in) {
			t.Errorf("%s is refused", in)
		}
	}
	for _, bad := range []string{"", " ", "a b", "shop:2 --all", "--all", "nginx:", "nginx@sha256:12", "nginx\n", "/nginx"} {
		if ValidImage(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}
