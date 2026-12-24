package kube

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	digestOld = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestNew = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type m = map[string]any

// cluster answers like kubectl for one workload with one pod.
type cluster struct {
	t       *testing.T
	kind    string
	image   string
	policy  string
	labels  m
	notes   m // annotations
	spec    m // more fields of spec
	owner   []any
	uid     int
	version int
	asks    int // questions since the last change
	// ready answers whether the pod of an image is ready after n questions.
	ready    func(image string, n int) bool
	waiting  map[string]string // image -> reason
	restarts map[string]int
	digest   map[string]string
	stamp    any // annotations of the pod template
	patches  []string
	onAsk    func(*cluster)
	fail     int // questions that fail
	stuck    string
	deleted  int
}

func newCluster(t *testing.T) *cluster {
	return &cluster{t: t, kind: "deployment", image: "shop:1", policy: "IfNotPresent", version: 1,
		digest: map[string]string{"shop:1": digestOld, "shop:2": digestNew, "shop@" + digestOld: digestOld}}
}

func (c *cluster) isReady() bool {
	return c.stuck == "" && (c.ready == nil || c.ready(c.image, c.asks))
}

func (c *cluster) podID() string {
	if c.stuck != "" {
		return c.stuck
	}
	return fmt.Sprint(c.uid)
}

func (c *cluster) object() m {
	n := 0
	if c.isReady() {
		n = 1
	}
	spec := m{"replicas": 1, "selector": m{"matchLabels": m{"app": "shop"}, "matchExpressions": []any{m{"key": "tier", "operator": "In", "values": []string{"a", "b"}}}},
		"template": m{"metadata": m{"annotations": c.stamp}, "spec": m{"containers": []any{
			m{"name": "app", "image": c.image, "imagePullPolicy": c.policy, "readinessProbe": m{}}, m{"name": "log", "image": "log:1"}}}}}
	for k, v := range c.spec {
		spec[k] = v
	}
	return m{"metadata": m{"name": "shop", "namespace": "prod", "generation": c.version, "resourceVersion": fmt.Sprint(c.version), "labels": c.labels, "annotations": c.notes, "ownerReferences": c.owner},
		"spec": spec,
		"status": m{"observedGeneration": c.version, "replicas": 1, "updatedReplicas": 1, "availableReplicas": n,
			"desiredNumberScheduled": 1, "updatedNumberScheduled": 1, "numberAvailable": n}}
}

func (c *cluster) kubectl(_ context.Context, _ []byte, args ...string) ([]byte, error) {
	if args[0] != "--context=dev" {
		c.t.Errorf("wrong cluster: %q", args)
	}
	i := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "--") })
	if c.fail > 0 && len(c.patches) > 0 {
		c.fail--
		return nil, problem(ReasonKubectl, "connection refused")
	}
	var out any
	switch args[i] + " " + args[i+1] {
	case "get " + c.kind:
		c.asks++
		if c.onAsk != nil {
			c.onAsk(c)
		}
		out = c.object()
	case "get pods":
		if args[i+3] != "app=shop,tier in (a,b)" {
			c.t.Errorf("selector %q", args[i+3])
		}
		s := m{"name": "app", "imageID": "docker.io/library/shop@" + c.digest[c.image], "restartCount": c.restarts[c.image], "ready": c.isReady()}
		if c.digest[c.image] == "" {
			s["imageID"] = digestOld // loaded by hand, without a registry
		}
		if w := c.waiting[c.image]; w != "" {
			s["state"] = m{"waiting": m{"reason": w}}
		}
		out = m{"items": []any{m{"metadata": m{"name": "shop-0", "uid": c.podID()}, "status": m{"containerStatuses": []any{s}}},
			m{"metadata": m{"name": "old", "uid": "x", "deletionTimestamp": "now"}, "status": m{"containerStatuses": []any{m{"name": "app", "imageID": "y@sha256:0"}}}}}}
	case "patch " + c.kind:
		var p struct {
			Metadata struct{ ResourceVersion string }
			Spec     struct {
				Template struct {
					Metadata struct{ Annotations map[string]string }
					Spec     struct {
						Containers []struct{ Name, Image string }
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(args[slices.Index(args, "-p")+1]), &p); err != nil {
			c.t.Fatal(err)
		}
		if p.Metadata.ResourceVersion != fmt.Sprint(c.version) || len(p.Spec.Template.Spec.Containers) != 1 || p.Spec.Template.Spec.Containers[0].Name != "app" {
			c.t.Errorf("patch %+v", p)
		}
		if c.kind == "statefulset" && c.stuck == "" && !c.isReady() && len(c.patches) > 0 {
			c.stuck = fmt.Sprint(c.uid) // the broken pod stays
		}
		c.image = p.Spec.Template.Spec.Containers[0].Image
		if a := p.Spec.Template.Metadata.Annotations; a != nil {
			c.stamp = a
			c.digest[c.image] = digestNew // the tag moved
		}
		c.version++
		c.uid++
		c.asks = 0
		c.patches = append(c.patches, c.image)
		out = c.object()
	case "delete pod":
		if args[i+2] != "shop-0" || c.stuck == "" {
			c.t.Errorf("deleted %q", args)
		}
		c.stuck = ""
		c.deleted++
		out = m{}
	default:
		c.t.Fatalf("kubectl %q", args)
	}
	return json.Marshal(out)
}

func setup(t *testing.T, c *cluster) *Engine {
	now := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	return &Engine{Kubectl: c.kubectl, Dir: t.TempDir(), Now: func() time.Time { return now },
		Sleep: func(ctx context.Context, d time.Duration) error { now = now.Add(d); return ctx.Err() }}
}

func ask(image string) Request {
	return Request{Context: "dev", Kind: "deployment", Name: "shop", Container: "app", Image: image, Timeout: 5 * time.Minute, Soak: time.Minute}
}

func TestDeployAndUndo(t *testing.T) {
	c := newCluster(t)
	c.ready = func(_ string, n int) bool { return n > 3 || len(c.patches) == 0 }
	e := setup(t, c)
	tx, err := e.Deploy(t.Context(), ask("shop:2"))
	if err != nil || tx.State != StateDone || c.image != "shop:2" || tx.Before != "shop:1" || tx.Restore != "shop@"+digestOld || tx.Request.Namespace != "prod" {
		t.Fatalf("%+v, %v", tx, err)
	}
	if list, err := e.List(); err != nil || len(list) != 1 || list[0].State != StateDone {
		t.Errorf("journal: %+v, %v", list, err)
	}
	tx, err = e.Undo(t.Context(), tx.ID)
	if err != nil || tx.State != StateRolledBack || c.image != "shop:1" {
		t.Errorf("undo: %+v, %v", tx, err)
	}
	if _, err := e.Undo(t.Context(), tx.ID); err == nil {
		t.Error("undone twice")
	}
	if _, err := e.Undo(t.Context(), "../../x"); err == nil {
		t.Error("a path was accepted as an ID")
	}
}

func TestRollBack(t *testing.T) {
	onlyOld := func(image string, _ int) bool { return !strings.HasSuffix(image, ":2") }
	for name, c := range map[string]struct {
		change func(*cluster)
		image  string
		state  string
		why    string
		images string
	}{
		"never ready":      {func(c *cluster) { c.ready = onlyOld }, "shop:2", StateRolledBack, ReasonRollout, "shop:2 shop:1"},
		"cannot be pulled": {func(c *cluster) { c.ready = onlyOld; c.waiting = map[string]string{"shop:2": "ImagePullBackOff"} }, "shop:2", StateRolledBack, ReasonRollout, "shop:2 shop:1"},
		"keeps crashing":   {func(c *cluster) { c.restarts = map[string]int{"shop:2": 2} }, "shop:2", StateRolledBack, ReasonRestarts, "shop:2 shop:1"},
		"ready, then not": {func(c *cluster) {
			c.ready = func(image string, n int) bool { return image == "shop:1" || n < 5 }
		}, "shop:2", StateRolledBack, ReasonNotReady, "shop:2 shop:1"},
		"not ready for a moment": {func(c *cluster) {
			c.ready = func(image string, n int) bool { return image == "shop:1" || n != 6 }
		}, "shop:2", StateDone, "", "shop:2"},
		"same tag again": {func(c *cluster) { c.policy = "Always" }, "", StateDone, "", "shop:1"},
		"same tag, bad": {func(c *cluster) {
			c.policy = "Always"
			c.ready = func(image string, _ int) bool { return c.digest[image] == digestOld }
		}, "", StateRolledBack, ReasonRollout, "shop:1 shop@" + digestOld},
		"moving tag, bad new one": {func(c *cluster) { c.policy = "Always"; c.ready = onlyOld }, "shop:2", StateRolledBack, ReasonRollout, "shop:2 shop@" + digestOld},
		"old image fails too": {func(c *cluster) {
			c.ready = func(string, int) bool { return len(c.patches) == 0 }
		}, "shop:2", StateRollbackFailed, ReasonRollout, "shop:2 shop:1"},
		"someone else deploys": {func(c *cluster) {
			c.onAsk = func(c *cluster) {
				if len(c.patches) == 1 && c.asks == 3 {
					c.image = "shop:3"
				}
			}
		}, "shop:2", StateRollbackFailed, ReasonChanged, "shop:2"},
		"autoscaler works": {func(c *cluster) {
			c.onAsk = func(c *cluster) {
				if len(c.patches) == 1 && c.asks == 3 {
					c.version += 5
				}
			}
		}, "shop:2", StateDone, "", "shop:2"},
		"network gone for a moment": {func(c *cluster) { c.fail = 3 }, "shop:2", StateDone, "", "shop:2"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCluster(t)
			c.change(f)
			tx, err := setup(t, f).Deploy(t.Context(), ask(c.image))
			if err != nil || tx.State != c.state || tx.Reason != c.why || strings.Join(f.patches, " ") != c.images {
				t.Errorf("%s (%s %v) %v, %v", tx.State, tx.Reason, tx.Params, f.patches, err)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*cluster, *Request)
		why    string
	}{
		"Argo CD":  {func(c *cluster, _ *Request) { c.notes = m{"argocd.argoproj.io/tracking-id": "x"} }, ReasonGitOps},
		"Flux":     {func(c *cluster, _ *Request) { c.labels = m{"kustomize.toolkit.fluxcd.io/name": "x"} }, ReasonGitOps},
		"operator": {func(c *cluster, _ *Request) { c.owner = []any{m{"kind": "Shop", "name": "x", "controller": true}} }, ReasonOwned},
		"paused":   {func(c *cluster, _ *Request) { c.spec = m{"paused": true} }, ReasonPaused},
		"no pods":  {func(c *cluster, _ *Request) { c.spec = m{"replicas": 0} }, ReasonEmpty},
		"by hand": {func(c *cluster, r *Request) {
			c.kind, r.Kind = "daemonset", "daemonset"
			c.spec = m{"updateStrategy": m{"type": "OnDelete"}}
		}, ReasonOnDelete},
		"partition": {func(c *cluster, r *Request) {
			c.kind, r.Kind = "statefulset", "statefulset"
			c.spec = m{"updateStrategy": m{"rollingUpdate": m{"partition": 2}}}
		}, ReasonOnDelete},
		"not healthy":       {func(c *cluster, _ *Request) { c.ready = func(string, int) bool { return false } }, ReasonUnhealthy},
		"no such container": {func(_ *cluster, r *Request) { r.Container = "x" }, ReasonContainer},
		"which container":   {func(_ *cluster, r *Request) { r.Container = "" }, ReasonContainer},
		"the same image":    {func(_ *cluster, r *Request) { r.Image = "shop:1" }, ReasonSame},
		"nodes keep a tag":  {func(_ *cluster, r *Request) { r.Image = "" }, ReasonPull},
		"no digest":         {func(c *cluster, _ *Request) { c.digest = map[string]string{} }, ReasonDigest},
		"bad image":         {func(_ *cluster, r *Request) { r.Image = "shop:2 --all" }, ReasonImage},
		"option as image":   {func(_ *cluster, r *Request) { r.Image = "--all" }, ReasonImage},
		"option as name":    {func(_ *cluster, r *Request) { r.Name = "--all" }, ReasonWorkload},
		"another kind":      {func(_ *cluster, r *Request) { r.Kind = "pod" }, ReasonWorkload},
	} {
		t.Run(name, func(t *testing.T) {
			f, r := newCluster(t), ask("shop:2")
			c.change(f, &r)
			tx, err := setup(t, f).Deploy(t.Context(), r)
			if err != nil || tx.State != StateRefused || tx.Reason != c.why || len(f.patches) != 0 {
				t.Errorf("%s %s %v, %v", tx.State, tx.Reason, f.patches, err)
			}
		})
	}
}

// Kubernetes never replaces a broken pod of a StatefulSet by itself.
func TestStuckStatefulSet(t *testing.T) {
	c := newCluster(t)
	c.kind = "statefulset"
	c.ready = func(image string, _ int) bool { return image == "shop:1" }
	r := ask("shop:2")
	r.Kind = "statefulset"
	tx, err := setup(t, c).Deploy(t.Context(), r)
	if err != nil || tx.State != StateRolledBack || c.deleted != 1 || c.image != "shop:1" {
		t.Errorf("%s %s, %d deleted, %s, %v", tx.State, tx.Reason, c.deleted, c.image, err)
	}
}

// After a way back that failed, the working image must be able to return.
func TestRepair(t *testing.T) {
	broken := func(kind string) (*cluster, Request) {
		c, r := newCluster(t), ask("shop:2")
		c.kind, r.Kind = kind, kind
		c.ready = func(image string, _ int) bool { return image == "shop:2" }
		if kind == "statefulset" {
			c.stuck = "broken"
		}
		return c, r
	}
	for _, kind := range []string{"deployment", "statefulset", "daemonset"} {
		c, r := broken(kind)
		if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.State != StateRefused || tx.Reason != ReasonUnhealthy || len(c.patches) != 0 {
			t.Errorf("%s without repair: %s %s, %v", kind, tx.State, tx.Reason, err)
		}
		r.Repair = true
		r.Expected = "shop:1"
		tx, err := setup(t, c).Deploy(t.Context(), r)
		if err != nil || tx.State != StateDone || c.image != "shop:2" || !slices.Contains(tx.Notes, NoteRepair) {
			t.Errorf("%s: %s %s, %v", kind, tx.State, tx.Reason, err)
		}
		if want := map[string]int{"statefulset": 1}[kind]; c.deleted != want {
			t.Errorf("%s: %d pods deleted, want %d", kind, c.deleted, want)
		}
	}
	// Pods that never pulled an image have no digest.
	c, r := broken("deployment")
	c.digest, r.Repair = map[string]string{}, true
	if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.State != StateDone || tx.Restore != "shop:1" {
		t.Errorf("no digest: %s %s %s, %v", tx.State, tx.Reason, tx.Restore, err)
	}
	// The new image is broken too: the previous one returns, and nobody
	// is told that it works.
	c, r = broken("statefulset")
	c.ready, r.Repair = func(string, int) bool { return false }, true
	if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.State != StateRollbackFailed || c.image != "shop:1" {
		t.Errorf("no repair: %s %s %s, %v", tx.State, tx.Reason, c.image, err)
	}
	// Every other refusal stays.
	c, r = broken("deployment")
	c.notes, r.Repair = m{"argocd.argoproj.io/tracking-id": "x"}, true
	if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.Reason != ReasonGitOps || len(c.patches) != 0 {
		t.Errorf("Argo CD: %s %s, %v", tx.State, tx.Reason, err)
	}
	// A healthy workload is not treated as a broken one.
	c, r = newCluster(t), ask("shop:2")
	r.Repair = true
	if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.State != StateDone || slices.Contains(tx.Notes, NoteRepair) {
		t.Errorf("healthy: %s %v, %v", tx.State, tx.Notes, err)
	}
}

// When every pod breaks, people wait for the way back.
func TestShortOutage(t *testing.T) {
	c := newCluster(t)
	c.ready = func(image string, n int) bool { return image == "shop:1" || n < 5 }
	r := ask("shop:2")
	r.Soak = 10 * time.Minute
	tx, err := setup(t, c).Deploy(t.Context(), r)
	if err != nil || tx.State != StateRolledBack || tx.Reason != ReasonNotReady {
		t.Fatalf("%s %s, %v", tx.State, tx.Reason, err)
	}
	at := map[string]time.Time{}
	for _, ev := range tx.Events {
		at[ev.State] = ev.Time
	}
	if d := at[StateRollingBack].Sub(at[StateChecking]); d > 30*time.Second {
		t.Errorf("put back %s after the last healthy moment", d)
	}
	// A pod that moves to another node is a new one, which gets its time.
	c = newCluster(t)
	c.onAsk = func(c *cluster) {
		if len(c.patches) == 1 && c.asks == 5 {
			c.uid++
		}
	}
	c.ready = func(image string, n int) bool { return image == "shop:1" || n < 5 || n > 12 }
	if tx, err := setup(t, c).Deploy(t.Context(), r); err != nil || tx.State != StateDone {
		t.Errorf("moved: %s %s, %v", tx.State, tx.Reason, err)
	}
}

// Ctrl+C while the new image starts must not leave it half done.
func TestInterrupted(t *testing.T) {
	c := newCluster(t)
	ctx, cancel := context.WithCancel(t.Context())
	c.ready = func(image string, n int) bool {
		if image == "shop:2" && n == 3 {
			cancel()
		}
		return image == "shop:1"
	}
	tx, err := setup(t, c).Deploy(ctx, ask("shop:2"))
	if err != nil || tx.State != StateRolledBack || tx.Reason != ReasonInterrupt || c.image != "shop:1" {
		t.Errorf("%s %s %s, %v", tx.State, tx.Reason, c.image, err)
	}
}

func TestNotes(t *testing.T) {
	c := newCluster(t)
	c.kind, c.labels = "statefulset", m{"app.kubernetes.io/managed-by": "Helm"}
	r := ask("shop:2")
	r.Kind = "statefulset"
	tx, err := setup(t, c).Plan(t.Context(), r)
	if err != nil || !slices.Equal(tx.Notes, []string{NoteHelm, NoteOneReplica}) || len(c.patches) != 0 {
		t.Errorf("%v %v %v", tx.Notes, c.patches, err)
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"deploy/shop": "deployment shop", "sts/db-0.x": "statefulset db-0.x", "DS/a": "daemonset a", "pod/a": "", "deploy": "", "deploy/": "", "deploy/A b": ""} {
		kind, name, ok := ParseWorkload(in)
		if got := strings.TrimSpace(kind + " " + name); ok != (want != "") || ok && got != want {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
	for in, want := range map[string]string{"nginx": "nginx", "nginx:1": "nginx", "reg:5000/a/b": "reg:5000/a/b", "reg:5000/a/b:v1": "reg:5000/a/b", "a/b:1@" + digestOld: "a/b"} {
		if got := repository(in); got != want || !imageName.MatchString(in) {
			t.Errorf("%s: %s", in, got)
		}
	}
	var p *Problem
	if !errors.As(problem("x"), &p) {
		t.Error("problem")
	}
}
