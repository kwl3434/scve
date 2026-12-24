// Package kube deploys a newer image to one Kubernetes workload and puts the
// previous image back when the workload does not stay healthy.
//
// It works through kubectl, so clusters, sign-ins and rights are those of the
// person who runs it. Before anything changes, the previous image is written
// to a journal with its digest: a tag can point to another image later.
package kube

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// States of a deployment. The final ones are those of internal/patch.
const (
	StateStarted        = "installing"
	StateChecking       = "checking"
	StateRollingBack    = "rolling-back"
	StateDone           = "done"
	StateRefused        = "refused"
	StateRolledBack     = "rolled-back"
	StateRollbackFailed = "rollback-failed"
)

// Reasons are message keys.
const (
	ReasonKubectl    = "kube.reason.kubectl"
	ReasonForbidden  = "kube.reason.forbidden"
	ReasonLogin      = "kube.reason.login"
	ReasonWorkload   = "kube.reason.workload"
	ReasonContainer  = "kube.reason.container"
	ReasonImage      = "kube.reason.image"
	ReasonSame       = "kube.reason.same"
	ReasonGitOps     = "kube.reason.gitops"
	ReasonOwned      = "kube.reason.owned"
	ReasonPaused     = "kube.reason.paused"
	ReasonOnDelete   = "kube.reason.on-delete"
	ReasonUnhealthy  = "kube.reason.unhealthy"
	ReasonEmpty      = "kube.reason.empty"
	ReasonPull       = "kube.reason.pull-policy"
	ReasonDigest     = "kube.reason.digest"
	ReasonRollout    = "kube.reason.rollout"
	ReasonRestarts   = "kube.reason.restarts"
	ReasonNotReady   = "kube.reason.not-ready"
	ReasonChanged    = "kube.reason.changed"
	ReasonExpected   = "deploy.reason.changed"
	ReasonInterrupt  = "kube.reason.interrupted"
	NoteHelm         = "kube.note.helm"
	NoteNoReadiness  = "kube.note.no-readiness"
	NotePinned       = "kube.note.pinned"
	NoteOneReplica   = "kube.note.one-replica"
	NoteRepair       = "kube.note.repair"
	fieldManagerName = "scve"
)

// Problem is a refusal or failure with a message key.
type Problem struct {
	Key    string
	Params []string
}

func (p *Problem) Error() string { return p.Key + " " + strings.Join(p.Params, " ") }

func problem(key string, params ...string) error { return &Problem{key, params} }

// Kubectl runs kubectl. A test replaces it.
type Kubectl func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)

// Run is the kubectl of PATH.
func Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	// A credential helper may keep the output pipes open after kubectl
	// has been killed on the agent's deadline.
	if _, ok := ctx.Deadline(); ok {
		cmd.WaitDelay = time.Second
	}
	cmd.Stdin = bytes.NewReader(stdin)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		text := strings.Join(strings.Fields(stderr.String()), " ")
		if text == "" {
			text = err.Error()
		}
		return nil, problem(ReasonKubectl, text)
	}
	return out.Bytes(), nil
}

// Request names one container of one workload and its new image.
type Request struct {
	Context   string        `json:"context,omitempty"`
	Namespace string        `json:"namespace"`
	Kind      string        `json:"kind"` // deployment, statefulset, daemonset
	Name      string        `json:"name"`
	Container string        `json:"container"`
	Image     string        `json:"image"` // "" = the same tag again
	Expected  string        `json:"expected,omitempty"`
	Origin    string        `json:"origin,omitempty"`
	Timeout   time.Duration `json:"timeout"`
	Soak      time.Duration `json:"soak"`
	// Repair accepts a workload that is not healthy now. Then there may be
	// no healthy state to go back to.
	Repair bool `json:"repair,omitempty"`
}

type Event struct {
	Time   time.Time `json:"time"`
	State  string    `json:"state"`
	Key    string    `json:"key,omitempty"`
	Params []string  `json:"params,omitempty"`
}

// Tx is the journal of one deployment.
type Tx struct {
	Schema       int             `json:"schema"`
	ID           string          `json:"id"`
	State        string          `json:"state"`
	Request      Request         `json:"request"`
	Before       string          `json:"before"`  // image in the workload
	Restore      string          `json:"restore"` // the same image by digest
	After        string          `json:"after"`
	Always       bool            `json:"always"`            // the nodes ask for the tag every time
	Template     string          `json:"template"`          // hash of the pod template after the change
	Patched      bool            `json:"patched,omitempty"` // distinguishes a restart from an unstarted patch
	PreviousPods map[string]bool `json:"previous_pods,omitempty"`
	BackTemplate string          `json:"back_template,omitempty"`
	UndoOrigin   string          `json:"undo_origin,omitempty"`
	Gateway      string          `json:"gateway,omitempty"`
	Manager      string          `json:"manager,omitempty"`
	Notes        []string        `json:"notes,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Params       []string        `json:"params,omitempty"`
	Events       []Event         `json:"events"`
	Started      time.Time       `json:"started"`
}

type Engine struct {
	Kubectl Kubectl
	Dir     string
	Now     func() time.Time
	Sleep   func(context.Context, time.Duration) error
	Log     func(Event) // progress for people; may be nil
	Gateway string      // binds agent journals to the local cluster setting
	Manager string      // destination for results, even after re-enrollment
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) sleep(ctx context.Context, d time.Duration) error {
	if e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

type container struct {
	Name            string          `json:"name"`
	Image           string          `json:"image"`
	ImagePullPolicy string          `json:"imagePullPolicy"`
	ReadinessProbe  json.RawMessage `json:"readinessProbe"`
}

type workload struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Generation      int64             `json:"generation"`
		ResourceVersion string            `json:"resourceVersion"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind, Name string
			Controller bool
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Replicas       *int64 `json:"replicas"`
		Paused         bool   `json:"paused"`
		UpdateStrategy struct {
			Type          string `json:"type"`
			RollingUpdate struct {
				Partition int64 `json:"partition"`
			} `json:"rollingUpdate"`
		} `json:"updateStrategy"`
		Selector struct {
			MatchLabels      map[string]string `json:"matchLabels"`
			MatchExpressions []struct {
				Key, Operator string
				Values        []string
			} `json:"matchExpressions"`
		} `json:"selector"`
		Template json.RawMessage `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration     int64 `json:"observedGeneration"`
		Replicas               int64 `json:"replicas"`
		UpdatedReplicas        int64 `json:"updatedReplicas"`
		ReadyReplicas          int64 `json:"readyReplicas"`
		AvailableReplicas      int64 `json:"availableReplicas"`
		DesiredNumberScheduled int64 `json:"desiredNumberScheduled"`
		UpdatedNumberScheduled int64 `json:"updatedNumberScheduled"`
		NumberAvailable        int64 `json:"numberAvailable"`
		Conditions             []struct{ Type, Status, Reason, Message string }
	} `json:"status"`

	containers []container
	// template tells whether someone changed the pods. The generation of the
	// workload also changes when an autoscaler sets the number of pods.
	template string
}

type podStatus struct {
	Name         string `json:"name"`
	ImageID      string `json:"imageID"`
	Ready        bool   `json:"ready"`
	RestartCount int64  `json:"restartCount"`
	State        struct {
		Waiting *struct{ Reason string }
	} `json:"state"`
}

type pod struct {
	Metadata struct {
		Name, UID         string
		DeletionTimestamp string
	}
	Spec   struct{ Containers []container }
	Status struct {
		Phase             string
		ContainerStatuses []podStatus
	}
}

type pods struct{ Items []pod }

func (p pod) ready() bool {
	return len(p.Status.ContainerStatuses) > 0 && !slices.ContainsFunc(p.Status.ContainerStatuses, func(s podStatus) bool { return !s.Ready })
}

func (p pod) runs(name, image string) bool {
	return slices.ContainsFunc(p.Spec.Containers, func(c container) bool { return c.Name == name && c.Image == image })
}

func (w *workload) wanted(kind string) int64 {
	if kind == "daemonset" {
		return w.Status.DesiredNumberScheduled
	}
	if w.Spec.Replicas == nil {
		return 1
	}
	return *w.Spec.Replicas
}

func (w *workload) available(kind string) int64 {
	if kind == "daemonset" {
		return w.Status.NumberAvailable
	}
	return w.Status.AvailableReplicas
}

// settled reports whether every wanted pod runs the current template and is
// available, and no pod of an earlier one is left.
func (w *workload) settled(kind string) bool {
	if w.Status.ObservedGeneration < w.Metadata.Generation {
		return false
	}
	n := w.wanted(kind)
	switch kind {
	case "daemonset":
		return w.Status.UpdatedNumberScheduled == n && w.Status.NumberAvailable == n
	case "statefulset":
		return w.Status.UpdatedReplicas == n && w.Status.AvailableReplicas == n && w.Status.Replicas == n
	}
	return w.Status.UpdatedReplicas == n && w.Status.AvailableReplicas == n && w.Status.Replicas == n
}

func (w *workload) container(name string) *container {
	for i := range w.containers {
		if c := &w.containers[i]; c.Name == name {
			return c
		}
	}
	return nil
}

func (r Request) args(more ...string) []string {
	var out []string
	if r.Context != "" {
		out = append(out, "--context="+r.Context)
	}
	if r.Namespace != "" {
		out = append(out, "--namespace="+r.Namespace)
	}
	return append(out, more...)
}

var (
	objectName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	// NAME[:TAG][@DIGEST] with an optional registry.
	imageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$`)
	kinds     = map[string]string{"deploy": "deployment", "deployment": "deployment", "deployments": "deployment",
		"sts": "statefulset", "statefulset": "statefulset", "statefulsets": "statefulset", "ds": "daemonset", "daemonset": "daemonset", "daemonsets": "daemonset"}
)

// ParseWorkload reads KIND/NAME with the short names of kubectl.
func ParseWorkload(s string) (kind, name string, ok bool) {
	k, name, found := strings.Cut(s, "/")
	kind = kinds[strings.ToLower(k)]
	return kind, name, found && kind != "" && objectName.MatchString(name)
}

func (e *Engine) get(ctx context.Context, r Request) (*workload, error) {
	b, err := e.Kubectl(ctx, nil, r.args("get", r.Kind, r.Name, "-o", "json")...)
	if err != nil {
		return nil, err
	}
	return parse(b, r.Name)
}

func parse(b []byte, name string) (*workload, error) {
	var w workload
	var t struct {
		Spec struct{ Containers []container }
	}
	var flat bytes.Buffer
	if json.Unmarshal(b, &w) != nil || w.Metadata.Name != name || json.Unmarshal(w.Spec.Template, &t) != nil || json.Compact(&flat, w.Spec.Template) != nil {
		return nil, problem(ReasonKubectl, "unreadable answer")
	}
	sum := sha256.Sum256(flat.Bytes())
	w.containers, w.template = t.Spec.Containers, hex.EncodeToString(sum[:])
	return &w, nil
}

func (e *Engine) pods(ctx context.Context, r Request, w *workload) (pods, error) {
	var sel []string
	for k, v := range w.Spec.Selector.MatchLabels {
		sel = append(sel, k+"="+v)
	}
	for _, x := range w.Spec.Selector.MatchExpressions {
		switch x.Operator {
		case "In", "NotIn":
			sel = append(sel, x.Key+" "+strings.ToLower(x.Operator)+" ("+strings.Join(x.Values, ",")+")")
		case "Exists":
			sel = append(sel, x.Key)
		case "DoesNotExist":
			sel = append(sel, "!"+x.Key)
		}
	}
	slices.Sort(sel)
	var p pods
	b, err := e.Kubectl(ctx, nil, r.args("get", "pods", "-l", strings.Join(sel, ","), "-o", "json")...)
	if err == nil && json.Unmarshal(b, &p) != nil {
		err = problem(ReasonKubectl, "unreadable answer")
	}
	return p, err
}

// gitOps names the tool that would undo a change made in the cluster.
func gitOps(w *workload) string {
	for _, m := range []map[string]string{w.Metadata.Labels, w.Metadata.Annotations} {
		for k := range m {
			switch {
			case strings.HasPrefix(k, "argocd.argoproj.io/"):
				return "Argo CD"
			case strings.HasPrefix(k, "kustomize.toolkit.fluxcd.io/"), strings.HasPrefix(k, "helm.toolkit.fluxcd.io/"):
				return "Flux"
			case strings.HasPrefix(k, "fleet.cattle.io/"):
				return "Rancher Fleet"
			}
		}
	}
	return ""
}

// repository cuts tag and digest.
func repository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		image = image[:i]
	}
	return image
}

// digestOf finds the digest that the pods of a container run now. All pods
// must agree, or the previous state could not be named.
func digestOf(p pods, name, image string) string {
	digest := ""
	for _, pod := range p.Items {
		if pod.Metadata.DeletionTimestamp != "" {
			continue
		}
		for _, s := range pod.Status.ContainerStatuses {
			if s.Name != name {
				continue
			}
			_, d, ok := strings.Cut(s.ImageID, "@")
			if !ok || digest != "" && d != digest {
				return ""
			}
			digest = d
		}
	}
	if digest == "" {
		return ""
	}
	return repository(image) + "@" + digest
}

// Plan checks everything without a change.
func (e *Engine) Plan(ctx context.Context, r Request) (*Tx, error) {
	tx := &Tx{Request: r, Gateway: e.Gateway, Manager: e.Manager}
	if r.Kind == "" || kinds[r.Kind] != r.Kind || !objectName.MatchString(r.Name) || r.Namespace != "" && !objectName.MatchString(r.Namespace) {
		return tx, problem(ReasonWorkload, r.Kind+"/"+r.Name)
	}
	if r.Image != "" && !ValidImage(r.Image) {
		return tx, problem(ReasonImage, r.Image)
	}
	w, err := e.get(ctx, r)
	if err != nil {
		return tx, err
	}
	tx.Request.Namespace = w.Metadata.Namespace
	if r.Container == "" && len(w.containers) == 1 {
		r.Container = w.containers[0].Name
		tx.Request.Container = r.Container
	}
	c := w.container(r.Container)
	if r.Expected != "" && (c == nil || c.Image != r.Expected) {
		return tx, problem(ReasonExpected)
	}
	if c == nil {
		var names []string
		for _, c := range w.containers {
			names = append(names, c.Name)
		}
		return tx, problem(ReasonContainer, strings.Join(names, ", "))
	}
	tx.Before, tx.After = c.Image, r.Image
	if r.Image == "" {
		tx.After = c.Image
		// Only this policy makes every node look for a newer image of a tag.
		if !c.always() {
			return tx, problem(ReasonPull, c.Image)
		}
	} else if r.Image == c.Image || r.Expected != "" && NormalizeImage(r.Image) == NormalizeImage(c.Image) {
		return tx, problem(ReasonSame, c.Image)
	}
	key, params := w.refusal(r.Kind)
	broken := key == ReasonUnhealthy && r.Repair
	if key != "" && !broken {
		return tx, problem(key, params...)
	}
	p, err := e.pods(ctx, tx.Request, w)
	if err != nil {
		return tx, err
	}
	tx.Restore = digestOf(p, r.Container, c.Image)
	if broken {
		// Its pods may run different images, or none at all.
		tx.Restore = cmp.Or(tx.Restore, c.Image)
		tx.Notes = append(tx.Notes, NoteRepair)
	}
	if tx.Restore == "" || r.Expected != "" && !ValidImage(tx.Restore) {
		return tx, problem(ReasonDigest)
	}
	if w.Metadata.Labels["app.kubernetes.io/managed-by"] == "Helm" || w.Metadata.Annotations["meta.helm.sh/release-name"] != "" {
		tx.Notes = append(tx.Notes, NoteHelm)
	}
	if len(c.ReadinessProbe) == 0 || string(c.ReadinessProbe) == "null" {
		tx.Notes = append(tx.Notes, NoteNoReadiness)
	}
	if w.wanted(r.Kind) == 1 && r.Kind != "deployment" {
		tx.Notes = append(tx.Notes, NoteOneReplica)
	}
	tx.Always, tx.Template = c.always(), w.template
	return tx, nil
}

func (e *Engine) file(id string) string { return filepath.Join(e.Dir, id+".json") }

func (e *Engine) save(tx *Tx) error {
	tx.Schema = 1
	b, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	return patch.WriteFile(e.file(tx.ID), b)
}

func (e *Engine) step(tx *Tx, state, key string, params ...string) error {
	tx.State = state
	ev := Event{e.now().UTC(), state, key, params}
	tx.Events = append(tx.Events, ev)
	if err := e.save(tx); err != nil {
		return err
	}
	if e.Log != nil {
		e.Log(ev)
	}
	return nil
}

func (e *Engine) end(tx *Tx, state string, cause error) error {
	var p *Problem
	if errors.As(cause, &p) {
		tx.Reason, tx.Params = p.Key, p.Params
	} else if cause != nil {
		tx.Reason, tx.Params = ReasonKubectl, []string{cause.Error()}
	}
	return e.step(tx, state, tx.Reason, tx.Params...)
}

// change sets the image of one container, only if the workload is still as
// scve last saw it.
func (e *Engine) change(ctx context.Context, tx *Tx, image, template string, restart bool) (*workload, error) {
	r := tx.Request
	w, err := e.get(ctx, r)
	if err != nil {
		return nil, err
	}
	expected := ""
	if tx.State == StateStarted {
		expected = r.Expected
	} else if tx.State == StateDone && tx.UndoOrigin != "" {
		expected = tx.After
	}
	if expected != "" {
		if c := w.container(r.Container); c == nil || c.Image != expected {
			return nil, problem(ReasonExpected)
		}
		if key, params := w.refusal(r.Kind); key != "" && !(key == ReasonUnhealthy && (r.Repair || tx.State == StateDone)) {
			return nil, problem(key, params...)
		}
	}
	if w.template != template {
		return nil, problem(ReasonChanged)
	}
	// Until the last check succeeds an undo may be refused. Keep the
	// completed deployment intact in that case.
	if tx.State == StateDone {
		if err := e.step(tx, StateRollingBack, ""); err != nil {
			return nil, err
		}
	}
	pod := map[string]any{"spec": map[string]any{"containers": []any{map[string]string{"name": r.Container, "image": image}}}}
	if restart {
		pod["metadata"] = map[string]any{"annotations": map[string]string{"scve/restarted-at": e.now().UTC().Format(time.RFC3339)}}
	}
	doc, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"resourceVersion": w.Metadata.ResourceVersion},
		"spec":     map[string]any{"template": pod},
	})
	if err != nil {
		return nil, err
	}
	b, err := e.Kubectl(ctx, nil, r.args("patch", r.Kind, r.Name, "--type=strategic", "--field-manager="+fieldManagerName, "-p", string(doc), "-o", "json")...)
	if err == nil {
		var changed *workload
		changed, err = parse(b, r.Name)
		if err == nil {
			return changed, nil
		}
	}
	// A lost patch response does not tell us whether the write happened.
	current, readErr := e.get(ctx, r)
	if readErr != nil {
		return nil, errUnconfirmed
	}
	if current.template != template {
		if expected != "" && strings.Contains(err.Error(), "(Conflict)") {
			if c := current.container(r.Container); c == nil || c.Image != expected {
				return nil, problem(ReasonExpected)
			}
		}
		return nil, errUnknownChange
	}
	return nil, err
}

const poll = 5 * time.Second

// ValidPodFailure limits rollout details to a pod name and a known
// waiting reason. Other status text can contain arbitrary data.
func ValidPodFailure(detail string) bool {
	name, reason, _ := strings.Cut(detail, ": ")
	switch reason {
	case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError":
		return objectName.MatchString(name)
	}
	return false
}

// watch waits until the rollout has settled and stays so for the soak time.
//
// known are the pods from before the change. Their names can come back with
// a StatefulSet, their UIDs cannot.
func (e *Engine) watch(ctx context.Context, tx *Tx, known map[string]bool, soak time.Duration) error {
	r := tx.Request
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	start := e.now()
	var settled, lost time.Time
	misses := 0
	worked := map[string]bool{} // new pods that have been ready
	for {
		w, err := e.get(ctx, r)
		if err != nil {
			// One failed question is no failed rollout.
			if misses++; misses > 5 || ctx.Err() != nil {
				return err
			}
			if e.sleep(ctx, poll) != nil {
				return problem(ReasonInterrupt)
			}
			continue
		}
		if w.template != tx.Template {
			return problem(ReasonChanged)
		}
		for _, c := range w.Status.Conditions {
			if c.Type == "Progressing" && c.Status == "False" && w.Status.ObservedGeneration >= w.Metadata.Generation {
				if e.Gateway != "" {
					return problem(ReasonRollout, "rollout failed")
				}
				return problem(ReasonRollout, c.Message)
			}
		}
		p, err := e.pods(ctx, r, w)
		if err != nil {
			if misses++; misses > 5 || ctx.Err() != nil {
				return err
			}
			if e.sleep(ctx, poll) != nil {
				return problem(ReasonInterrupt)
			}
			continue
		}
		misses = 0
		now := e.now()
		broke := false
		for _, pod := range p.Items {
			if pod.Metadata.DeletionTimestamp != "" || known[pod.Metadata.UID] {
				continue
			}
			if pod.ready() {
				worked[pod.Metadata.UID] = true
			} else if worked[pod.Metadata.UID] {
				broke = true
			}
			for _, s := range pod.Status.ContainerStatuses {
				if w := s.State.Waiting; w != nil && now.Sub(start) > 30*time.Second {
					if detail := pod.Metadata.Name + ": " + w.Reason; ValidPodFailure(detail) {
						return problem(ReasonRollout, detail)
					}
				}
				// Two restarts of a new pod: it does not come up, or not for long.
				if s.RestartCount >= 2 {
					return problem(ReasonRestarts, pod.Metadata.Name+"/"+s.Name, strconv.FormatInt(s.RestartCount, 10))
				}
			}
		}
		switch {
		case w.settled(r.Kind):
			lost = time.Time{}
			if settled.IsZero() {
				settled = now
				if tx.State == StateStarted {
					if err := e.step(tx, StateChecking, ""); err != nil {
						return err
					}
				}
			}
			if now.Sub(settled) >= soak { // also after an autoscaler was busy
				return nil
			}
		case !settled.IsZero():
			// Pods that were available are not any more. An autoscaler that
			// adds pods or a pod that moves to another node looks the same
			// for a moment.
			if lost.IsZero() {
				lost = now
			}
			patience := time.Minute
			if broke && w.available(r.Kind) == 0 {
				// Nobody is served, and a pod that worked is still there
				// but broken: every further second is an outage.
				patience = 2 * poll
			}
			if now.Sub(lost) >= patience {
				return problem(ReasonNotReady)
			}
		case now.Sub(start) > timeout:
			return problem(ReasonRollout, timeout.String())
		}
		if e.sleep(ctx, poll) != nil {
			return problem(ReasonInterrupt)
		}
	}
}

// Deploy changes the image and watches the workload. The result is in tx; an
// error means that it could not be written down.
func (e *Engine) Deploy(ctx context.Context, r Request) (*Tx, error) {
	if err := os.MkdirAll(e.Dir, 0700); err != nil {
		return nil, err
	}
	tx, cause := e.Plan(ctx, r)
	tx.ID, tx.Started = e.newID(), e.now().UTC()
	if cause != nil {
		return tx, e.end(tx, StateRefused, cause)
	}
	if err := e.step(tx, StateStarted, "", tx.Before, tx.After); err != nil {
		return tx, err
	}
	known, err := e.uids(ctx, tx.Request)
	if err != nil {
		return tx, e.end(tx, StateRefused, err)
	}
	w, err := e.change(ctx, tx, tx.After, tx.Template, r.Image == "")
	if err != nil {
		if err == errUnconfirmed {
			return tx, err
		}
		if err == errUnknownChange {
			return tx, e.end(tx, StateRollbackFailed, problem(ReasonChanged))
		}
		return tx, e.end(tx, StateRefused, err)
	}
	tx.Template, tx.Patched = w.template, true
	tx.BackTemplate = w.withImage(tx.Request.Container, tx.target())
	if r.Kind == "statefulset" {
		tx.PreviousPods = known
	}
	if err := e.save(tx); err != nil {
		return tx, errors.Join(err, e.restore(tx, known, err))
	}
	if slices.Contains(tx.Notes, NoteRepair) && r.Kind == "statefulset" {
		// The broken pods still have the image from before.
		if err := e.removeStuck(ctx, tx, func(p pod) bool { return !p.runs(tx.Request.Container, tx.After) }); err != nil {
			return tx, e.restore(tx, known, err)
		}
	}
	if err := e.watch(ctx, tx, known, tx.Request.Soak); err != nil {
		return tx, e.restore(tx, known, err)
	}
	return tx, e.step(tx, StateDone, "")
}

// removeStuck deletes the outdated pods that are not ready. A StatefulSet
// waits for such a pod forever, also after its template was changed:
// https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#forced-rollback
// Its volumes stay, and the pod comes back with the image of the template.
func (e *Engine) removeStuck(ctx context.Context, tx *Tx, outdated func(pod) bool) error {
	w, err := e.get(ctx, tx.Request)
	if err != nil {
		return err
	}
	if w.template != tx.Template {
		return problem(ReasonChanged)
	}
	p, err := e.pods(ctx, tx.Request, w)
	if err != nil {
		return err
	}
	for _, pod := range p.Items {
		if pod.Metadata.DeletionTimestamp != "" || pod.ready() || !outdated(pod) {
			continue
		}
		if !objectName.MatchString(pod.Metadata.Name) {
			return problem(ReasonKubectl, "unreadable answer")
		}
		if _, err := e.Kubectl(ctx, nil, tx.Request.args("delete", "pod", pod.Metadata.Name, "--wait=false")...); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) uids(ctx context.Context, r Request) (map[string]bool, error) {
	w, err := e.get(ctx, r)
	if err != nil {
		return nil, err
	}
	p, err := e.pods(ctx, r, w)
	out := map[string]bool{}
	for _, pod := range p.Items {
		out[pod.Metadata.UID] = true
	}
	return out, err
}

func (e *Engine) newID() string {
	var b [4]byte
	rand.Read(b[:])
	return e.now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

// restore puts the previous image back. It is never cut short by Ctrl+C.
// before are the pods from before the deployment, nil when it had succeeded.
func (e *Engine) restore(tx *Tx, before map[string]bool, cause error) error {
	var p *Problem
	if errors.As(cause, &p) {
		tx.Reason, tx.Params = p.Key, p.Params
		if p.Key == ReasonChanged {
			// Someone else changed the workload: do not overwrite that.
			return e.end(tx, StateRollbackFailed, cause)
		}
	}
	return e.rollback(context.Background(), tx, before, nil, false)
}

// target is the image that undoes a change. The original text is kept, except
// for a tag that the nodes ask for again: it can name another image by now.
func (tx *Tx) target() string {
	if tx.Always {
		return tx.Restore
	}
	return tx.Before
}

// Undo puts the previous image of a finished deployment back.
func (e *Engine) Undo(ctx context.Context, id string) (*Tx, error) {
	return e.UndoRequest(ctx, id, Request{})
}

// UndoRequest also checks the target named by the signed instruction and
// records which deployment should receive the result on recovery.
func (e *Engine) UndoRequest(ctx context.Context, id string, r Request) (*Tx, error) {
	old, err := e.load(id)
	if err != nil {
		return nil, err
	}
	if old.State != StateDone || old.Gateway != e.Gateway {
		return old, problem(ReasonChanged)
	}
	if r.Origin != "" {
		o := old.Request
		if o.Context != r.Context || o.Namespace != r.Namespace || o.Kind != r.Kind || o.Name != r.Name || o.Container != r.Container {
			return old, problem(ReasonChanged)
		}
	}
	w, err := e.get(ctx, old.Request)
	if err != nil {
		return old, err
	}
	c := w.container(old.Request.Container)
	if r.Expected != "" && (c == nil || c.Image != r.Expected) {
		return old, problem(ReasonExpected)
	}
	if w.template != old.Template || c == nil {
		return old, problem(ReasonChanged)
	}
	if r.Origin != "" {
		if key, params := w.refusal(r.Kind); key != "" && key != ReasonUnhealthy {
			return old, problem(key, params...)
		}
		old.UndoOrigin = r.Origin
		old.Request.Timeout = r.Timeout
	}
	old.PreviousPods = nil
	return old, e.restore(old, nil, nil)
}

var txID = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

func (e *Engine) load(id string) (*Tx, error) {
	if !txID.MatchString(id) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(e.file(id))
	if err != nil {
		return nil, err
	}
	var tx Tx
	if err := json.Unmarshal(b, &tx); err != nil || tx.ID != id || tx.Schema != 1 {
		return nil, fmt.Errorf("unreadable journal %s", e.file(id))
	}
	return &tx, nil
}

// List returns the deployments of this computer, newest first.
func (e *Engine) List() ([]Tx, error) {
	entries, err := os.ReadDir(e.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Tx
	for _, f := range entries {
		id, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok || !txID.MatchString(id) {
			continue
		}
		tx, err := e.load(id)
		if err != nil {
			return nil, err
		}
		out = append(out, *tx)
	}
	slices.SortFunc(out, func(a, b Tx) int { return strings.Compare(b.ID, a.ID) })
	return out, nil
}
