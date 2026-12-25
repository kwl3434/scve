package kube

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// Workload contains only the fields the manager may see.
type Workload struct {
	Namespace  string              `json:"namespace"`
	Kind       string              `json:"kind"`
	Name       string              `json:"name"`
	Wanted     int64               `json:"wanted"`
	Available  int64               `json:"available"`
	Containers []WorkloadContainer `json:"containers"`
	Refusal    string              `json:"refusal,omitempty"`
	Params     []string            `json:"params,omitempty"`
}

type WorkloadContainer struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	Always bool   `json:"always"`
}

func ValidWorkload(namespace, kind, name, container string) bool {
	return kind != "" && kinds[kind] == kind && objectName.MatchString(namespace) &&
		objectName.MatchString(name) && objectName.MatchString(container)
}

func ValidTxID(id string) bool { return txID.MatchString(id) }

func ValidImage(image string) bool {
	// A registry port requires a following slash. Without it a colon
	// can only introduce a tag.
	name, _, _ := strings.Cut(image, "@")
	return imageName.MatchString(image) && strings.Count(name[strings.LastIndexByte(name, '/')+1:], ":") <= 1
}

// Repository returns the registry and path without a tag or digest.
func Repository(image string) string {
	repo := repository(image)
	first, rest, slash := strings.Cut(repo, "/")
	switch {
	case !slash:
		return "docker.io/library/" + repo
	case first == "docker.io" && !strings.Contains(rest, "/"):
		return "docker.io/library/" + rest
	case first == "localhost" || strings.ContainsAny(first, ".:"):
		return repo
	}
	return "docker.io/" + repo
}

// ParseImageSource reads REGISTRY or REGISTRY/PATH, such as registry.corp:5000
// or docker.io/library/nginx. The registry is required: without it a name like
// "corp" could mean a registry or an account on Docker Hub.
func ParseImageSource(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(s, "/"))
	first, _, _ := strings.Cut(s, "/")
	probe := s + "/x"
	ok := (first == "localhost" || strings.ContainsAny(first, ".:")) && ValidImage(probe) && repository(probe) == probe
	return s, ok
}

// FromSource reports whether an image belongs to a source of ParseImageSource:
// that repository itself or everything below it.
func FromSource(image, source string) bool {
	repo := strings.ToLower(Repository(image))
	return source != "" && (repo == source || strings.HasPrefix(repo, source+"/"))
}

func NormalizeImage(image string) string {
	suffix := image[len(repository(image)):]
	if suffix == "" {
		suffix = ":latest"
	}
	return Repository(image) + suffix
}

func (c container) always() bool {
	return c.ImagePullPolicy == "Always" && !strings.Contains(c.Image, "@")
}

// refusal applies without knowing the new image or reading any pods.
func (w *workload) refusal(kind string) (string, []string) {
	if tool := gitOps(w); tool != "" {
		return ReasonGitOps, []string{tool}
	}
	for _, o := range w.Metadata.OwnerReferences {
		if o.Controller {
			return ReasonOwned, []string{o.Kind + "/" + o.Name}
		}
	}
	switch {
	case w.Spec.Paused:
		return ReasonPaused, nil
	case w.Spec.UpdateStrategy.Type == "OnDelete" || w.Spec.UpdateStrategy.RollingUpdate.Partition > 0:
		return ReasonOnDelete, nil
	case w.wanted(kind) == 0:
		return ReasonEmpty, nil
	case !w.settled(kind):
		return ReasonUnhealthy, nil
	}
	return "", nil
}

func (e *Engine) Workloads(ctx context.Context, cluster string) ([]Workload, error) {
	r := Request{Context: cluster}
	b, err := e.Kubectl(ctx, nil, r.args("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json")...)
	if err != nil {
		return nil, err
	}
	var list struct{ Items []json.RawMessage }
	if json.Unmarshal(b, &list) != nil || list.Items == nil {
		return nil, problem(ReasonKubectl, "unreadable answer")
	}
	out := make([]Workload, 0, len(list.Items))
	for _, raw := range list.Items {
		var head struct {
			Kind     string
			Metadata struct{ Name string }
		}
		if json.Unmarshal(raw, &head) != nil || head.Kind == "" || head.Metadata.Name == "" {
			return nil, problem(ReasonKubectl, "unreadable answer")
		}
		kind := kinds[strings.ToLower(head.Kind)]
		if kind == "" {
			continue
		}
		w, err := parse(raw, head.Metadata.Name)
		if err != nil {
			return nil, err
		}
		v := Workload{Namespace: w.Metadata.Namespace, Kind: kind, Name: w.Metadata.Name,
			Wanted: w.wanted(kind), Available: w.available(kind)}
		for _, c := range w.containers {
			v.Containers = append(v.Containers, WorkloadContainer{c.Name, c.Image, c.always()})
		}
		v.Refusal, v.Params = w.refusal(kind)
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b Workload) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	return out[:min(len(out), 5000)], nil
}
