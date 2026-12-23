// Package container finds the running containers of a Linux host and reads
// them from outside, through /proc. Nothing runs inside a container and no
// container program is asked, so it works the same with Docker, Podman,
// containerd and CRI-O, also on a Kubernetes node.
package container

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Container struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Image string `json:"image,omitempty"`
	// Pod is NAMESPACE/NAME on a Kubernetes node.
	Pod string `json:"pod,omitempty"`

	pid int
	// layers is the same for containers of one image with the same packages.
	layers string
}

// Root is the root folder of the container as the host sees it.
func (c Container) Root() string { return "/proc/" + strconv.Itoa(c.pid) + "/root" }

// Mounts is the list of what is mounted in the container.
func (c Container) Mounts() string { return "/proc/" + strconv.Itoa(c.pid) + "/mountinfo" }

// Label is the best name for people.
func (c Container) Label() string {
	name := cmp.Or(c.Name, c.ID[:min(12, len(c.ID))])
	if c.Pod != "" {
		name = c.Pod + "/" + name
	}
	return name
}

// Group is a set of containers with the same image files.
type Group struct {
	Containers []Container
}

// The control group of a container ends with its ID: /docker/ID,
// /system.slice/docker-ID.scope, .../cri-containerd-ID.scope, /kubepods/.../ID,
// libpod-ID.scope or crio-ID.scope. A process inside can be in a deeper group.
var groupID = regexp.MustCompile(`(?:^|[/:-])([0-9a-f]{64})(?:\.scope)?(?:/|$)`)

func idOf(cgroup string) string {
	for line := range strings.Lines(cgroup) {
		// conmon is the helper of Podman and CRI-O outside the container.
		if m := groupID.FindAllStringSubmatch(strings.TrimSpace(line), -1); m != nil && !strings.Contains(line, "conmon-") {
			return m[len(m)-1][1] // a container inside a container
		}
	}
	return ""
}

// Running lists the containers, grouped by image files, in a stable order.
func Running() ([]Group, error) { return running("/") }

func running(host string) ([]Group, error) {
	entries, err := os.ReadDir(filepath.Join(host, "proc"))
	if err != nil {
		return nil, err
	}
	found := map[string]Container{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(host, "proc", e.Name(), "cgroup"))
		if err != nil {
			continue // it just ended
		}
		id := idOf(string(b))
		if old, ok := found[id]; id == "" || ok && old.pid < pid {
			continue
		}
		found[id] = Container{ID: id, pid: pid}
	}
	groups := map[string]*Group{}
	for _, c := range found {
		proc := filepath.Join(host, "proc", strconv.Itoa(c.pid))
		c.describe(host)
		c.layers = cmp.Or(c.layers, lowerLayers(filepath.Join(proc, "mountinfo")), c.ID) + packageState(filepath.Join(proc, "root"))
		g := groups[c.layers]
		if g == nil {
			g = &Group{}
			groups[c.layers] = g
		}
		g.Containers = append(g.Containers, c)
	}
	out := []Group{}
	for _, g := range groups {
		slices.SortFunc(g.Containers, func(a, b Container) int { return cmp.Or(cmp.Compare(a.Label(), b.Label()), cmp.Compare(a.ID, b.ID)) })
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Group) int {
		return cmp.Or(cmp.Compare(a.Containers[0].Image, b.Containers[0].Image), cmp.Compare(a.Containers[0].Label(), b.Containers[0].Label()), cmp.Compare(a.Containers[0].ID, b.Containers[0].ID))
	})
	return out, nil
}

// packageState tells a container whose packages were changed after its start
// from the others of its image. Unchanged files keep the time of the image.
func packageState(root string) string {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return ""
	}
	defer dir.Close()
	state := ""
	for _, name := range []string{"var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages"} {
		if st, err := dir.Stat(name); err == nil {
			state += fmt.Sprintf("|%s %d %d", name, st.Size(), st.ModTime().UnixNano())
		}
	}
	return state
}

// lowerLayers returns the read-only layers below the root of a container.
func lowerLayers(mountinfo string) string {
	b, err := os.ReadFile(mountinfo)
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		before, after, ok := strings.Cut(strings.TrimSpace(line), " - ")
		f, g := strings.Fields(before), strings.Fields(after)
		if !ok || len(f) < 5 || f[4] != "/" || len(g) < 3 || g[0] != "overlay" {
			continue
		}
		var layers []string
		for _, o := range strings.Split(g[2], ",") {
			// Newer kernels write one lowerdir+= for each layer.
			v, ok := strings.CutPrefix(o, "lowerdir=")
			if !ok {
				v, ok = strings.CutPrefix(o, "lowerdir+=")
			}
			if !ok {
				continue
			}
			for _, l := range strings.Split(v, ":") {
				// Docker puts a layer of its own for each container on top.
				if !strings.HasSuffix(l, "-init") && !strings.HasSuffix(l, "-init/diff") {
					layers = append(layers, l)
				}
			}
		}
		return strings.Join(layers, ":")
	}
	return ""
}

func readJSON(name string, v any) bool {
	b, err := os.ReadFile(name)
	return err == nil && json.Unmarshal(b, v) == nil
}

// describe looks for the names in the files of the container programs. A
// container without them is still scanned.
func (c *Container) describe(host string) {
	at := func(name string) string { return filepath.Join(host, filepath.FromSlash(name)) }
	var docker struct {
		Name   string
		Image  string // sha256:... of the image
		Config struct{ Image string }
	}
	if readJSON(at("var/lib/docker/containers/"+c.ID+"/config.v2.json"), &docker) {
		c.Name, c.Image = strings.TrimPrefix(docker.Name, "/"), docker.Config.Image
		// The layers differ: Docker adds one of its own for each container.
		c.layers = docker.Image
		return
	}
	// containerd and CRI-O keep the settings of a running container with notes
	// for Kubernetes.
	var bundles []string
	for _, dir := range []string{"run/containerd/io.containerd.runtime.v2.task/*/", "run/k3s/containerd/io.containerd.runtime.v2.task/*/"} {
		m, _ := filepath.Glob(at(dir) + string(filepath.Separator) + c.ID + string(filepath.Separator) + "config.json")
		bundles = append(bundles, m...)
	}
	bundles = append(bundles, at("run/containers/storage/overlay-containers/"+c.ID+"/userdata/config.json"))
	for _, name := range bundles {
		var spec struct{ Annotations map[string]string }
		if !readJSON(name, &spec) || len(spec.Annotations) == 0 {
			continue
		}
		a := spec.Annotations
		c.Name = cmp.Or(a["io.kubernetes.cri.container-name"], a["io.kubernetes.container.name"], a["nerdctl/name"])
		c.Image = cmp.Or(a["io.kubernetes.cri.image-name"], a["io.kubernetes.cri-o.ImageName"])
		pod := cmp.Or(a["io.kubernetes.cri.sandbox-name"], a["io.kubernetes.pod.name"])
		if pod != "" {
			c.Pod = path.Join(cmp.Or(a["io.kubernetes.cri.sandbox-namespace"], a["io.kubernetes.pod.namespace"]), pod)
		}
		if c.Name != "" || c.Image != "" {
			return
		}
	}
	var podman []struct {
		ID       string
		Names    []string
		Metadata string
	}
	if readJSON(at("var/lib/containers/storage/overlay-containers/containers.json"), &podman) {
		for _, p := range podman {
			if p.ID == c.ID {
				var m struct {
					Image string `json:"image-name"`
				}
				json.Unmarshal([]byte(p.Metadata), &m)
				if len(p.Names) > 0 {
					c.Name = p.Names[0]
				}
				c.Image = m.Image
				return
			}
		}
	}
}
