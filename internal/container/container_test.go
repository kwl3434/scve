package container

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func id(c string) string { return strings.Repeat(c, 64) }

func TestIDOf(t *testing.T) {
	for cgroup, want := range map[string]string{
		"0::/system.slice/docker-" + id("a") + ".scope\n":                                                                  id("a"),
		"0::/docker/" + id("a") + "\n":                                                                                     id("a"),
		"12:pids:/x\n1:name=systemd:/docker/" + id("b") + "/system.slice\n":                                                id("b"),
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-" + id("c") + ".scope\n": id("c"),
		"0::/kubepods/besteffort/pod12/" + id("d") + "\n":                                                                  id("d"),
		"0::/machine.slice/libpod-" + id("e") + ".scope/container\n":                                                       id("e"),
		"0::/kubepods.slice/crio-" + id("f") + ".scope\n":                                                                  id("f"),
		"0::/machine.slice/libpod-conmon-" + id("e") + ".scope\n":                                                          "",
		"0::/docker/" + id("a") + "/kubelet/kubepods/pod1/" + id("b") + "\n":                                               id("b"),
		"0::/system.slice/nginx.service\n":                                                                                 "",
		"0::/\n":                                                                                                           "",
		"0::/docker/" + id("a") + "a\n":                                                                                    "",
	} {
		if got := idOf(cgroup); got != want {
			t.Errorf("%q: %q, want %q", cgroup, got, want)
		}
	}
}

func TestRunning(t *testing.T) {
	host := t.TempDir()
	write := func(name, text string) {
		p := filepath.Join(host, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	process := func(pid int, cgroup, options string) {
		write(fmt.Sprintf("proc/%d/cgroup", pid), "0::"+cgroup+"\n")
		write(fmt.Sprintf("proc/%d/mountinfo", pid), "1 2 0:3 / / rw - overlay overlay "+options+"\n5 1 8:1 /v /data rw - ext4 /dev/sda1 rw\n")
	}
	write("proc/self/x", "")
	process(1, "/init.scope", "rw")
	process(210, "/system.slice/docker-"+id("a")+".scope", "rw,lowerdir=/o/l/1-init:/o/l/base,upperdir=/o/1")
	process(200, "/system.slice/docker-"+id("a")+".scope", "rw,lowerdir=/o/l/1-init:/o/l/base,upperdir=/o/1")
	process(300, "/system.slice/docker-"+id("b")+".scope", "rw,lowerdir=/o/snapshots/12/fs:/o/l/base,upperdir=/o/2")
	process(700, "/docker/"+id("f"), "rw,lowerdir=/o/snapshots/13/fs:/o/l/base,upperdir=/o/3")
	for _, pid := range []int{200, 300, 700} {
		write(fmt.Sprintf("proc/%d/root/var/lib/dpkg/status", pid), "the same")
		p := filepath.Join(host, "proc", fmt.Sprint(pid), "root", "var", "lib", "dpkg", "status")
		// Packages were changed inside the last one.
		if err := os.Chtimes(p, time.Unix(1, 0), time.Unix(int64(1+pid/700), 0)); err != nil {
			t.Fatal(err)
		}
	}
	process(400, "/kubepods.slice/cri-containerd-"+id("c")+".scope", "rw,lowerdir+=/s/7/fs,lowerdir+=/s/6/fs,upperdir=/s/9/fs")
	process(500, "/machine.slice/libpod-"+id("d")+".scope", "rw,lowerdir=/p/x,upperdir=/p/y")
	process(600, "/docker/"+id("e"), "rw")
	for c, name := range map[string]string{"a": "web-2", "b": "web-1", "f": "web-3"} {
		write("var/lib/docker/containers/"+id(c)+"/config.v2.json", `{"Name":"/`+name+`","Image":"sha256:1","Config":{"Image":"nginx:1.25"}}`)
	}
	write("run/containerd/io.containerd.runtime.v2.task/k8s.io/"+id("c")+"/config.json", `{"annotations":{"io.kubernetes.cri.container-name":"api","io.kubernetes.cri.image-name":"registry/api:2","io.kubernetes.cri.sandbox-name":"api-7d","io.kubernetes.cri.sandbox-namespace":"shop"}}`)
	write("var/lib/containers/storage/overlay-containers/containers.json", `[{"id":"`+id("d")+`","names":["db"],"metadata":"{\"image-name\":\"docker.io/library/redis:7\"}"}]`)

	groups, err := running(host)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, g := range groups {
		line := g.Containers[0].Image + ":"
		for _, c := range g.Containers {
			line += fmt.Sprintf(" %s@%d", c.Label(), c.pid)
		}
		got = append(got, line)
	}
	want := []string{": eeeeeeeeeeee@600", "docker.io/library/redis:7: db@500", "nginx:1.25: web-1@300 web-2@200", "nginx:1.25: web-3@700", "registry/api:2: shop/api-7d/api@400"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if groups[1].Containers[0].Root() != "/proc/500/root" {
		t.Error(groups[1].Containers[0].Root())
	}
}
