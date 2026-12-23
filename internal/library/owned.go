package library

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
)

// withoutOwned removes files that belong to an OS package. known is false when
// the package database cannot tell.
func withoutOwned(root string, dir *os.Root, found []candidate) (rest []candidate, known bool) {
	if len(found) == 0 {
		return found, true
	}
	at := make(map[string][]int, len(found))
	for i, c := range found {
		at[c.path] = append(at[c.path], i)
		// Systems with a merged /usr may still list the old path.
		for _, d := range []string{"bin/", "sbin/", "lib/", "lib64/"} {
			if strings.HasPrefix(c.path, "usr/"+d) {
				at[c.path[len("usr/"):]] = append(at[c.path[len("usr/"):]], i)
			}
		}
	}
	owned := make([]bool, len(found))
	mark := func(r io.Reader) error {
		s := bufio.NewScanner(r)
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			for _, i := range at[strings.TrimPrefix(s.Text(), "/")] {
				owned[i] = true
			}
		}
		return s.Err()
	}
	switch {
	case dpkgFiles(dir, mark):
		known = true
	case root == "/":
		known = rpmFiles(mark)
	}
	for i, c := range found {
		if !owned[i] {
			rest = append(rest, c)
		}
	}
	return rest, known
}

func dpkgFiles(dir *os.Root, mark func(io.Reader) error) bool {
	const info = "var/lib/dpkg/info"
	d, err := dir.Open(info)
	if err != nil {
		return false
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return false
	}
	lists := 0
	for _, name := range names {
		if !strings.HasSuffix(name, ".list") {
			continue
		}
		f, err := dir.Open(path.Join(info, name))
		if err != nil {
			return false
		}
		err = mark(f)
		f.Close()
		if err != nil {
			return false
		}
		lists++
	}
	return lists > 0
}

func rpmFiles(mark func(io.Reader) error) bool {
	cmd := exec.Command("rpm", "-qa", "--qf", `[%{FILENAMES}\n]`)
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return false
	}
	err = mark(out)
	io.Copy(io.Discard, out)
	return cmd.Wait() == nil && err == nil
}
