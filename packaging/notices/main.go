// Command notices writes THIRD_PARTY_NOTICES.txt: the licences of all code by
// others that is part of the scve program. Every download contains that file.
//
// Run it from the top folder after a dependency changed, with the web
// dependencies installed (npm ci in web):
//
//	go run ./packaging/notices
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const output = "THIRD_PARTY_NOTICES.txt"

// platforms are those of packaging/build.sh.
var platforms = [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}}

const intro = `Third-party notices for scve

scve itself is under the Apache License 2.0, see LICENSE. The scve program also
contains the software below, each under its own license.

This file is written by "go run ./packaging/notices". Do not edit it by hand.
`

type component struct{ name, version, dir string }

func main() {
	if err := run("."); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(root string) error {
	text, err := goNotices(root)
	if err != nil {
		return err
	}
	web, err := webComponents(root)
	if err != nil {
		return err
	}
	for _, c := range web {
		s, err := section(c)
		if err != nil {
			return fmt.Errorf("%w (run npm ci in web first)", err)
		}
		text += s
	}
	return os.WriteFile(filepath.Join(root, output), []byte(text), 0o644)
}

// goNotices is the start of the file: the introduction, Go and its modules.
func goNotices(root string) (string, error) {
	goroot, err := goCommand(root, nil, "env", "GOROOT")
	if err != nil {
		return "", err
	}
	modules, err := goModules(root)
	if err != nil {
		return "", err
	}
	text := intro
	for _, c := range append([]component{{name: "Go standard library and runtime", dir: strings.TrimSpace(goroot)}}, modules...) {
		s, err := section(c)
		if err != nil {
			return "", err
		}
		text += s
	}
	return text, nil
}

// goModules are the modules with a package in the program on any platform.
func goModules(root string) ([]component, error) {
	found := map[string]component{}
	for _, p := range platforms {
		env := []string{"CGO_ENABLED=0", "GOOS=" + p[0], "GOARCH=" + p[1]}
		out, err := goCommand(root, env, "list", "-deps", "-f",
			"{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", "./cmd/scve")
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Split(strings.TrimSpace(line), "\t"); len(f) == 3 {
				found[f[0]] = component{f[0], f[1], f[2]}
			}
		}
	}
	return sorted(found), nil
}

// webComponents are the npm packages of the web manager, without those that
// only build or test it.
func webComponents(root string) ([]component, error) {
	data, err := os.ReadFile(filepath.Join(root, "web", "package-lock.json"))
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version string
			Dev     bool
		}
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	found := map[string]component{}
	for path, p := range lock.Packages {
		if path == "" || p.Dev {
			continue
		}
		name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		found[path] = component{name, p.Version, filepath.Join(root, "web", filepath.FromSlash(path))}
	}
	return sorted(found), nil
}

func sorted(m map[string]component) []component {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := make([]component, 0, len(m))
	for _, k := range keys {
		list = append(list, m[k])
	}
	return list
}

func title(c component) string {
	return strings.TrimSpace(c.name + " " + c.version)
}

// section is the name of a component and all its licence files.
func section(c component) (string, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return "", err
	}
	line := strings.Repeat("=", 78)
	text := "\n" + line + "\n" + title(c) + "\n" + line + "\n"
	n := 0
	for _, e := range entries {
		// LICENSE-LOGO is about a picture that is not in the program.
		if e.IsDir() || !isLicence(e.Name()) || e.Name() == "LICENSE-LOGO" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.dir, e.Name()))
		if err != nil {
			return "", err
		}
		body := strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n"))
		text += "\n--- " + e.Name() + " ---\n\n" + body + "\n"
		n++
	}
	if n == 0 {
		return "", fmt.Errorf("%s: no licence file in %s", title(c), c.dir)
	}
	return text, nil
}

func isLicence(name string) bool {
	name = strings.ToUpper(name)
	for _, p := range []string{"LICENSE", "LICENCE", "COPYING", "NOTICE", "PATENTS"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func goCommand(root string, env []string, args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w", args[0], err)
	}
	return string(out), nil
}
