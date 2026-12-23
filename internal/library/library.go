// Package library finds language packages (Python, Node.js, Go, Java) in the
// files of a system. It only reads files and runs nothing it finds.
//
// Files that the package manager of the operating system installed are left
// out: distributions fix them under their own versions, so comparing the
// upstream version would report problems that are already fixed.
package library

import (
	"cmp"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/match"
)

// Ecosystems lists the OSV data that libraries need.
var Ecosystems = []string{"PyPI", "npm", "Go", "Maven"}

type Result struct {
	Libraries []match.Library
	// Unreadable counts files and folders that could not be read.
	Unreadable int
	// OwnerUnknown reports that the files of OS packages could not be told
	// apart, so findings may already be fixed by the distribution.
	OwnerUnknown bool
}

type kind int

const (
	python kind = iota
	node
	goBinary
	java
)

type candidate struct {
	kind kind
	path string // relative to the root, with "/"
}

// Pseudo file systems, other systems (containers have their own package
// lists) and download caches, which no program runs from.
var skipPaths = map[string]bool{
	"proc": true, "sys": true, "dev": true, "run": true, "snap": true, "lost+found": true,
	"var/lib/docker": true, "var/lib/containerd": true, "var/lib/containers": true,
	"var/lib/kubelet": true, "var/lib/snapd": true, "var/lib/flatpak": true, "var/lib/lxc": true,
	"var/lib/lxd": true, "var/lib/machines": true,
}
var skipNames = map[string]bool{".m2": true, ".npm": true, ".cache": true, ".gradle": true, ".git": true}

// Scan searches root ("/" or a mounted system).
func Scan(root string) (Result, error) {
	mounts := ""
	if root == "/" {
		mounts = "/proc/self/mountinfo"
	}
	return scanSystem(root, foreignMounts(mounts, false))
}

// ScanContainer searches the files of a container through its root folder in
// /proc. Everything mounted into it is a volume, which belongs to the host.
func ScanContainer(root, mountinfo string) (Result, error) {
	return scanSystem(root, foreignMounts(mountinfo, true))
}

func scanSystem(root string, foreign map[string]bool) (Result, error) {
	var res Result
	dir, err := os.OpenRoot(root)
	if err != nil {
		return res, err
	}
	defer dir.Close()
	var found []candidate
	err = fs.WalkDir(dir.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			res.Unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipPaths[p] || foreign[p] || skipNames[d.Name()] || strings.HasSuffix(p, "go/pkg/mod") {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			if k, ok := classify(p, d); ok {
				found = append(found, candidate{k, p})
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	found, known := withoutOwned(root, dir, found)
	res.OwnerUnknown = !known && len(found) > 0
	seen := map[match.Library]bool{}
	for _, c := range found {
		libs, err := read(dir, c)
		if err != nil {
			res.Unreadable++
		}
		for _, l := range libs {
			if l.Name != "" && l.Version != "" && !seen[l] {
				seen[l] = true
				res.Libraries = append(res.Libraries, l)
			}
		}
	}
	slices.SortFunc(res.Libraries, func(a, b match.Library) int {
		return cmp.Or(cmp.Compare(a.Location, b.Location), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return res, nil
}

func classify(p string, d fs.DirEntry) (kind, bool) {
	base, parent := path.Base(p), path.Dir(p)
	switch {
	case base == "METADATA" && strings.HasSuffix(parent, ".dist-info"),
		base == "PKG-INFO" && strings.HasSuffix(parent, ".egg-info"),
		strings.HasSuffix(base, ".egg-info"):
		return python, true
	case base == "package.json":
		// Only node_modules/NAME and node_modules/@SCOPE/NAME are packages.
		up := path.Dir(parent)
		if strings.HasPrefix(path.Base(up), "@") {
			up = path.Dir(up)
		}
		return node, path.Base(up) == "node_modules"
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".jar", ".war", ".ear":
		return java, true
	}
	// Asking about every file of a large disk takes minutes. Programs have no
	// extension, or something like "tool-1.2" and "tool.linux-amd64".
	if ext := path.Ext(base); len(ext) > 1 && len(ext) <= 6 && !strings.ContainsAny(ext, "0123456789") && ext != ".bin" && ext != base {
		return 0, false
	}
	if info, err := d.Info(); err == nil && info.Mode()&0111 != 0 && info.Size() > 256<<10 {
		return goBinary, true
	}
	return 0, false
}

func read(dir *os.Root, c candidate) ([]match.Library, error) {
	f, err := dir.Open(c.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	switch c.kind {
	case python:
		return readPython(f, "/"+pythonHome(c.path))
	case node:
		return readNode(f, "/"+nodeHome(c.path))
	case java:
		return readJava(f, "/"+c.path)
	}
	return readGo(f, "/"+c.path)
}

// foreignMounts lists mount points of network and virtual file systems, or all.
func foreignMounts(mountinfo string, all bool) map[string]bool {
	out := map[string]bool{}
	if mountinfo == "" {
		return out
	}
	data, err := os.ReadFile(mountinfo)
	if err != nil {
		return out
	}
	for line := range strings.Lines(string(data)) {
		// 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
		before, after, ok := strings.Cut(line, " - ")
		fields, kinds := strings.Fields(before), strings.Fields(after)
		if !ok || len(fields) < 5 || len(kinds) == 0 {
			continue
		}
		kind := kinds[0]
		if all {
			kind = ""
		}
		switch kind {
		case "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs":
		default:
			mount := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[4])
			if mount != "/" {
				out[strings.TrimPrefix(mount, "/")] = true
			}
		}
	}
	return out
}
