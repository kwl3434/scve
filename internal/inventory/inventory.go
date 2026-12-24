package inventory

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/kwl3434/scve/internal/rpmdb"
	"github.com/kwl3434/scve/internal/vulndb"
)

type OS struct{ ID, IDLike, VersionID, VersionCodename, PrettyName string }

// Release suffixes follow https://ossf.github.io/osv-schema/.
// Bucket names: https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt
func (o OS) Ecosystem() (string, bool) {
	if o.ID == "windows" {
		return "Windows:" + o.VersionID, strings.HasPrefix(o.VersionID, "Server ")
	}
	major, minor, _ := strings.Cut(o.VersionID, ".")
	n, err := strconv.Atoi(major)
	if err != nil || n <= 0 {
		return "", false
	}
	switch o.ID {
	case "debian":
		return "Debian:" + major, true
	case "ubuntu":
		if minor != "04" && minor != "10" {
			return "", false
		}
		eco := "Ubuntu:" + o.VersionID
		if n%2 == 0 && minor == "04" {
			eco += ":LTS"
		}
		return eco, true
	case "rocky":
		return "Rocky Linux:" + major, true
	case "almalinux":
		return "AlmaLinux:" + major, true
	case "rhel":
		return "Red Hat:enterprise_linux:" + major, true
	}
	return "", false
}

// ImageEcosystem also names releases that scve reads only inside containers.
// They cannot be hosts: scve has no way to patch or enroll them.
func (o OS) ImageEcosystem() (string, bool) {
	if o.ID == "alpine" {
		major, rest, _ := strings.Cut(o.VersionID, ".")
		minor, _, _ := strings.Cut(rest, ".")
		_, err := strconv.Atoi(major)
		_, err2 := strconv.Atoi(minor)
		return "Alpine:v" + major + "." + minor, err == nil && err2 == nil
	}
	return o.Ecosystem()
}

func ParseOSRelease(r io.Reader) (OS, error) {
	var o OS
	fields := map[string]*string{"ID": &o.ID, "ID_LIKE": &o.IDLike, "VERSION_ID": &o.VersionID, "VERSION_CODENAME": &o.VersionCodename, "PRETTY_NAME": &o.PrettyName}
	s := bufio.NewScanner(r)
	for s.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(s.Text()), "=")
		dst := fields[strings.TrimSpace(k)]
		if !ok || dst == nil {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == v[len(v)-1] {
			switch v[0] {
			case '"':
				v = strings.NewReplacer("\\$", "$", "\\\"", "\"", "\\\\", "\\").Replace(v[1 : len(v)-1])
			case '\'':
				v = v[1 : len(v)-1]
			}
		}
		*dst = v
	}
	return o, s.Err()
}

type Package struct{ Name, Version, Arch, SourceName, SourceVersion, Manager string }

// PackageNames includes both binary and source names used by distro matchers.
func PackageNames(pkgs []Package) map[string]bool {
	names := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		names[p.Name] = true
		if p.SourceName != "" {
			names[p.SourceName] = true
		}
		if p.Manager == "windows" {
			for _, name := range vulndb.WindowsNames {
				names[name] = true
			}
		}
	}
	return names
}

// KernelPackage reports whether a package holds the kernel itself, its modules
// or its headers. A container runs on the kernel of its host, so nothing in
// these packages can be attacked there. Tools built from the same source, such
// as perf, are ordinary programs and not meant.
func KernelPackage(name string) bool {
	switch name {
	case "linux-libc-dev", "linux-image", "linux-headers", "kernel", "kernel-core", "kernel-headers", "kernel-cross-headers":
		return true
	}
	for _, prefix := range []string{"linux-image-", "linux-headers-", "linux-modules-", "linux-kbuild-", "linux-libc-dev-", "kernel-modules", "kernel-devel"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// WithoutKernel returns the packages of an image that can matter in it.
func WithoutKernel(pkgs []Package) []Package {
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if !KernelPackage(p.Name) {
			out = append(out, p)
		}
	}
	return out
}

func (p *Package) defaults() {
	if p.SourceName == "" {
		p.SourceName = p.Name
	}
	if p.SourceVersion == "" {
		p.SourceVersion = p.Version
	}
}

func ParseDpkgStatus(r io.Reader) ([]Package, error) {
	var out []Package
	p := Package{Manager: "dpkg"}
	var installed bool
	flush := func() {
		if installed && p.Name != "" && p.Version != "" {
			p.defaults()
			out = append(out, p)
		}
		p = Package{Manager: "dpkg"}
		installed = false
	}
	s := bufio.NewScanner(r)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		line := s.Text()
		if line == "" {
			flush()
			continue
		}
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			p.Name = v
		case "Status":
			// M1 explicitly excludes all other selections, including hold.
			installed = v == "install ok installed"
		case "Architecture":
			p.Arch = v
		case "Version":
			p.Version = v
		case "Source":
			name, ver, _ := strings.Cut(v, "(")
			p.SourceName = strings.TrimSpace(name)
			p.SourceVersion = strings.TrimSuffix(ver, ")")
		}
	}
	flush()
	return out, s.Err()
}

func (p *Package) sourceRPM(file string) {
	stem, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		stem, ok = strings.CutSuffix(file, ".nosrc.rpm")
	}
	if !ok {
		return
	}
	last := strings.LastIndexByte(stem, '-')
	if last <= 0 {
		return
	}
	split := strings.LastIndexByte(stem[:last], '-')
	if split <= 0 {
		return
	}
	p.SourceName, p.SourceVersion = stem[:split], stem[split+1:]
	if epoch, _, ok := strings.Cut(p.Version, ":"); ok {
		p.SourceVersion = epoch + ":" + p.SourceVersion
	}
}

func ParseRPMList(r io.Reader) ([]Package, error) {
	var out []Package
	s := bufio.NewScanner(r)
	for s.Scan() {
		if strings.TrimSpace(s.Text()) == "" {
			continue
		}
		f := strings.Split(s.Text(), "\t")
		if len(f) != 4 || f[0] == "" || f[1] == "" {
			return nil, os.ErrInvalid
		}
		p := Package{Name: f[0], Version: f[1], Arch: f[2], Manager: "rpm"}
		// ScanLines strips CRLF. Also tolerate padding on exported lists.
		p.sourceRPM(strings.TrimSpace(f[3]))
		p.defaults()
		out = append(out, p)
	}
	return out, s.Err()
}

// Collect reads the packages of a host or a mounted system. Without a list,
// the database of an rpm based system is read from its file.
func Collect(root string, rpmList io.Reader) (OS, []Package, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return OS{}, nil, err
	}
	defer dir.Close()
	o, err := readOS(dir)
	if err != nil {
		return o, nil, err
	}
	if _, ok := o.Ecosystem(); !ok {
		return o, nil, os.ErrInvalid
	}
	pkgs, err := packages(dir, o, rpmList)
	return o, pkgs, err
}

// CollectImage is Collect for the files of a container. A system without a
// package database (an image with one program) has no packages.
func CollectImage(root string) (OS, []Package, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return OS{}, nil, err
	}
	defer dir.Close()
	o, err := readOS(dir)
	if errors.Is(err, os.ErrNotExist) {
		return OS{}, nil, nil
	}
	if err != nil {
		return o, nil, err
	}
	if _, ok := o.ImageEcosystem(); !ok {
		return o, nil, os.ErrInvalid
	}
	pkgs, err := packages(dir, o, nil)
	if errors.Is(err, os.ErrNotExist) {
		return o, nil, nil
	}
	return o, pkgs, err
}

// open refuses anything but files: opening a pipe would wait forever. A
// package list is far smaller than the limit.
func open(dir *os.Root, name string) (io.ReadCloser, error) {
	st, err := dir.Stat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, 1<<30), f}, nil
}

func readOS(dir *os.Root) (OS, error) {
	f, err := open(dir, "etc/os-release")
	if err != nil {
		target, _ := dir.Readlink("etc/os-release")
		if !errors.Is(err, os.ErrNotExist) && target != "/usr/lib/os-release" {
			return OS{}, err
		}
		f, err = open(dir, "usr/lib/os-release")
		if err != nil {
			return OS{}, err
		}
	}
	defer f.Close()
	return ParseOSRelease(f)
}

func packages(dir *os.Root, o OS, rpmList io.Reader) ([]Package, error) {
	switch {
	case o.ID == "debian" || o.ID == "ubuntu":
		return dpkgPackages(dir)
	case o.ID == "alpine":
		f, err := open(dir, "lib/apk/db/installed")
		if errors.Is(err, os.ErrNotExist) {
			f, err = open(dir, "usr/lib/apk/db/installed")
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return ParseApkInstalled(f)
	case rpmList != nil:
		return ParseRPMList(rpmList)
	}
	list, err := rpmdb.Read(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Package, 0, len(list))
	for _, r := range list {
		p := Package{Name: r.Name, Version: r.Version, Arch: r.Arch, Manager: "rpm"}
		p.sourceRPM(r.SourceRPM)
		p.defaults()
		out = append(out, p)
	}
	return out, nil
}

// Images without a shell keep one file for each package in status.d.
func dpkgPackages(dir *os.Root) ([]Package, error) {
	f, err := open(dir, "var/lib/dpkg/status")
	if err == nil {
		defer f.Close()
		return ParseDpkgStatus(f)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	const parts = "var/lib/dpkg/status.d"
	entries, e := fs.ReadDir(dir.FS(), parts)
	if e != nil {
		return nil, err
	}
	var out []Package
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".md5sums") || !entry.Type().IsRegular() {
			continue
		}
		f, err := open(dir, parts+"/"+entry.Name())
		if err != nil {
			return nil, err
		}
		// These files have no Status field.
		pkgs, err := ParseDpkgStatus(io.MultiReader(strings.NewReader("Status: install ok installed\n"), f))
		f.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, pkgs...)
	}
	return out, nil
}

// ParseApkInstalled reads the package database of Alpine Linux.
// https://wiki.alpinelinux.org/wiki/Apk_spec
func ParseApkInstalled(r io.Reader) ([]Package, error) {
	var out []Package
	p := Package{Manager: "apk"}
	flush := func() {
		if p.Name != "" && p.Version != "" {
			p.defaults()
			out = append(out, p)
		}
		p = Package{Manager: "apk"}
	}
	s := bufio.NewScanner(r)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		k, v, _ := strings.Cut(s.Text(), ":")
		switch k {
		case "":
			flush()
		case "P":
			p.Name = v
		case "V":
			p.Version = v
		case "A":
			p.Arch = v
		case "o":
			p.SourceName = v
		}
	}
	flush()
	return out, s.Err()
}
