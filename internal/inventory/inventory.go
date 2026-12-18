package inventory

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

type OS struct{ ID, IDLike, VersionID, VersionCodename, PrettyName string }

// Release suffixes follow https://ossf.github.io/osv-schema/.
// Bucket names: https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt
func (o OS) Ecosystem() (string, bool) {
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
	}
	return names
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

func Collect(root string, rpmList io.Reader) (OS, []Package, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return OS{}, nil, err
	}
	defer dir.Close()
	f, err := dir.Open("etc/os-release")
	if err != nil {
		target, _ := dir.Readlink("etc/os-release")
		if !errors.Is(err, os.ErrNotExist) && target != "/usr/lib/os-release" {
			return OS{}, nil, err
		}
		f, err = dir.Open("usr/lib/os-release")
		if err != nil {
			return OS{}, nil, err
		}
	}
	defer f.Close()
	o, err := ParseOSRelease(f)
	if err != nil {
		return o, nil, err
	}
	if _, ok := o.Ecosystem(); !ok {
		return o, nil, os.ErrInvalid
	}
	var pkgs []Package
	if o.ID == "debian" || o.ID == "ubuntu" {
		status, err := dir.Open("var/lib/dpkg/status")
		if err != nil {
			return o, nil, err
		}
		defer status.Close()
		pkgs, err = ParseDpkgStatus(status)
		return o, pkgs, err
	}
	if rpmList == nil {
		return o, nil, os.ErrInvalid
	}
	pkgs, err = ParseRPMList(rpmList)
	return o, pkgs, err
}
