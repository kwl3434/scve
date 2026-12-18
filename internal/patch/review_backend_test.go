package patch_test

// Regression tests for the first cross review of M3a (backends and target
// selection), with a fake Runner. Nothing here runs apt, dpkg, rpm, dnf, yum
// or systemctl, and nothing uses the network.
//
// Expectations come from docs/spec/m3-patch.md, "Rules added after the first
// review", and from the tools' documented behaviour that the fake Runner
// imitates:
//   - dpkg-deb(1), -f/--field: "If no control-field-names are specified then
//     it will print the whole control file. ... If more than one
//     control-field-name is specified then dpkg-deb will precede each with its
//     field name (and a colon and space)." -W/--show uses --showformat
//     (default "${Package}\t${Version}\n"). https://manpages.debian.org/dpkg-deb.1
//   - rpm(8) query formats: %{TAG}, "(none)" for a missing EPOCH, \t and \n
//     escapes, %|TAG?{present}:{absent}| conditionals. https://rpm.org/docs/
//   - apt.conf(5): -o Dir::Etc::SourceList / Dir::Etc::SourceParts choose the
//     sources apt reads. https://manpages.debian.org/apt.conf.5
//
// Naming: the review findings file could not be read while these tests were
// written, so the tests are named after the spec rule they pin.

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// ---------------------------------------------------------------- fake Runner

type debMeta struct{ Package, Version, Architecture string }

type rpmMeta struct{ Name, Epoch, Version, Release, Arch string }

type rrCall struct {
	Name       string // base name of the command
	Args, Env  []string
	Dir        string
	AptLimited bool     // apt was given its own SourceList and SourceParts
	AptSources string   // text of the sources apt was given
	Scripts    []string // contents of non-.rpm file arguments (dnf/yum shell scripts)
}

// reviewRunner imitates the commands the backends run, from the documented
// output formats. Package files are created by download commands and
// described by dpkg-deb / rpm -qp from debs / rpms.
type reviewRunner struct {
	mu           sync.Mutex
	debs         map[string]debMeta // base file name -> control fields
	rpms         map[string]rpmMeta // base file name -> header
	installedRPM []rpmMeta          // what rpm -qa reports
	downloads    []string           // base names a download command creates
	fetchDir     string             // download target when the command names none
	dnfVersion   string             // output of dnf --version
	calls        []rrCall
}

func (r *reviewRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	base := path.Base(filepath.ToSlash(name))
	c := rrCall{Name: base, Args: slices.Clone(args), Env: slices.Clone(env), Dir: dir}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []byte
	code := 0
	switch base {
	case "apt-get", "apt-cache", "apt":
		c.AptLimited, c.AptSources = aptSourcesOf(args, env)
		if slices.Contains(args, "download") || slices.Contains(args, "--download-only") || slices.Contains(args, "-d") {
			target := aptOptions(args, env)["dir::cache::archives"]
			if target == "" {
				target = dir
			}
			r.createDownloads(target)
		}
	case "dpkg-deb":
		out, code = r.dpkgDeb(args)
	case "rpm":
		out, code = r.rpmQuery(args)
	case "dnf", "dnf5", "yum", "yumdownloader":
		if len(args) > 0 && args[0] == "--version" {
			out = []byte(r.dnfVersion)
			break
		}
		if slices.Contains(args, "config-manager") {
			out = []byte("[corp-baseos]\nenabled = 1\nbaseurl = http://mirror.corp/rocky/9/BaseOS/x86_64/os/\n")
		}
		if base == "yumdownloader" || slices.Contains(args, "download") {
			target := optValue(args, "--destdir")
			if target == "" {
				target = optValue(args, "--downloaddir")
			}
			if target == "" {
				target = dir
			}
			r.createDownloads(target)
		}
		for _, a := range args {
			if strings.HasSuffix(a, ".rpm") || !filepath.IsAbs(a) {
				continue
			}
			if st, err := os.Stat(a); err == nil && st.Mode().IsRegular() {
				if b, err := os.ReadFile(a); err == nil {
					c.Scripts = append(c.Scripts, string(b))
				}
			}
		}
	}
	r.calls = append(r.calls, c)
	return out, nil, code, nil
}

func (r *reviewRunner) callsOf(names ...string) []rrCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []rrCall
	for _, c := range r.calls {
		if slices.Contains(names, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

func (r *reviewRunner) createDownloads(target string) {
	if target == "" {
		target = r.fetchDir
	}
	if target == "" {
		return
	}
	_ = os.MkdirAll(target, 0o755)
	for _, f := range r.downloads {
		p := filepath.Join(target, f)
		if !fileExists(p) {
			_ = os.WriteFile(p, []byte("fake package file\n"), 0o644)
		}
	}
}

// optValue reads "--name=value" or "--name value".
func optValue(args []string, name string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

var aptConfLine = regexp.MustCompile(`(?i)(Dir::Etc::Source(?:List|Parts)|Dir::Cache::Archives)\s+"([^"]*)"`)

// aptOptions collects -o/--option settings and those of an APT_CONFIG file;
// apt option names are case-insensitive.
func aptOptions(args, env []string) map[string]string {
	opts := map[string]string{}
	add := func(kv string) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			opts[strings.ToLower(strings.TrimSpace(k))] = v
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--option") && i+1 < len(args):
			add(args[i+1])
			i++
		case strings.HasPrefix(a, "--option="):
			add(strings.TrimPrefix(a, "--option="))
		case strings.HasPrefix(a, "-o") && len(a) > 2:
			add(a[2:])
		}
	}
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "APT_CONFIG="); ok {
			if b, err := os.ReadFile(v); err == nil {
				for _, m := range aptConfLine.FindAllStringSubmatch(string(b), -1) {
					opts[strings.ToLower(m[1])] = m[2]
				}
			}
		}
	}
	return opts
}

// aptSourcesOf returns whether apt was limited to its own source files and
// the text of those files (read while the command "runs").
func aptSourcesOf(args, env []string) (bool, string) {
	o := aptOptions(args, env)
	list, hasList := o["dir::etc::sourcelist"]
	parts, hasParts := o["dir::etc::sourceparts"]
	if !hasList || !hasParts {
		return false, ""
	}
	var b strings.Builder
	if data, err := os.ReadFile(list); err == nil {
		b.Write(data)
		b.WriteString("\n")
	}
	if parts != "" && parts != "-" {
		if entries, err := os.ReadDir(parts); err == nil {
			for _, en := range entries {
				if data, err := os.ReadFile(filepath.Join(parts, en.Name())); err == nil {
					b.Write(data)
					b.WriteString("\n")
				}
			}
		}
	}
	return true, b.String()
}

var debFieldRef = regexp.MustCompile(`\$\{([^}]+)\}`)

func (r *reviewRunner) dpkgDeb(args []string) ([]byte, int) {
	mode, format, file := "", "${Package}\t${Version}\n", ""
	var fields []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--field":
			mode = "field"
		case a == "-I" || a == "--info":
			mode = "info"
		case a == "-W" || a == "--show":
			mode = "show"
		case strings.HasPrefix(a, "--showformat="):
			format = strings.TrimPrefix(a, "--showformat=")
		case a == "--showformat" && i+1 < len(args):
			format = args[i+1]
			i++
		case strings.HasPrefix(a, "-"):
		case file == "":
			file = a
		default:
			fields = append(fields, a)
		}
	}
	m, ok := r.debs[filepath.Base(file)]
	if !ok || !fileExists(file) {
		return nil, 2
	}
	control := [][2]string{{"Package", m.Package}, {"Version", m.Version}, {"Architecture", m.Architecture}}
	value := func(name string) string {
		name, _, _ = strings.Cut(name, ";") // ${Field;width}
		if strings.EqualFold(name, "binary:Package") {
			return m.Package
		}
		for _, kv := range control {
			if strings.EqualFold(kv[0], name) {
				return kv[1]
			}
		}
		return ""
	}
	whole := func() string {
		var b strings.Builder
		for _, kv := range control {
			b.WriteString(kv[0] + ": " + kv[1] + "\n")
		}
		b.WriteString("Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nDescription: fake\n")
		return b.String()
	}
	switch mode {
	case "field":
		switch len(fields) {
		case 0:
			return []byte(whole()), 0
		case 1:
			return []byte(value(fields[0]) + "\n"), 0
		}
		var b strings.Builder
		for _, kv := range control { // in control file order
			for _, f := range fields {
				if strings.EqualFold(f, kv[0]) {
					b.WriteString(kv[0] + ": " + kv[1] + "\n")
				}
			}
		}
		return []byte(b.String()), 0
	case "info":
		return []byte(whole()), 0
	case "":
		if slices.Contains(args, "--fsys-tarfile") {
			return nil, 0
		}
	case "show":
		s := debFieldRef.ReplaceAllStringFunc(format, func(x string) string { return value(x[2 : len(x)-1]) })
		return []byte(strings.NewReplacer(`\t`, "\t", `\n`, "\n", `\\`, `\`).Replace(s)), 0
	}
	return nil, 2
}

func (r *reviewRunner) rpmQuery(args []string) ([]byte, int) {
	qf := "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n"
	all, pkgFiles := false, false
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--qf" || a == "--queryformat":
			if i+1 < len(args) {
				qf = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--qf="):
			qf = strings.TrimPrefix(a, "--qf=")
		case strings.HasPrefix(a, "--queryformat="):
			qf = strings.TrimPrefix(a, "--queryformat=")
		case a == "--all":
			all = true
		case a == "--package":
			pkgFiles = true
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			if strings.Contains(a, "a") {
				all = true
			}
			if strings.Contains(a, "p") {
				pkgFiles = true
			}
		default:
			files = append(files, a)
		}
	}
	var b strings.Builder
	if all {
		for _, m := range r.installedRPM {
			b.WriteString(rpmFormatQF(qf, m))
		}
		return []byte(b.String()), 0
	}
	if pkgFiles {
		code := 0
		for _, f := range files {
			m, ok := r.rpms[filepath.Base(f)]
			if !ok || !fileExists(f) {
				code = 1
				continue
			}
			b.WriteString(rpmFormatQF(qf, m))
		}
		return []byte(b.String()), code
	}
	return nil, 0
}

var (
	rpmCond = regexp.MustCompile(`%\|([A-Za-z]+)\?\{([^{}]*)\}(?::\{([^{}]*)\})?\|`)
	rpmTag  = regexp.MustCompile(`%-?\d*\{([A-Za-z]+)(?::[A-Za-z]+)?\}`)
)

func rpmFormatQF(qf string, m rpmMeta) string {
	tag := func(name string) (string, bool) {
		evr := m.Version + "-" + m.Release
		if m.Epoch != "" {
			evr = m.Epoch + ":" + evr
		}
		switch strings.ToUpper(name) {
		case "NAME":
			return m.Name, true
		case "EPOCH":
			if m.Epoch == "" {
				return "(none)", false
			}
			return m.Epoch, true
		case "EPOCHNUM":
			if m.Epoch == "" {
				return "0", true
			}
			return m.Epoch, true
		case "VERSION":
			return m.Version, true
		case "RELEASE":
			return m.Release, true
		case "ARCH":
			return m.Arch, true
		case "EVR":
			return evr, true
		case "NVR":
			return m.Name + "-" + m.Version + "-" + m.Release, true
		case "NEVR":
			return m.Name + "-" + evr, true
		case "NVRA":
			return m.Name + "-" + m.Version + "-" + m.Release + "." + m.Arch, true
		case "NEVRA":
			return m.Name + "-" + evr + "." + m.Arch, true
		}
		return "(none)", false
	}
	s := rpmCond.ReplaceAllStringFunc(qf, func(x string) string {
		g := rpmCond.FindStringSubmatch(x)
		if _, ok := tag(g[1]); ok {
			return g[2]
		}
		return g[3]
	})
	s = rpmTag.ReplaceAllStringFunc(s, func(x string) string {
		v, _ := tag(rpmTag.FindStringSubmatch(x)[1])
		return v
	})
	return strings.NewReplacer(`\t`, "\t", `\n`, "\n", `\\`, `\`).Replace(s)
}

// ---------------------------------------------------------------- host trees

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// aptHostRoot: an external one-line entry, an internal one-line entry, a
// disabled internal deb822 entry and a deb822 entry with one internal and one
// external URL.
func aptHostRoot(t *testing.T) string {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/apt/sources.list":                 "deb http://security.ubuntu.com/ubuntu jammy-security main\n",
		"etc/apt/sources.list.d/corp.list":     "deb http://mirror.corp/ubuntu jammy-security main\n",
		"etc/apt/sources.list.d/off.sources":   "Types: deb\nURIs: http://mirror-off.corp/ubuntu\nSuites: jammy-security\nComponents: main\nEnabled: no\n",
		"etc/apt/sources.list.d/mixed.sources": "Types: deb\nURIs: http://mirror-mixed.corp/ubuntu http://archive.ubuntu.com/ubuntu\nSuites: jammy-security\nComponents: main\n",
	})
	return root
}

const yumHostRepo = `[corp-baseos]
name=Corp BaseOS
baseurl=http://mirror.corp/rocky/9/BaseOS/x86_64/os/
enabled=1

[corp-off]
name=Corp AppStream (switched off on this host)
baseurl=http://mirror-off.corp/rocky/9/AppStream/x86_64/os/
enabled=0

[mixed]
name=Extras with an external mirror list
baseurl=http://mirror-mixed.corp/rocky/9/extras/x86_64/os/
mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=extras-9
enabled=1
`

func yumHostRoot(t *testing.T) string {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"etc/yum.repos.d/corp.repo": yumHostRepo})
	return root
}

var (
	corpApt = repo.Repo{Kind: "apt", URL: "http://mirror.corp/ubuntu", Suite: "jammy-security", Components: []string{"main"},
		Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/corp.list"}
	corpYum = repo.Repo{Kind: "yum", URL: "http://mirror.corp/rocky/9/BaseOS/x86_64/os/", Enabled: true, Location: "internal",
		File: "etc/yum.repos.d/corp.repo"}
)

// ---------------------------------------------------------------- sources

// Rule: "Sources come from the host. The allowed repositories are always the
// intersection of the request with the repositories the host itself has
// configured and enabled ..., matched by URL, suite and component. Request
// fields are never written into package-manager configuration as text. A
// repository id (dnf) or source entry (apt) is allowed only if every URL in it
// is allowed. The same restriction applies to planning, installing, ..."
func TestReviewRule_AptSourcesComeFromHost(t *testing.T) {
	cases := []struct {
		name   string
		extra  repo.Repo
		forbid []string
	}{
		{"repository the host does not have",
			repo.Repo{Kind: "apt", URL: "http://evil.corp/ubuntu", Suite: "jammy-security", Components: []string{"main"},
				Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/corp.list"},
			[]string{"evil.corp"}},
		{"request text in the suite",
			repo.Repo{Kind: "apt", URL: "http://mirror.corp/ubuntu", Suite: "jammy-security main\ndeb http://evil.corp/ubuntu jammy",
				Components: []string{"main"}, Enabled: true, Location: "internal"},
			[]string{"evil.corp"}},
		{"entry disabled on the host",
			repo.Repo{Kind: "apt", URL: "http://mirror-off.corp/ubuntu", Suite: "jammy-security", Components: []string{"main"},
				Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/off.sources"},
			[]string{"mirror-off.corp"}},
		{"entry with a URL that is not allowed",
			repo.Repo{Kind: "apt", URL: "http://mirror-mixed.corp/ubuntu", Suite: "jammy-security", Components: []string{"main"},
				Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/mixed.sources"},
			[]string{"mirror-mixed.corp", "archive.ubuntu.com"}},
	}
	targets := []patch.Pkg{{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12"}}
	ops := []struct {
		name string
		do   func(pm patch.PackageManager, s patch.Sources) error
	}{
		{"Refresh", func(pm patch.PackageManager, s patch.Sources) error { return pm.Refresh(context.Background(), s) }},
		{"Plan", func(pm patch.PackageManager, s patch.Sources) error {
			_, err := pm.Plan(context.Background(), s, targets)
			return err
		}},
		{"Install", func(pm patch.PackageManager, s patch.Sources) error {
			return pm.Install(context.Background(), s, targets)
		}},
	}
	for _, c := range cases {
		for _, op := range ops {
			t.Run(c.name+"/"+op.name, func(t *testing.T) {
				root := aptHostRoot(t)
				run := &reviewRunner{}
				s := patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt, c.extra}}
				if err := op.do(patch.NewAptAt(run, root), s); err != nil {
					t.Fatalf("%s with one allowed host repository failed: %v", op.name, err)
				}
				calls := run.callsOf("apt-get", "apt-cache")
				if len(calls) == 0 {
					t.Fatalf("%s ran no apt command", op.name)
				}
				for _, call := range calls {
					if !call.AptLimited {
						t.Errorf("%s %q ran without its own Dir::Etc::SourceList and Dir::Etc::SourceParts", call.Name, call.Args)
						continue
					}
					if !strings.Contains(call.AptSources, "http://mirror.corp/ubuntu") {
						t.Errorf("%s sources lack the allowed host repository:\n%s", call.Name, call.AptSources)
					}
					for _, f := range c.forbid {
						if strings.Contains(call.AptSources, f) {
							t.Errorf("%s sources contain %q:\n%s", call.Name, f, call.AptSources)
						}
					}
				}
			})
		}
	}
}

// dnfRepoArgs reads the repository selection of a dnf/yum command line.
func dnfRepoArgs(args []string) (limited bool, enabled []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(name string) (string, bool) {
			if v, ok := strings.CutPrefix(a, name+"="); ok {
				return v, true
			}
			if a == name && i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		if v, ok := val("--disablerepo"); ok {
			if v == "*" {
				limited = true
			}
			continue
		}
		for _, name := range []string{"--enablerepo", "--repo", "--repoid"} {
			if v, ok := val(name); ok {
				if name != "--enablerepo" {
					limited = true // dnf5 --repo enables only these
				}
				enabled = append(enabled, strings.Split(v, ",")...)
				break
			}
		}
	}
	slices.Sort(enabled)
	return limited, slices.Compact(enabled)
}

func TestReviewRule_DnfReposComeFromHost(t *testing.T) {
	cases := []struct {
		name  string
		extra repo.Repo
	}{
		{"repository disabled on the host", repo.Repo{Kind: "yum", URL: "http://mirror-off.corp/rocky/9/AppStream/x86_64/os/",
			Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}},
		{"repository id with a URL that is not allowed", repo.Repo{Kind: "yum", URL: "http://mirror-mixed.corp/rocky/9/extras/x86_64/os/",
			Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}},
		{"repository the host does not have", repo.Repo{Kind: "yum", URL: "http://evil.corp/rocky/9/os/",
			Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}},
	}
	targets := []patch.Pkg{{Name: "curl", Arch: "x86_64", Version: "0:7.76.1-29.el9"}}
	ops := []struct {
		name string
		do   func(pm patch.PackageManager, s patch.Sources) error
	}{
		{"Refresh", func(pm patch.PackageManager, s patch.Sources) error { return pm.Refresh(context.Background(), s) }},
		{"Plan", func(pm patch.PackageManager, s patch.Sources) error {
			_, err := pm.Plan(context.Background(), s, targets)
			return err
		}},
		{"Install", func(pm patch.PackageManager, s patch.Sources) error {
			return pm.Install(context.Background(), s, targets)
		}},
	}
	for _, yum := range []bool{false, true} {
		tool := "dnf"
		if yum {
			tool = "yum"
		}
		for _, c := range cases {
			for _, op := range ops {
				t.Run(tool+"/"+c.name+"/"+op.name, func(t *testing.T) {
					root := yumHostRoot(t)
					run := &reviewRunner{dnfVersion: "4.14.0\n"}
					s := patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpYum, c.extra}}
					if err := op.do(patch.NewDnfAt(run, yum, root), s); err != nil {
						t.Fatalf("%s with one allowed host repository failed: %v", op.name, err)
					}
					var calls []rrCall
					for _, call := range run.callsOf("dnf", "dnf5", "yum") {
						if len(call.Args) > 0 && call.Args[0] == "--version" {
							continue
						}
						if slices.Contains(call.Args, "config-manager") {
							if !slices.Contains(call.Args, "--cacheonly") || slices.Contains(call.Args, "--disablerepo=*") {
								t.Fatal("invalid repository inspection")
							}
							continue
						}
						calls = append(calls, call)
					}
					if len(calls) == 0 {
						t.Fatalf("%s ran no %s command", op.name, tool)
					}
					for _, call := range calls {
						limited, enabled := dnfRepoArgs(call.Args)
						if !limited {
							t.Errorf("%s %q does not disable the other repositories", call.Name, call.Args)
						}
						if !slices.Equal(enabled, []string{"corp-baseos"}) {
							t.Errorf("%s %q enables %q, want only corp-baseos", call.Name, call.Args, enabled)
						}
					}
				})
			}
		}
	}
}

// ---------------------------------------------------------------- old package files

func pkgIn(ps []patch.Pkg, p patch.Pkg) bool {
	for _, x := range ps {
		if x.Name == p.Name && x.Version == p.Version && (x.Arch == "" || p.Arch == "" || x.Arch == p.Arch) {
			return true
		}
	}
	return false
}

// Rule: "Old package files are accepted only after reading the file's own
// metadata (dpkg-deb -f, rpm -qp) and matching name, arch and full version
// including epoch."
func TestReviewRule_AptFetchAcceptsOnlyMatchingPackageFile(t *testing.T) {
	libssl := patch.Pkg{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.10"}
	libsslFile := "libssl3_3.0.2-0ubuntu1.10_amd64.deb"
	zlib := patch.Pkg{Name: "zlib1g", Arch: "amd64", Version: "1:1.2.11.dfsg-2ubuntu9.2"}
	zlibFile := "zlib1g_1%3a1.2.11.dfsg-2ubuntu9.2_amd64.deb"
	cases := []struct {
		name        string
		want        patch.Pkg
		file        string
		meta        debMeta
		accept      bool
		preexisting bool
	}{
		{"matching", libssl, libsslFile, debMeta{"libssl3", "3.0.2-0ubuntu1.10", "amd64"}, true, false},
		{"matching with epoch", zlib, zlibFile, debMeta{"zlib1g", "1:1.2.11.dfsg-2ubuntu9.2", "amd64"}, true, false},
		{"epoch differs", libssl, libsslFile, debMeta{"libssl3", "1:3.0.2-0ubuntu1.10", "amd64"}, false, false},
		{"epoch missing", zlib, zlibFile, debMeta{"zlib1g", "1.2.11.dfsg-2ubuntu9.2", "amd64"}, false, false},
		{"version differs", libssl, libsslFile, debMeta{"libssl3", "3.0.2-0ubuntu1.9", "amd64"}, false, false},
		{"arch differs", libssl, libsslFile, debMeta{"libssl3", "3.0.2-0ubuntu1.10", "i386"}, false, false},
		{"name differs", libssl, libsslFile, debMeta{"libssl3-dev", "3.0.2-0ubuntu1.10", "amd64"}, false, false},
		{"file already in the directory, metadata differs", libssl, libsslFile, debMeta{"libssl3", "3.0.2-0ubuntu1.9", "amd64"}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := aptHostRoot(t)
			dir := filepath.Join(t.TempDir(), "old")
			run := &reviewRunner{debs: map[string]debMeta{c.file: c.meta}, fetchDir: dir}
			if c.preexisting {
				writeTree(t, dir, map[string]string{c.file: "fake package file\n"})
			} else {
				run.downloads = []string{c.file}
			}
			files, missing, err := patch.NewAptAt(run, root).Fetch(context.Background(), dir, []patch.Pkg{c.want})
			checkFetched(t, run, "dpkg-deb", c.file, c.want, c.accept, files, missing, err)
		})
	}
}

func TestReviewRule_DnfFetchAcceptsOnlyMatchingPackageFile(t *testing.T) {
	curl := patch.Pkg{Name: "curl", Arch: "x86_64", Version: "0:7.76.1-26.el9"}
	curlFile := "curl-7.76.1-26.el9.x86_64.rpm"
	cases := []struct {
		name   string
		meta   rpmMeta
		accept bool
	}{
		{"matching, no epoch in the file", rpmMeta{"curl", "", "7.76.1", "26.el9", "x86_64"}, true},
		{"matching, epoch 0 in the file", rpmMeta{"curl", "0", "7.76.1", "26.el9", "x86_64"}, true},
		{"epoch differs", rpmMeta{"curl", "1", "7.76.1", "26.el9", "x86_64"}, false},
		{"release differs", rpmMeta{"curl", "", "7.76.1", "29.el9", "x86_64"}, false},
		{"arch differs", rpmMeta{"curl", "", "7.76.1", "26.el9", "i686"}, false},
		{"name differs", rpmMeta{"curl-minimal", "", "7.76.1", "26.el9", "x86_64"}, false},
	}
	for _, yum := range []bool{false, true} {
		tool := "dnf"
		if yum {
			tool = "yum"
		}
		for _, c := range cases {
			t.Run(tool+"/"+c.name, func(t *testing.T) {
				root := yumHostRoot(t)
				dir := filepath.Join(t.TempDir(), "old")
				run := &reviewRunner{rpms: map[string]rpmMeta{curlFile: c.meta}, downloads: []string{curlFile}, fetchDir: dir, dnfVersion: "4.14.0\n",
					installedRPM: []rpmMeta{{"curl", "", "7.76.1", "29.el9", "x86_64"}}}
				files, missing, err := patch.NewDnfAt(run, yum, root).Fetch(context.Background(), dir, []patch.Pkg{curl})
				checkFetched(t, run, "rpm", curlFile, curl, c.accept, files, missing, err)
			})
		}
	}
}

func checkFetched(t *testing.T, run *reviewRunner, metaTool, file string, want patch.Pkg, accept bool, files []string, missing []patch.Pkg, err error) {
	t.Helper()
	if accept {
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		if len(files) != 1 || filepath.Base(files[0]) != file || len(missing) != 0 {
			t.Fatalf("Fetch = files %q missing %v, want %s", files, missing, file)
		}
		read := false
		for _, c := range run.callsOf(metaTool) {
			for _, a := range c.Args {
				if filepath.Base(a) == file {
					read = true
				}
			}
		}
		if !read {
			t.Errorf("%s was accepted without reading its metadata (%s)", file, metaTool)
		}
		return
	}
	if len(files) != 0 {
		t.Errorf("Fetch accepted %q although its metadata does not match %s %s %s", files, want.Name, want.Arch, want.Version)
	}
	if err == nil && !pkgIn(missing, want) {
		t.Errorf("Fetch did not report %s %s as missing (missing %v)", want.Name, want.Version, missing)
	}
}

// ---------------------------------------------------------------- dnf4/yum restore

// quotedIn reports whether p appears whole and quoted in one of the scripts.
func quotedIn(scripts []string, p string) bool {
	forms := []string{`"` + p + `"`, `'` + p + `'`, strconv.Quote(p)}
	if !strings.Contains(p, `\`) {
		forms = append(forms, strings.ReplaceAll(p, " ", `\ `))
	}
	for _, s := range scripts {
		for _, f := range forms {
			if strings.Contains(s, f) {
				return true
			}
		}
	}
	return false
}

func firstTransaction(t *testing.T, run *reviewRunner) rrCall {
	t.Helper()
	for _, c := range run.callsOf("dnf", "yum") {
		if len(c.Args) == 0 || c.Args[0] == "--version" {
			continue
		}
		skip := false
		for _, a := range c.Args {
			switch a {
			case "versionlock", "repoquery", "makecache", "download", "list", "info":
				skip = true
			}
		}
		if !skip {
			return c
		}
	}
	t.Fatalf("Restore ran no dnf/yum transaction; calls %+v", run.calls)
	return rrCall{}
}

// Rule: "Restore for dnf4/yum passes all local files in the first transaction
// command and never builds a command string from unquoted paths."
func TestReviewRule_DnfRestorePathsAreNeverUnquoted(t *testing.T) {
	for _, yum := range []bool{false, true} {
		tool := "dnf4"
		if yum {
			tool = "yum"
		}
		installed := []rpmMeta{{"curl", "", "7.76.1", "29.el9", "x86_64"}, {"libcurl-common", "", "7.76.1", "29.el9", "x86_64"}}
		t.Run(tool+"/paths with spaces", func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "old files", "tx 1")
			f1, f2 := "curl-7.76.1-26.el9.x86_64.rpm", "libcurl-compat-7.76.1-26.el9.x86_64.rpm"
			writeTree(t, dir, map[string]string{f1: "rpm\n", f2: "rpm\n"})
			run := &reviewRunner{dnfVersion: "4.14.0\n", installedRPM: installed, rpms: map[string]rpmMeta{
				f1: {"curl", "", "7.76.1", "26.el9", "x86_64"},
				f2: {"libcurl-compat", "", "7.76.1", "26.el9", "x86_64"},
			}}
			paths := []string{filepath.Join(dir, f1), filepath.Join(dir, f2)}
			err := patch.NewDnfAt(run, yum, yumHostRoot(t)).Restore(context.Background(), paths,
				[]patch.Pkg{{Name: "libcurl-common", Arch: "x86_64", Version: "0:7.76.1-29.el9"}})
			if err != nil {
				t.Fatalf("Restore with spaces in the paths: %v", err)
			}
			tc := firstTransaction(t, run)
			for _, p := range paths {
				abs, _ := filepath.Abs(p)
				if !slices.Contains(tc.Args, abs) && !quotedIn(tc.Scripts, abs) {
					t.Errorf("%q is not passed whole in the first transaction command %s %q (scripts %q)", abs, tc.Name, tc.Args, tc.Scripts)
				}
			}
		})
		t.Run(tool+"/path with a newline", func(t *testing.T) {
			dir := t.TempDir()
			good := "curl-7.76.1-26.el9.x86_64.rpm"
			writeTree(t, dir, map[string]string{good: "rpm\n"})
			bad := filepath.Join(dir, "x.rpm\nremove glibc")
			run := &reviewRunner{dnfVersion: "4.14.0\n", installedRPM: installed, rpms: map[string]rpmMeta{
				good: {"curl", "", "7.76.1", "26.el9", "x86_64"},
			}}
			err := patch.NewDnfAt(run, yum, yumHostRoot(t)).Restore(context.Background(), []string{filepath.Join(dir, good), bad}, nil)
			if err != nil {
				t.Logf("Restore refused the path: %v", err)
			}
			for _, c := range run.callsOf("dnf", "yum") {
				for i, a := range c.Args {
					if a == "remove" && i+1 < len(c.Args) && c.Args[i+1] == "glibc" {
						t.Errorf("a path became the command %q", c.Args)
					}
				}
				for _, s := range c.Scripts {
					for _, line := range strings.Split(s, "\n") {
						if strings.HasPrefix(strings.TrimSpace(line), "remove glibc") {
							t.Errorf("a path became the %s shell command %q; script:\n%s", c.Name, line, s)
						}
					}
				}
			}
		})
	}
}

// ---------------------------------------------------------------- target selection

// Rule: "Debian source groups: all binaries of a source move to one common
// source version; if no common fixing version is offered, the whole group is
// needs-import."
func TestReviewRule_SourceGroupMovesToOneCommonVersion(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	const mirror = "http://mirror.corp.example/ubuntu"
	installed := []inventory.Package{
		{Name: "libssl3", Version: "3.0.2-0ubuntu1.10", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
		{Name: "openssl", Version: "3.0.2-0ubuntu1.10", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
	}
	findings := []match.Finding{{Package: "libssl3", Source: "openssl", ID: "CVE-2026-1", FixedVersion: "3.0.2-0ubuntu1.11"}}

	t.Run("no common fixing version", func(t *testing.T) {
		offers := []patch.Offer{
			{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12", Repo: mirror},
			{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.13", Repo: mirror},
		}
		targets, skipped := patch.SelectTargets(eco, findings, installed, offers)
		for _, tg := range targets {
			t.Errorf("target %s=%s chosen although the source group has no common version", tg.Pkg.Name, tg.Pkg.Version)
		}
		found := false
		for _, s := range skipped {
			if s.ID == "CVE-2026-1" && s.Reason == "needs-import" {
				found = true
			}
		}
		if !found {
			t.Errorf("skipped %+v, want CVE-2026-1 as needs-import", skipped)
		}
	})
	t.Run("lowest common version", func(t *testing.T) {
		offers := []patch.Offer{
			{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12", Repo: mirror},
			{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.13", Repo: mirror},
			{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.13", Repo: mirror},
		}
		targets, _ := patch.SelectTargets(eco, findings, installed, offers)
		var got []string
		for _, tg := range targets {
			got = append(got, tg.Pkg.Name+"="+tg.Pkg.Version)
		}
		sameSet(t, "targets", got, []string{"libssl3=3.0.2-0ubuntu1.13", "openssl=3.0.2-0ubuntu1.13"})
	})
}
