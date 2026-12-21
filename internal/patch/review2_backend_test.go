package patch_test

// Regression tests for the second cross review of M3a (backends, and the
// engine on top of a real backend), named after the finding numbers. A fake
// Runner imitates the tools from their documented output formats; nothing
// runs apt, dpkg, rpm, dnf, yum or systemctl, and nothing uses the network.
//
// Expectations come from docs/spec/m3-patch.md, "Rules added after the second
// review" (and the first), and from the documentation the findings cite:
//   - dpkg-query(1): ${binary:Package} "contains the binary package name with
//     a possible architecture qualifier like libc6:amd64"; ${Architecture};
//     db:Status-Abbrev "U = Unpacked", "F = Half-configured".
//     https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html
//   - dpkg-deb(1): -f "Extracts control file information"; --fsys-tarfile
//     reads the filesystem tree (data.tar) to the end.
//     https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html
//   - DNF5 versionlock(8): "The package name specification supports the same
//     glob pattern matching as the shell." ([!x] negation)
//   - DNF5 repoquery format output (repoqueryformat.cpp): only "\n" is turned
//     into a newline; each formatted line is printed with fmt::print("{}",
//     line), so values without "\n" run together.
//   - DNF5 needs-restarting: "Warning: The following services should not be
//     restarted but require a reboot:" (on stderr).
//   - DNF5 config-manager(8): "The original repository configuration file is
//     not changed." Overrides live in /etc/dnf/repos.override.d/.
//   - sources.list(5): "The filenames may only contain letters (a-z and A-Z),
//     digits (0-9), underscore (_), hyphen (-) and period (.) characters."
//   - apt-transport-http(1): "Acquire::http::AllowRedirect controls whether
//     APT will follow redirects, which is enabled by default."

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// ---------------------------------------------------------------- dpkg rows

type dpkgRec struct {
	BinaryPackage, Package, Arch, Version string
	Status                                string // want and status letters, e.g. "ii", "iU"
}

func dpkgRow(name, arch, version, status string, multiArchSame bool) dpkgRec {
	bin := name
	if multiArchSame {
		bin += ":" + arch
	}
	return dpkgRec{BinaryPackage: bin, Package: name, Arch: arch, Version: version, Status: status}
}

// dpkgRows are rows with an arch-qualified ${binary:Package} (as for
// Multi-Arch: same packages), so the arch is known whether a backend reads
// ${binary:Package} or ${Architecture}; the tests that use them are about
// something else.
func dpkgRows(ps []patch.Pkg, status string) []dpkgRec {
	var out []dpkgRec
	for _, p := range ps {
		out = append(out, dpkgRow(p.Name, p.Arch, p.Version, status, true))
	}
	return out
}

// loadDpkgRecords reads testdata/dpkg-query-records.txt.
func loadDpkgRecords(t *testing.T) []dpkgRec {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "dpkg-query-records.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out []dpkgRec
	s := bufio.NewScanner(strings.NewReader(strings.ReplaceAll(string(b), "\r\n", "\n")))
	for s.Scan() {
		line := s.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			t.Fatalf("testdata/dpkg-query-records.txt: %d tab-separated fields in %q, want 5", len(f), line)
		}
		out = append(out, dpkgRec{BinaryPackage: f[0], Package: f[1], Arch: f[2], Version: f[3], Status: strings.TrimSpace(f[4])})
	}
	return out
}

var dpkgWant = map[byte]string{'u': "unknown", 'i': "install", 'h': "hold", 'r': "deinstall", 'p': "purge"}
var dpkgStatus = map[byte]string{'n': "not-installed", 'c': "config-files", 'H': "half-installed", 'U': "unpacked",
	'F': "half-configured", 'W': "triggers-awaited", 't': "triggers-pending", 'i': "installed"}

var dpkgFieldRef = regexp.MustCompile(`\$\{([^}]+)\}`)

// renderDpkgQuery prints rows the way dpkg-query -W -f=format does.
func renderDpkgQuery(format string, rows []dpkgRec, twoLetter bool) string {
	var b strings.Builder
	for _, r := range rows {
		value := func(name string) string {
			name, _, _ = strings.Cut(name, ";") // ${field;width}
			abbrev := r.Status
			if !twoLetter {
				abbrev += " " // no error flag
			}
			switch strings.ToLower(name) {
			case "binary:package":
				return r.BinaryPackage
			case "package":
				return r.Package
			case "architecture":
				return r.Arch
			case "version":
				return r.Version
			case "db:status-abbrev":
				return abbrev
			case "db:status-want":
				return dpkgWant[r.Status[0]]
			case "db:status-status":
				return dpkgStatus[r.Status[1]]
			case "db:status-eflag":
				return "ok"
			case "status":
				return dpkgWant[r.Status[0]] + " ok " + dpkgStatus[r.Status[1]]
			}
			return ""
		}
		line := dpkgFieldRef.ReplaceAllStringFunc(format, func(x string) string { return value(x[2 : len(x)-1]) })
		b.WriteString(strings.NewReplacer(`\t`, "\t", `\n`, "\n", `\\`, `\`).Replace(line))
	}
	return b.String()
}

// ---------------------------------------------------------------- dnf data

type rqPkg struct {
	Name, Epoch, Version, Release, Arch, Repo string
	Size                                      uint64
}

func (p rqPkg) nevra() string {
	return p.Name + "-" + p.Epoch + ":" + p.Version + "-" + p.Release + "." + p.Arch
}

var dnfTag = regexp.MustCompile(`%\{([A-Za-z_]+)\}`)

// dnf5Format formats one package like DNF5's repoquery --queryformat: tags
// are replaced and only the "\n" escape becomes a newline.
func dnf5Format(qf string, p rqPkg) string {
	s := dnfTag.ReplaceAllStringFunc(qf, func(x string) string {
		switch strings.ToLower(x[2 : len(x)-1]) {
		case "name":
			return p.Name
		case "epoch":
			return p.Epoch
		case "version":
			return p.Version
		case "release":
			return p.Release
		case "arch":
			return p.Arch
		case "repoid", "repo_id":
			return p.Repo
		case "downloadsize", "download_size", "packagesize", "size":
			return fmt.Sprint(p.Size)
		case "evr":
			if p.Epoch == "0" {
				return p.Version + "-" + p.Release
			}
			return p.Epoch + ":" + p.Version + "-" + p.Release
		case "full_nevra":
			return p.nevra()
		case "nevra":
			if p.Epoch == "0" {
				return p.Name + "-" + p.Version + "-" + p.Release + "." + p.Arch
			}
			return p.nevra()
		}
		return ""
	})
	return strings.ReplaceAll(s, `\n`, "\n")
}

type iniSection struct {
	id, file string
	kv       map[string]string
}

func parseINI(b []byte, file string) []iniSection {
	var out []iniSection
	for _, raw := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			out = append(out, iniSection{id: line[1 : len(line)-1], file: file, kv: map[string]string{}})
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && len(out) > 0 {
			out[len(out)-1].kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

// effectiveRepos is the repository configuration dnf applies: the .repo files
// and then the drop-in overrides of /etc/dnf/repos.override.d (dnf5
// config-manager writes there and leaves the .repo files unchanged).
func effectiveRepos(root string) []iniSection {
	var repos []iniSection
	read := func(dir string) [][]iniSection {
		entries, _ := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		var out [][]iniSection
		for _, en := range entries {
			if en.IsDir() || !strings.HasSuffix(en.Name(), ".repo") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir), en.Name()))
			if err == nil {
				out = append(out, parseINI(b, "/"+dir+"/"+en.Name()))
			}
		}
		return out
	}
	for _, secs := range read("etc/yum.repos.d") {
		repos = append(repos, secs...)
	}
	for _, secs := range read("etc/dnf/repos.override.d") {
		for _, o := range secs {
			for i := range repos {
				if ok, _ := path.Match(o.id, repos[i].id); ok {
					for k, v := range o.kv {
						repos[i].kv[k] = v
					}
				}
			}
		}
	}
	return repos
}

func repoEnabled(s iniSection) bool {
	switch strings.ToLower(s.kv["enabled"]) {
	case "0", "no", "false", "off":
		return false
	}
	return true
}

// ---------------------------------------------------------------- fake Runner

type r2Call struct {
	Name      string
	Args, Env []string
	Dir       string
}

type r2Out struct {
	stdout, stderr string
	code           int
}

// r2Runner imitates the commands from their documented output formats.
type r2Runner struct {
	mu        sync.Mutex
	calls     []r2Call
	missing   map[string]bool // commands that are not installed
	root      string          // host root for the effective dnf repository view
	dpkg      []dpkgRec
	twoLetter bool
	debs      map[string]debMeta // base file name -> control fields
	truncated map[string]bool    // base file names whose data.tar is cut short

	dnfVersion  string
	versionlock string
	repoq       []rqPkg
	restartS    r2Out // needs-restarting -s
	restartR    r2Out // needs-restarting -r
}

func (r *r2Runner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	base := path.Base(filepath.ToSlash(name))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, r2Call{Name: base, Args: slices.Clone(args), Env: slices.Clone(env), Dir: dir})
	if r.missing[base] {
		return nil, nil, -1, fmt.Errorf("exec: %q: executable file not found in $PATH", base)
	}
	o := r.run(base, args)
	return []byte(o.stdout), []byte(o.stderr), o.code, nil
}

func (r *r2Runner) run(base string, args []string) r2Out {
	has := func(words ...string) bool {
		for _, w := range words {
			if slices.Contains(args, w) {
				return true
			}
		}
		return false
	}
	switch base {
	case "dnf", "dnf5", "yum":
		switch {
		case len(args) > 0 && args[0] == "--version":
			return r2Out{stdout: r.dnfVersion}
		case has("needs-restarting"):
			return r.needsRestarting(args)
		case has("versionlock"):
			return r2Out{stdout: r.versionlock}
		case has("repoquery"):
			return r.repoquery(args)
		case slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }):
			return r.dumpRepoConfig(args)
		case has("repolist", "repoinfo") || has("repo") && has("info", "list"):
			return r.repoInfo(args)
		}
	case "needs-restarting":
		return r.needsRestarting(args)
	case "dpkg-query":
		return r.dpkgQuery(args)
	case "dpkg-deb":
		return r.dpkgDeb(args)
	case "dpkg":
		if has("--audit", "-C") {
			return r.dpkgAudit()
		}
	case "systemctl":
		if len(args) > 0 && args[0] == "is-active" {
			var b strings.Builder
			for _, a := range args[1:] {
				if !strings.HasPrefix(a, "-") {
					b.WriteString("inactive\n")
				}
			}
			return r2Out{stdout: b.String(), code: 3}
		}
	}
	return r2Out{}
}

func (r *r2Runner) callsOf(names ...string) []r2Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []r2Call
	for _, c := range r.calls {
		if slices.Contains(names, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

func (r *r2Runner) needsRestarting(args []string) r2Out {
	switch {
	case slices.Contains(args, "-r") || slices.Contains(args, "--reboothint"):
		return r.restartR
	case slices.Contains(args, "-s") || slices.Contains(args, "--services"):
		return r.restartS
	}
	return r2Out{}
}

func (r *r2Runner) dpkgQuery(args []string) r2Out {
	format, ok := dpkgFormat(args)
	if !ok {
		format = `${binary:Package}\t${Version}\n`
	}
	var names []string
	skip := false
	for _, a := range args {
		switch {
		case skip:
			skip = false
		case a == "-f" || a == "--showformat":
			skip = true
		case strings.HasPrefix(a, "-"):
		default:
			names = append(names, a)
		}
	}
	rows := r.dpkg
	if len(names) > 0 {
		rows = nil
		for _, row := range r.dpkg {
			if slices.Contains(names, row.Package) || slices.Contains(names, row.BinaryPackage) {
				rows = append(rows, row)
			}
		}
	}
	return r2Out{stdout: renderDpkgQuery(format, rows, r.twoLetter)}
}

// dpkgAudit prints what dpkg --audit reports for unfinished packages.
func (r *r2Runner) dpkgAudit() r2Out {
	var b strings.Builder
	for _, row := range r.dpkg {
		switch row.Status[1] {
		case 'U':
			b.WriteString("The following packages have been unpacked but not yet configured.\n" +
				"They must be configured using dpkg --configure or the configure\nmenu option in dselect for them to work:\n")
		case 'F', 'H', 'W', 't':
			b.WriteString("The following packages are only half configured, probably due to problems\n" +
				"configuring them the first time.  The configuration should be retried using\n" +
				"dpkg --configure <package> or the configure menu option in dselect:\n")
		default:
			continue
		}
		fmt.Fprintf(&b, " %-20s fake package %s\n\n", row.Package, row.Package)
	}
	if b.Len() == 0 {
		return r2Out{}
	}
	return r2Out{stdout: b.String(), code: 1}
}

var dpkgDebModes = map[string]bool{
	"-f": true, "--field": true, "-I": true, "--info": true, "-W": true, "--show": true, "-e": true, "--control": true,
	"--ctrl-tarfile": true, "--fsys-tarfile": true, "-c": true, "--contents": true, "-x": true, "--extract": true,
	"-X": true, "--vextract": true, "-R": true, "--raw-extract": true,
}

func (r *r2Runner) dpkgDeb(args []string) r2Out {
	mode, format := "", "${Package}\t${Version}\n"
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--showformat="):
			format = strings.TrimPrefix(a, "--showformat=")
		case a == "--showformat" && i+1 < len(args):
			format = args[i+1]
			i++
		case dpkgDebModes[a]:
			if mode == "" {
				mode = a
			}
		case strings.HasPrefix(a, "-"):
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 {
		return r2Out{stderr: "dpkg-deb: error: --" + mode + " needs a .deb filename argument\n", code: 2}
	}
	file := rest[0]
	m, ok := r.debs[filepath.Base(file)]
	if !ok || !fileExists(file) {
		return r2Out{stderr: "dpkg-deb: error: failed to read archive '" + file + "': No such file or directory\n", code: 2}
	}
	control := [][2]string{{"Package", m.Package}, {"Version", m.Version}, {"Architecture", m.Architecture}}
	value := func(name string) string {
		name, _, _ = strings.Cut(name, ";")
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
		return b.String() + "Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nDescription: fake\n"
	}
	switch mode {
	case "-f", "--field":
		fields := rest[1:]
		switch len(fields) {
		case 0:
			return r2Out{stdout: whole()}
		case 1:
			return r2Out{stdout: value(fields[0]) + "\n"}
		}
		var b strings.Builder
		for _, kv := range control {
			for _, f := range fields {
				if strings.EqualFold(f, kv[0]) {
					b.WriteString(kv[0] + ": " + kv[1] + "\n")
				}
			}
		}
		return r2Out{stdout: b.String()}
	case "-I", "--info", "-e", "--control", "--ctrl-tarfile":
		return r2Out{stdout: whole()}
	case "-W", "--show":
		s := debFieldRef.ReplaceAllStringFunc(format, func(x string) string { return value(x[2 : len(x)-1]) })
		return r2Out{stdout: strings.NewReplacer(`\t`, "\t", `\n`, "\n", `\\`, `\`).Replace(s)}
	}
	// Every other mode reads data.tar to the end.
	if r.truncated[filepath.Base(file)] {
		return r2Out{stderr: "dpkg-deb (subprocess): decompressing archive '" + file + "' (size=4096) member 'data.tar.xz': lzma error: unexpected end of input\n" +
			"dpkg-deb: error: <decompress> subprocess returned error exit status 2\n", code: 2}
	}
	return r2Out{stdout: "drwxr-xr-x root/root         0 2026-01-01 00:00 ./\n"}
}

func (r *r2Runner) repoquery(args []string) r2Out {
	qf := optValue(args, "--queryformat")
	if qf == "" {
		qf = optValue(args, "--qf")
	}
	if qf == "" {
		qf = `%{full_nevra}\n`
	}
	var specs []string
	skip := false
	for _, a := range args {
		switch {
		case skip:
			skip = false
		case a == "--qf" || a == "--queryformat":
			skip = true
		case strings.HasPrefix(a, "-") || a == "repoquery":
		default:
			specs = append(specs, a)
		}
	}
	lines := map[string]bool{} // DNF5 prints a sorted set of formatted lines
	for _, p := range r.repoq {
		if len(specs) == 0 || slices.ContainsFunc(specs, func(s string) bool {
			return s == p.Name || s == p.nevra() || s == p.Name+"-"+p.Version+"-"+p.Release+"."+p.Arch || s == p.Name+"."+p.Arch
		}) {
			lines[dnf5Format(qf, p)] = true
		}
	}
	keys := make([]string, 0, len(lines))
	for k := range lines {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return r2Out{stdout: strings.Join(keys, "")}
}

func (r *r2Runner) dumpRepoConfig(args []string) r2Out {
	var want []string
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--dump-repo-config="); ok {
			want = append(want, strings.Split(v, ",")...)
		}
	}
	var b strings.Builder
	for _, s := range effectiveRepos(r.root) {
		match := len(want) == 0
		for _, w := range want {
			if ok, _ := path.Match(w, s.id); ok {
				match = true
			}
		}
		if !match {
			continue
		}
		kv := map[string]string{"enabled": "1", "baseurl": "", "mirrorlist": "", "metalink": "", "gpgkey": "", "gpgcheck": "0"}
		for k, v := range s.kv {
			kv[k] = v
		}
		if !repoEnabled(s) {
			kv["enabled"] = "0"
		}
		fmt.Fprintf(&b, "[%s]\n", s.id)
		keys := make([]string, 0, len(kv))
		for k := range kv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, kv[k])
		}
		b.WriteString("\n")
	}
	return r2Out{stdout: b.String()}
}

func (r *r2Runner) repoInfo(args []string) r2Out {
	all, disabled := slices.Contains(args, "--all"), slices.Contains(args, "--disabled")
	five := strings.Contains(strings.ToLower(r.dnfVersion), "dnf5")
	var b strings.Builder
	for _, s := range effectiveRepos(r.root) {
		on := repoEnabled(s)
		if !all && (disabled == on) {
			continue
		}
		status := "enabled"
		if !on {
			status = "disabled"
		}
		if five {
			fmt.Fprintf(&b, "Repo ID              : %s\nName                 : %s\nStatus               : %s\n", s.id, s.kv["name"], status)
			fmt.Fprintf(&b, "Base URL             : %s\nMirrorlist           : %s\nMetalink             : %s\n", s.kv["baseurl"], s.kv["mirrorlist"], s.kv["metalink"])
			fmt.Fprintf(&b, "GPG Keys             : %s\nConfig file          : %s\n\n", s.kv["gpgkey"], s.file)
			continue
		}
		fmt.Fprintf(&b, "Repo-id            : %s\nRepo-name          : %s\nRepo-status        : %s\n", s.id, s.kv["name"], status)
		if v := s.kv["baseurl"]; v != "" {
			fmt.Fprintf(&b, "Repo-baseurl       : %s\n", v)
		}
		if v := s.kv["mirrorlist"]; v != "" {
			fmt.Fprintf(&b, "Repo-mirrors       : %s\n", v)
		}
		if v := s.kv["metalink"]; v != "" {
			fmt.Fprintf(&b, "Repo-metalink      : %s\n", v)
		}
		fmt.Fprintf(&b, "Repo-filename      : %s\n\n", s.file)
	}
	return r2Out{stdout: b.String()}
}

const dnf5Version = "dnf5 version 5.2.6.2\ndnf5 plugin API version 2.0\nlibdnf5 version 5.2.6.2\nlibdnf5 plugin API version 2.1\n"

// ---------------------------------------------------------------- engine on a backend

// backendEnv is a test env whose engine uses pm instead of the fake package
// manager (the fake Services, Prober and clock stay).
func backendEnv(t *testing.T, pm patch.PackageManager) *env {
	e := newEnv(t)
	e.eng.PM = pm
	e.eng.ConfigPath = filepath.Join(t.TempDir(), "checks.json") // missing: no local checks
	return e
}

// ------------------------------------------------- 6: DNF5 versionlock globs

// Finding 6: DNF5 versionlock names were matched with path.Match, whose
// negation is "[^x]", so "ba[!x]h" missed bash. Rule: "DNF5 versionlock
// patterns follow shell glob rules ([!x] negation)."
func TestReview2_06_Dnf5VersionlockUsesShellGlob(t *testing.T) {
	for _, c := range []struct {
		pattern string
		held    bool
	}{
		{"ba[!x]h", true},
		{"ba[!s]h", false},
		{"[!b]ash", false},
		{"b?s[a-z]", true},
	} {
		t.Run(c.pattern, func(t *testing.T) {
			run := &r2Runner{dnfVersion: dnf5Version,
				versionlock: "# Added by 'versionlock add' command on 2026-12-01 10:00:00\nPackage name: " + c.pattern + "\nevr = 5.2-1\n"}
			e := backendEnv(t, patch.NewDnfAt(run, false, t.TempDir()))
			r := patch.Request{Targets: []patch.Pkg{pkg("bash", "x86_64", "0:5.3-1")}, Origin: "cli"}
			tx, err := e.plan(r)
			if c.held && tx.Reason != patch.ReasonHeld {
				t.Errorf("lock %q with evr 5.2-1 and target bash 0:5.3-1: state %q reason %q (err %v), want refused as held", c.pattern, tx.State, tx.Reason, err)
			}
			if !c.held && tx.Reason == patch.ReasonHeld {
				t.Errorf("lock %q does not name bash but the target was refused as held", c.pattern)
			}
		})
	}
}

// ------------------------------------------------- 12: full check of old debs

// Finding 12: an old journal's .deb without a recorded hash was accepted after
// dpkg-deb -f alone, which reads only control.tar. Rule: ".deb files are
// checked with dpkg-deb --fsys-tarfile read to the end (or equivalent full
// integrity check)". A file whose data.tar is truncated must never be given
// to the package manager.
func TestReview2_12_OldDebWithoutHashIsCheckedCompletely(t *testing.T) {
	const id = "20261218T000000Z-olddeb"
	foo1, foo2 := pkg("foo", "amd64", "1"), pkg("foo", "amd64", "2")
	run := &r2Runner{
		dpkg:      append(dpkgRows(debianInitial(), "ii"), dpkgRow("foo", "amd64", "2", "ii", true)),
		debs:      map[string]debMeta{"foo_1_amd64.deb": {"foo", "1", "amd64"}},
		truncated: map[string]bool{"foo_1_amd64.deb": true},
	}
	e := backendEnv(t, patch.NewAptAt(run, aptHostRoot(t)))
	old := e.seedOldFile(id, foo1)
	if filepath.Base(old) != "foo_1_amd64.deb" {
		t.Fatalf("seeded %s, want foo_1_amd64.deb", old)
	}
	tx := patch.Tx{
		ID: id, State: "done",
		Request:  patch.Request{Targets: []patch.Pkg{foo2}, Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt}}, Origin: "cli"},
		Plan:     []patch.Change{chg("foo", "amd64", "1", "2")},
		Snapshot: append(debianInitial(), foo1),
		Diff:     []patch.Change{chg("foo", "amd64", "1", "2")},
		OldFiles: []string{old},
		Events: []patch.Event{
			{Time: t0.Add(-2 * time.Hour), Step: "checking-before", Status: "started"},
			{Time: t0.Add(-time.Hour), Step: "done", Status: "passed"},
		},
	}
	writeJournal(t, e.dir, tx) // no digests: the journal predates the hashes
	got, err := e.rollback(id)
	for _, c := range run.calls {
		if c.Name == "dpkg-deb" {
			continue
		}
		for _, a := range c.Args {
			if filepath.Base(a) == "foo_1_amd64.deb" {
				t.Errorf("%s %q was given the old .deb whose data.tar is truncated", c.Name, c.Args)
			}
		}
	}
	if got.State == "rolled-back" {
		t.Errorf("manual rollback ended rolled-back with a truncated old package file (err %v)", err)
	}
}

// ------------------------------------------------- 30: dnf5 queries take no lock

// Finding 30: DNF5 commands that load the system repository create its lock
// file (O_CREAT), even in a preview. Rule: "dnf5 queries run with
// --setopt=cachedir=<temp dir> or are replaced by rpm/metadata reads so no
// lock file is created."
func TestReview2_30_Dnf5QueriesCreateNoLockFile(t *testing.T) {
	run := &r2Runner{dnfVersion: dnf5Version, repoq: []rqPkg{{"curl", "0", "7.76.1", "29.el9", "x86_64", "corp-baseos", 1 << 20}}}
	pm := patch.NewDnfAt(run, false, t.TempDir())
	ctx := context.Background()
	curl := pkg("curl", "x86_64", curlNew)
	if _, err := pm.Plan(ctx, patch.Sources{}, []patch.Pkg{curl}); err != nil {
		t.Logf("Plan: %v", err)
	}
	if l, ok := pm.(patch.Lister); ok {
		if _, err := l.Available(ctx, patch.Sources{}, []string{"curl"}); err != nil {
			t.Logf("Available: %v", err)
		}
	}
	if s, ok := pm.(interface {
		DownloadSize(context.Context, patch.Sources, []patch.Pkg) (uint64, error)
	}); ok {
		if _, err := s.DownloadSize(ctx, patch.Sources{}, []patch.Pkg{curl}); err != nil {
			t.Logf("DownloadSize: %v", err)
		}
	}
	queries := []string{"repoquery", "install", "makecache", "list", "info", "repo", "repolist", "check-upgrade", "upgrade", "download"}
	for _, c := range run.callsOf("dnf", "dnf5") {
		if !slices.ContainsFunc(c.Args, func(a string) bool { return slices.Contains(queries, a) }) {
			continue
		}
		dir := ""
		for _, a := range c.Args {
			if v, ok := strings.CutPrefix(a, "--setopt=cachedir="); ok {
				dir = v
			}
		}
		if dir == "" || strings.HasPrefix(filepath.ToSlash(dir), "/var/cache") {
			t.Errorf("dnf5 query %s %q runs without --setopt=cachedir=<temp dir>; it may create the system repository lock file", c.Name, c.Args)
		}
	}
}

// ------------------------------------------------- 41: explicit architecture

// Finding 41: native packages came back from Installed with an empty arch
// (${binary:Package} has no qualifier for them), and an empty arch matched any
// requested arch. Rule: "Architecture is always explicit: installed lists
// carry ${Architecture}".
func TestReview2_41_AptInstalledCarriesArchitecture(t *testing.T) {
	run := &r2Runner{dpkg: []dpkgRec{
		dpkgRow("foo", "amd64", "2", "ii", false),
		dpkgRow("libc6", "i386", "2.35-0ubuntu3.8", "ii", true),
		dpkgRow("libc6", "amd64", "2.35-0ubuntu3.8", "ii", true),
		dpkgRow("tzdata", "all", "2024a-0ubuntu0.22.04", "ii", false),
	}}
	got, err := patch.NewApt(run).Installed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, p := range got {
		name, _, _ := strings.Cut(p.Name, ":")
		keys = append(keys, name+"/"+p.Arch+"="+p.Version)
	}
	sameSet(t, "installed name/arch=version", keys, []string{
		"foo/amd64=2", "libc6/i386=2.35-0ubuntu3.8", "libc6/amd64=2.35-0ubuntu3.8", "tzdata/all=2024a-0ubuntu0.22.04",
	})
	for _, c := range run.callsOf("dpkg-query") {
		if f, ok := dpkgFormat(c.Args); !ok || !strings.Contains(f, "${Architecture}") {
			t.Errorf("dpkg-query %q does not ask for ${Architecture}", c.Args)
		}
	}
}

// ------------------------------------------------- 42: half-installed packages

// Finding 42: a new package left unpacked (iU) by a failed install is not in
// the ii/hi list, so the installed list equalled the snapshot and recovery
// declared rolled-back. Rule: "Half-installed packages (dpkg status other than
// ii/hi, for example iU, iF ...) are read separately and make rolled-back
// impossible while present."
func TestReview2_42_HalfInstalledPackageBlocksRolledBack(t *testing.T) {
	for _, status := range []string{"iU", "iF"} {
		t.Run(status, func(t *testing.T) {
			run := &r2Runner{dpkg: append(dpkgRows(debianInitial(), "ii"), dpkgRow("foo", "amd64", "1.0-1", status, true))}
			e := backendEnv(t, patch.NewAptAt(run, aptHostRoot(t)))
			foo := pkg("foo", "amd64", "1.0-1")
			tx := patch.Tx{
				ID: crashID, State: "installing",
				Request:  patch.Request{Targets: []patch.Pkg{foo}, Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt}}, Origin: "cli"},
				Plan:     []patch.Change{chg("foo", "amd64", "", "1.0-1")},
				Snapshot: debianInitial(),
				Events: []patch.Event{
					{Time: t0.Add(-3 * time.Minute), Step: "checking-before", Status: "started"},
					{Time: t0.Add(-2 * time.Minute), Step: "installing", Status: "started"},
				},
			}
			writeJournal(t, e.dir, tx)
			txs, err := e.recover()
			if got, ok := findTx(txs, crashID); ok && got.State == "rolled-back" {
				t.Errorf("Recover declared rolled-back while foo is %s (err %v)\n%s", status, err, eventsText(got))
			}
			if j := readJournal(t, e.dir, crashID); j.State == "rolled-back" {
				t.Errorf("journal state rolled-back while foo is %s", status)
			}
		})
	}
}

// ------------------------------------------------- 44-47: repository trust

type repoOp struct {
	name string
	do   func(pm patch.PackageManager, s patch.Sources) error
}

func repoOps() []repoOp {
	targets := []patch.Pkg{pkg("curl", "x86_64", curlNew)}
	return []repoOp{
		{"Refresh", func(pm patch.PackageManager, s patch.Sources) error { return pm.Refresh(context.Background(), s) }},
		{"Plan", func(pm patch.PackageManager, s patch.Sources) error {
			_, err := pm.Plan(context.Background(), s, targets)
			return err
		}},
		{"Install", func(pm patch.PackageManager, s patch.Sources) error {
			return pm.Install(context.Background(), s, targets)
		}},
	}
}

// expectRepoNotUsed: no dnf/yum command that uses repositories enables id, and
// none runs without limiting the repositories.
func expectRepoNotUsed(t *testing.T, run *r2Runner, id string) {
	t.Helper()
	uses := []string{"install", "makecache", "repoquery", "download", "upgrade", "downgrade", "shell", "do"}
	for _, c := range run.callsOf("dnf", "dnf5", "yum", "yumdownloader", "repoquery") {
		if c.Name != "yumdownloader" && c.Name != "repoquery" && !slices.ContainsFunc(c.Args, func(a string) bool { return slices.Contains(uses, a) }) {
			continue
		}
		limited, enabled := dnfRepoArgs(c.Args)
		if slices.Contains(enabled, id) {
			t.Errorf("%s %q enables repository %s", c.Name, c.Args, id)
		}
		if !limited {
			t.Errorf("%s %q does not limit the repositories in internal-only mode", c.Name, c.Args)
		}
	}
}

func corpYumSource(url string) patch.Sources {
	return patch.Sources{InternalOnly: true, Repos: []repo.Repo{{Kind: "yum", URL: url, Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}}}
}

const corpBaseURL = "http://mirror.corp/rocky/9/BaseOS/x86_64/os/"

// Finding 44: DNF5 config-manager writes overrides to
// /etc/dnf/repos.override.d and leaves the .repo file unchanged; scve read the
// .repo file only and re-enabled a repository the administrator disabled (or
// trusted a URL the override replaced). Rule: "dnf5: drop-in overrides and
// config-manager state ... read the effective configuration the tool uses."
func TestReview2_44_Dnf5ConfigManagerOverridesAreHonoured(t *testing.T) {
	repoFile := "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"
	header := "# Generated by dnf5 config-manager. Do not modify this file manually, use dnf5 config-manager instead.\n"
	for _, c := range []struct{ name, override string }{
		{"disabled with config-manager", header + "[corp]\nenabled=0\n"},
		{"URL replaced by an external one", header + "[corp]\nbaseurl=http://mirror.example.com/rocky/9/BaseOS/x86_64/os/\n"},
	} {
		for _, op := range repoOps() {
			t.Run(c.name+"/"+op.name, func(t *testing.T) {
				root := t.TempDir()
				writeTree(t, root, map[string]string{
					"etc/yum.repos.d/corp.repo":                       repoFile,
					"etc/dnf/repos.override.d/99-config_manager.repo": c.override,
				})
				run := &r2Runner{dnfVersion: dnf5Version, root: root}
				if err := op.do(patch.NewDnfAt(run, false, root), corpYumSource(corpBaseURL)); err != nil {
					t.Logf("%s refused: %v", op.name, err)
				}
				expectRepoNotUsed(t, run, "corp")
			})
		}
	}
}

// Finding 45: an internal baseurl with an external gpgkey URL passed the
// internal-only check, and dnf may download the key from outside. Rule: "In
// internal-only mode ... repositories with a remote gpgkey URL that is not
// internal, are not allowed."
func TestReview2_45_RemoteGpgKeyNotAllowedInInternalOnly(t *testing.T) {
	repoFile := "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=https://keys.example.com/RPM-GPG-KEY-corp\n"
	for _, tool := range []struct {
		name    string
		yum     bool
		version string
	}{{"dnf4", false, "4.14.0\n"}, {"yum", true, ""}, {"dnf5", false, dnf5Version}} {
		for _, op := range repoOps() {
			t.Run(tool.name+"/"+op.name, func(t *testing.T) {
				root := t.TempDir()
				writeTree(t, root, map[string]string{"etc/yum.repos.d/corp.repo": repoFile})
				run := &r2Runner{dnfVersion: tool.version, root: root}
				if err := op.do(patch.NewDnfAt(run, tool.yum, root), corpYumSource(corpBaseURL)); err != nil {
					t.Logf("%s refused: %v", op.name, err)
				}
				expectRepoNotUsed(t, run, "corp")
			})
		}
	}
}

var allowRedirectConf = regexp.MustCompile(`(?i)Acquire::http::AllowRedirect\s+"([^"]*)"`)

// aptAllowRedirect returns the Acquire::http::AllowRedirect value given to apt
// (-o or an APT_CONFIG file), and whether it was given.
func aptAllowRedirect(args, env []string) (string, bool) {
	if v, ok := aptOptions(args, nil)["acquire::http::allowredirect"]; ok {
		return v, true
	}
	all := slices.Clone(env) // environment, also as systemd-run --setenv=
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--setenv="); ok {
			all = append(all, v)
		} else if (a == "-E" || a == "--setenv") && i+1 < len(args) {
			all = append(all, args[i+1])
		}
	}
	for _, e := range all {
		if f, ok := strings.CutPrefix(e, "APT_CONFIG="); ok {
			if b, err := os.ReadFile(f); err == nil {
				if m := allowRedirectConf.FindStringSubmatch(string(b)); m != nil {
					return m[1], true
				}
			}
		}
	}
	return "", false
}

// Finding 46: an internal server could redirect apt, or hand dnf a mirror
// list, to the outside. Rules: "In internal-only mode, repositories using
// mirrorlist/metalink ... are not allowed"; "apt runs with
// Acquire::http::AllowRedirect=false in internal-only mode."
func TestReview2_46_InternalOnlyFollowsNoRedirectsOrMirrorLists(t *testing.T) {
	t.Run("apt", func(t *testing.T) {
		targets := []patch.Pkg{pkg("libssl3", "amd64", verFix)}
		for _, op := range []struct {
			name string
			do   func(pm patch.PackageManager, s patch.Sources) error
		}{
			{"Refresh", func(pm patch.PackageManager, s patch.Sources) error { return pm.Refresh(context.Background(), s) }},
			{"Install", func(pm patch.PackageManager, s patch.Sources) error {
				return pm.Install(context.Background(), s, targets)
			}},
		} {
			t.Run(op.name, func(t *testing.T) {
				run := &reviewRunner{}
				s := patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt}}
				if err := op.do(patch.NewAptAt(run, aptHostRoot(t)), s); err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				var calls []rrCall
				for _, c := range run.calls { // apt-get itself, or apt-get inside systemd-run
					if c.Name == "apt-get" || c.Name == "systemd-run" && slices.ContainsFunc(c.Args, func(a string) bool { return path.Base(filepath.ToSlash(a)) == "apt-get" }) {
						calls = append(calls, c)
					}
				}
				if len(calls) == 0 {
					t.Fatalf("%s ran no apt-get", op.name)
				}
				for _, c := range calls {
					v, ok := aptAllowRedirect(c.Args, c.Env)
					switch strings.ToLower(strings.TrimSpace(v)) {
					case "false", "0", "no", "off":
					default:
						t.Errorf("apt-get %q in internal-only mode: Acquire::http::AllowRedirect=%q (given %v), want false", c.Args, v, ok)
					}
				}
			})
		}
	})
	for _, c := range []struct{ name, line string }{
		{"mirrorlist", "mirrorlist=http://mirror.corp/mirrorlist?repo=baseos-9&arch=x86_64"},
		{"metalink", "metalink=http://mirror.corp/metalink?repo=baseos-9&arch=x86_64"},
	} {
		for _, op := range repoOps() {
			t.Run("dnf "+c.name+"/"+op.name, func(t *testing.T) {
				root := t.TempDir()
				writeTree(t, root, map[string]string{"etc/yum.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\n" + c.line + "\nenabled=1\n"})
				run := &r2Runner{dnfVersion: "4.14.0\n", root: root}
				s := patch.Sources{InternalOnly: true, Repos: []repo.Repo{{Kind: "yum", URL: strings.SplitN(c.line, "=", 2)[1], Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}}}
				if err := op.do(patch.NewDnfAt(run, false, root), s); err != nil {
					t.Logf("%s refused: %v", op.name, err)
				}
				expectRepoNotUsed(t, run, "corp")
			})
		}
	}
}

// Finding 47: apt ignores "old mirror.list" (a space is not allowed in the
// file name) but scve copied its entry into its own scve.list. Rule: "apt:
// only file names apt reads, per sources.list(5)".
func TestReview2_47_AptUsesOnlyFilesAptReads(t *testing.T) {
	for _, file := range []string{"old mirror.list", "old+mirror.list", "old~mirror.sources"} {
		for _, op := range []string{"Refresh", "Plan", "Install"} {
			t.Run(file+"/"+op, func(t *testing.T) {
				root := t.TempDir()
				text := "deb http://mirror-old.corp/ubuntu jammy-security main\n"
				if strings.HasSuffix(file, ".sources") {
					text = "Types: deb\nURIs: http://mirror-old.corp/ubuntu\nSuites: jammy-security\nComponents: main\n"
				}
				writeTree(t, root, map[string]string{
					"etc/apt/sources.list":             "deb http://security.ubuntu.com/ubuntu jammy-security main\n",
					"etc/apt/sources.list.d/corp.list": "deb http://mirror.corp/ubuntu jammy-security main\n",
					"etc/apt/sources.list.d/" + file:   text,
				})
				old := repo.Repo{Kind: "apt", URL: "http://mirror-old.corp/ubuntu", Suite: "jammy-security", Components: []string{"main"},
					Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/" + file}
				s := patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpApt, old}}
				run := &reviewRunner{}
				pm := patch.NewAptAt(run, root)
				targets := []patch.Pkg{pkg("libssl3", "amd64", verFix)}
				var err error
				switch op {
				case "Refresh":
					err = pm.Refresh(context.Background(), s)
				case "Plan":
					_, err = pm.Plan(context.Background(), s, targets)
				case "Install":
					err = pm.Install(context.Background(), s, targets)
				}
				if err != nil {
					t.Logf("%s: %v", op, err)
				}
				for _, c := range run.callsOf("apt-get", "apt-cache") {
					if strings.Contains(c.AptSources, "mirror-old.corp") {
						t.Errorf("%s gave apt the entry of %q, a file apt itself ignores:\n%s", c.Name, file, c.AptSources)
					}
					if !c.AptLimited {
						t.Errorf("%s %q ran without its own source list", c.Name, c.Args)
					}
				}
			})
		}
	}
}

// ------------------------------------------------- 48, 49: dnf5 query output

// Finding 48: the repoquery format passed a literal "\t", which DNF5 does not
// expand, so no row split into four fields. Rule: "dnf5 query formats use a
// real tab and an explicit \n at the end of each record".
func TestReview2_48_Dnf5RepoqueryFieldsAreSeparated(t *testing.T) {
	run := &r2Runner{dnfVersion: dnf5Version, repoq: []rqPkg{
		{"curl", "0", "7.76.1", "26.el9", "x86_64", "corp-baseos", 300000},
		{"curl", "0", "7.76.1", "29.el9", "x86_64", "corp-baseos", 310000},
		{"curl-minimal", "0", "7.76.1", "29.el9", "x86_64", "corp-baseos", 150000},
	}}
	pm := patch.NewDnfAt(run, false, t.TempDir())
	l, ok := pm.(patch.Lister)
	if !ok {
		t.Fatal("the dnf backend does not list available versions")
	}
	offers, err := l.Available(context.Background(), patch.Sources{}, []string{"curl"})
	if err != nil {
		t.Fatalf("Available: %v", err)
	}
	var got []string
	for _, o := range offers {
		got = append(got, o.Name+"/"+o.Arch+"="+o.Version)
	}
	sameSet(t, "offers", got, []string{"curl/x86_64=0:7.76.1-26.el9", "curl/x86_64=0:7.76.1-29.el9"})
}

// Finding 49: "%{downloadsize}" had no separator, so two results (one per
// repository offering the same NEVRA) ran together as "100200". Rule: "an
// explicit \n at the end of each record ... multiple values per package are
// parsed separately."
func TestReview2_49_Dnf5DownloadSizesAreSeparated(t *testing.T) {
	run := &r2Runner{dnfVersion: dnf5Version, repoq: []rqPkg{
		{"curl", "0", "7.76.1", "29.el9", "x86_64", "corp-baseos", 100},
		{"curl", "0", "7.76.1", "29.el9", "x86_64", "corp-mirror", 200},
	}}
	pm := patch.NewDnfAt(run, false, t.TempDir())
	s, ok := pm.(interface {
		DownloadSize(context.Context, patch.Sources, []patch.Pkg) (uint64, error)
	})
	if !ok {
		t.Fatal("the dnf backend does not report download sizes")
	}
	n, err := s.DownloadSize(context.Background(), patch.Sources{}, []patch.Pkg{pkg("curl", "x86_64", curlNew)})
	if err != nil {
		t.Fatalf("DownloadSize: %v", err)
	}
	if n < 100 || n > 300 {
		t.Errorf("download size %d B; the two results are 100 B and 200 B (read as one number %q?)", n, "100200")
	}
}

// ------------------------------------------------- 56: reboot-only services

// Finding 56: "dnf5 needs-restarting -s" with only reboot-required services
// prints the warning on stderr and exits 0; scve took the stderr for a failed
// detection and fell back to restarting every locally configured unit. Rule:
// "services listed under 'should not be restarted but require a reboot' are
// not restarted; they set RebootRequired."
func TestReview2_56_Dnf5RebootOnlyServicesAreNotRestarted(t *testing.T) {
	run := &r2Runner{
		missing:    map[string]bool{"needrestart": true, "needs-restarting": true},
		dnfVersion: dnf5Version,
		restartS: r2Out{stderr: "Warning: The following services should not be restarted but require a reboot:\n" +
			"  dbus-broker.service\n"},
		restartR: r2Out{stdout: "Core libraries or services have been updated since boot-up:\n  * dbus-broker\n\n" +
			"Reboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n", code: 1},
	}
	svc := patch.NewSystemd(run)
	changed := []patch.Change{chg("dbus-broker", "x86_64", "0:33-1.el9", "0:33-2.el9")}
	units, err := svc.NeedRestart(context.Background(), changed)
	if err != nil {
		t.Errorf("NeedRestart = %v; a successful run that lists only reboot-required services is not a detection failure", err)
	}
	for _, u := range units {
		if strings.HasPrefix(u, "dbus-broker") {
			t.Errorf("NeedRestart returned %q, which needs a reboot and must not be restarted", u)
		}
	}
	if reboot, err := svc.RebootRequired(context.Background()); err != nil || !reboot {
		t.Errorf("RebootRequired = %v, %v; want true", reboot, err)
	}
}
