package patch

// apt/dpkg backend.
//
// Command references. Integration with distribution-specific plugins still
// requires a Linux test host.
// https://manpages.debian.org/bookworm/apt/apt-get.8.en.html
// https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html
// https://manpages.debian.org/bookworm/apt/apt-mark.8.en.html
//  1. DEBIAN_FRONTEND=noninteractive: debconf(7)
//     https://manpages.debian.org/debconf.7
//     -o Dpkg::Options::=--force-confdef / --force-confold: dpkg(1), --force-things
//     https://manpages.debian.org/dpkg.1
//     NEEDRESTART_SUSPEND=1 keeps needrestart's apt hook from restarting
//     services inside apt: https://github.com/liske/needrestart README;
//     NEEDRESTART_MODE=l (list only) is set as a second guard.
//  2. apt-get -s prints "Inst name [old] (new release [arch])" and
//     "Remv name [old]"; apt-get download name=ver saves name_ver_arch.deb with
//     ':' as %3a; local ./file.deb and "name-" removal in one apt-get install:
//     apt-get(8) https://manpages.debian.org/apt-get.8 (the
//     parser also accepts trailing "[...]" after the parenthesis).
//  3. -o Dir::Etc::SourceList=<file> -o Dir::Etc::SourceParts=<dir>
//     -o APT::Get::List-Cleanup=0 limits apt to the allowed repositories;
//     deb822 .sources files are read from SourceParts:
//     apt.conf(5) https://manpages.debian.org/apt.conf.5 and sources.list(5)
//     https://manpages.debian.org/sources.list.5.
//  4. dpkg-query -W -f='${binary:Package}\t${Version}\t${db:Status-Abbrev}\t${Architecture}\n';
//     Status-Abbrev is three characters (want, status, error flag); only
//     "ii"/"hi" count: dpkg-query(1) https://manpages.debian.org/dpkg-query.1.
//  -  apt-cache madison prints "name | version | URL suite/component arch Packages":
//     apt-cache(8) https://manpages.debian.org/apt-cache.8.
//  -  apt-get --print-uris prints "'URI' file size hash" per download:
//     apt-get(8).

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/repo"
)

const dpkgFormat = `${binary:Package}\t${Version}\t${db:Status-Abbrev}\t${Architecture}\n`

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "NEEDRESTART_MODE=l", "LC_ALL=C"}

// https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html
// A preview must not create or replace APT's binary metadata caches.
var aptReadOpts = []string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache="}

var aptConfOpts = []string{"-o", "DPkg::Lock::Timeout=0", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

type apt struct {
	run      Runner
	root     string // host root, "/" in production
	suffixes []string
	cache    string // apt's package cache
}

// NewApt returns the apt/dpkg backend.
func NewApt(run Runner) PackageManager {
	return &apt{run: run, root: "/", cache: "/var/cache/apt/archives"}
}

func (a *apt) Name() string { return "apt" }

func (a *apt) Installed(ctx context.Context) ([]Pkg, error) {
	out, err := run(ctx, a.run, []string{"LC_ALL=C"}, "", "dpkg-query", "-W", "--showformat="+dpkgFormat)
	if err != nil {
		return nil, err
	}
	return parseDpkgQuery(out), nil
}

// parseDpkgQuery reads dpkg-query output in dpkgFormat; only ii and hi rows
// (installed, wanted install or hold) count.
func parseDpkgQuery(b []byte) []Pkg {
	var out []Pkg
	for _, line := range lines(b) {
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[3] == "" {
			continue
		}
		if st := strings.TrimSpace(f[2]); st != "ii" && st != "hi" {
			continue
		}
		name, arch := splitArch(strings.TrimSpace(f[0]), strings.TrimSpace(f[3]))
		version := strings.TrimSpace(f[1])
		if name == "" || version == "" {
			continue
		}
		out = append(out, Pkg{Name: name, Arch: arch, Version: version})
	}
	return out
}

// The ordinary inventory excludes unfinished packages. A separate read
// must still detect these, including a nonblank reinst-required flag.
// https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html
func (a *apt) databaseHealth(ctx context.Context) error {
	b, err := run(ctx, a.run, aptEnv, "", "dpkg-query", "-W", "--showformat="+dpkgFormat)
	if err != nil {
		return err
	}
	for _, l := range lines(b) {
		if l == "" {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			return detailError("patch.badDatabase", "dpkg")
		}
		status := strings.TrimSpace(f[2])
		switch status {
		case "ii", "hi":
			if f[0] != "" && f[1] != "" && f[3] != "" {
				continue
			}
		case "rc", "pc", "un", "pn", "rn":
			continue // residual config or absent
		}
		return detailError("patch.badDatabase", f[0]+" "+status)
	}
	return nil
}

func (a *apt) Holds(ctx context.Context) ([]string, error) {
	out, err := run(ctx, a.run, []string{"LC_ALL=C"}, "", "apt-mark", append([]string{"showhold"}, aptReadOpts...)...)
	if err != nil {
		return nil, err
	}
	var holds []string
	for _, l := range lines(out) {
		if l = strings.TrimSpace(l); l != "" {
			holds = append(holds, l)
		}
	}
	return holds, nil
}

// aptSpec is "name=version" or "name:arch=version".
func aptSpec(p Pkg) string {
	name := p.Name
	if p.Arch != "" && p.Arch != "all" && !strings.Contains(name, ":") {
		name += ":" + p.Arch
	}
	return name + "=" + p.Version
}

func aptSpecs(ps []Pkg) ([]string, error) {
	var out []string
	for _, p := range ps {
		if !ValidName(p.Name) || !ValidName(p.Version) || (p.Arch != "" && !ValidName(p.Arch)) {
			return nil, detailError("patch.invalidPkg", p.Name+"="+p.Version)
		}
		out = append(out, aptSpec(p))
	}
	return out, nil
}

// https://manpages.debian.org/bookworm/apt/sources.list.5.en.html
var aptSourceName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.(list|sources)$`)

// sourceOpts writes the allowed repositories into a temporary SourceList
// (one-line entries) and SourceParts directory (deb822 entries) and returns
// the apt options that use them. Without a limit it returns no options.
func (a *apt) sourceOpts(s Sources) ([]string, func(), error) {
	return a.sourceOptsIn(s, "")
}

func (a *apt) sourceOptsIn(s Sources, parent string) ([]string, func(), error) {
	noop := func() {}
	if len(s.Repos) == 0 && !s.InternalOnly {
		return nil, noop, nil
	}
	host, err := repo.ParseApt(a.root)
	if err != nil {
		return nil, noop, err
	}
	var list, deb822 []string
	for _, r := range host {
		if !aptSourceName.MatchString(path.Base(r.File)) || !r.Enabled || !a.allowed(s, r.URL, r.Suite, "") {
			continue
		}
		var components []string
		for _, c := range r.Components {
			if a.allowed(s, r.URL, r.Suite, c) {
				components = append(components, c)
			}
		}
		if len(r.Components) > 0 && len(components) == 0 {
			continue
		}
		l, d := a.entries(r, components, s)
		list = appendNew(list, l...)
		deb822 = appendNew(deb822, d...)
	}
	if len(list)+len(deb822) == 0 {
		return nil, noop, detailError("patch.noRepo", "apt")
	}
	dir, err := os.MkdirTemp(parent, "scve-apt-sources-")
	if err != nil {
		return nil, noop, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	parts := filepath.Join(dir, "parts")
	listFile := filepath.Join(dir, "scve.list")
	err = errors.Join(
		os.Mkdir(parts, 0o755),
		os.WriteFile(listFile, []byte(strings.Join(list, "\n")+"\n"), 0o644),
	)
	if err == nil && len(deb822) > 0 {
		err = os.WriteFile(filepath.Join(parts, "scve.sources"), []byte(strings.Join(deb822, "\n\n")+"\n"), 0o644)
	}
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	opts := []string{"-o", "Dir::Etc::SourceList=" + listFile, "-o", "Dir::Etc::SourceParts=" + parts, "-o", "APT::Get::List-Cleanup=0"}
	// https://manpages.debian.org/bookworm/apt/apt-transport-http.1.en.html
	if s.InternalOnly {
		opts = append(opts, "-o", "Acquire::http::AllowRedirect=false", "-o", "Acquire::https::AllowRedirect=false")
	}
	return opts, cleanup, nil
}

func appendNew(dst []string, items ...string) []string {
	for _, it := range items {
		found := false
		for _, d := range dst {
			if d == it {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, it)
		}
	}
	return dst
}

// Only the locally configured classifier can label a URL internal. File,
// Location and source text supplied by a remote request are never copied.
func (a *apt) allowed(s Sources, uri, suite, component string) bool {
	if s.InternalOnly && (aptMirrorMethod(uri) || repo.Classify(uri, a.suffixes) != "internal") {
		return false
	}
	if len(s.Repos) == 0 {
		return true
	}
	for _, r := range s.Repos {
		if (r.Kind == "" || r.Kind == "apt") && r.URL == uri && r.Suite == suite && (component == "" || slices.Contains(r.Components, component)) {
			return true
		}
	}
	return false
}

// The mirror method downloads a mirror list and then connects to every host
// named in it, so an internal list host proves nothing about where packages
// come from. "mirror", "mirror+http", "mirror+https", "mirror+file" and
// "mirror+ftp" are all built in. AllowRedirect does not cover the list.
// https://manpages.debian.org/bookworm/apt/sources.list.5.en.html
// https://manpages.debian.org/bookworm/apt/apt-transport-mirror.1.en.html
func aptMirrorMethod(uri string) bool {
	scheme, _, ok := strings.Cut(strings.TrimSpace(uri), ":")
	if !ok {
		return false
	}
	scheme = strings.ToLower(scheme)
	return scheme == "mirror" || strings.HasPrefix(scheme, "mirror+")
}

func (a *apt) entries(r repo.Repo, components []string, s Sources) (list, deb822 []string) {
	b, err := os.ReadFile(filepath.Join(a.root, filepath.FromSlash(r.File)))
	if err != nil {
		return nil, nil
	}
	if path.Ext(r.File) != ".sources" {
		for _, raw := range lines(b) {
			line, _, _ := strings.Cut(raw, "#")
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "deb" {
				continue
			}
			rest := fields[1:]
			if strings.HasPrefix(rest[0], "[") {
				_, after, ok := strings.Cut(line, "]")
				if !ok {
					continue
				}
				rest = strings.Fields(after)
			}
			if len(rest) < 2 || rest[0] != r.URL || rest[1] != r.Suite || !slices.Equal(rest[2:], r.Components) {
				continue
			}
			list = append(list, strings.Join(append(fields[:len(fields)-len(r.Components)], components...), " "))
		}
		return list, nil
	}
	for _, para := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		fields := map[string]string{}
		var keep []string
		key := ""
		valid := true
		for _, l := range strings.Split(para, "\n") {
			if strings.HasPrefix(l, "#") || l == "" {
				continue
			}
			if l[0] == ' ' || l[0] == '\t' {
				if key == "" || strings.TrimSpace(l) == "" {
					valid = false
					break
				}
				fields[key] += " " + strings.TrimSpace(l)
			} else {
				k, v, ok := strings.Cut(l, ":")
				key = strings.ToLower(strings.TrimSpace(k))
				if _, seen := fields[key]; !ok || seen {
					valid = false
					break
				}
				fields[key] = strings.TrimSpace(v)
			}
			switch key {
			case "types", "uris", "suites", "components", "enabled":
			case "uris-add", "suites-add", "components-add":
				valid = false
			default:
				keep = append(keep, l) // Includes all lines of inline Signed-By keys.
			}
		}
		if !valid || !containsField(fields["types"], "deb") || !containsField(fields["uris"], r.URL) || !containsField(fields["suites"], r.Suite) || !slices.Equal(strings.Fields(fields["components"]), r.Components) {
			continue
		}
		switch strings.ToLower(fields["enabled"]) {
		case "", "1", "yes", "true", "on":
		default:
			continue
		}
		for _, uri := range strings.Fields(fields["uris"]) {
			if !a.allowed(s, uri, r.Suite, "") {
				valid = false
			}
			for _, c := range components {
				if !a.allowed(s, uri, r.Suite, c) {
					valid = false
				}
			}
		}
		if !valid {
			continue
		}
		head := []string{"Types: deb", "URIs: " + r.URL, "Suites: " + r.Suite}
		if len(components) > 0 {
			head = append(head, "Components: "+strings.Join(components, " "))
		}
		deb822 = append(deb822, strings.Join(append(head, keep...), "\n"))
	}
	return nil, deb822
}

func containsField(value, want string) bool {
	for _, f := range strings.Fields(value) {
		if f == want {
			return true
		}
	}
	return false
}

func (a *apt) Refresh(ctx context.Context, s Sources) error {
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return err
	}
	defer cleanup()
	_, err = run(ctx, a.run, aptEnv, "", "apt-get", append([]string{"update", "-q"}, opts...)...)
	return err
}

func (a *apt) Plan(ctx context.Context, s Sources, targets []Pkg) ([]Change, error) {
	specs, err := aptSpecs(targets)
	if err != nil {
		return nil, err
	}
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	args := append([]string{"-s", "-q", "install", "--no-install-recommends", "--allow-downgrades"}, aptReadOpts...)
	args = append(args, opts...)
	out, err := run(ctx, a.run, aptEnv, "", "apt-get", append(args, specs...)...)
	if err != nil {
		return nil, err
	}
	return parseAptSimulation(out), nil
}

// parseAptSimulation reads the Inst and Remv lines of apt-get -s.
func parseAptSimulation(b []byte) []Change {
	var out []Change
	for _, line := range lines(b) {
		kind, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || (kind != "Inst" && kind != "Remv") {
			continue
		}
		name, rest, _ := strings.Cut(rest, " ")
		rest = strings.TrimSpace(rest)
		from := ""
		if strings.HasPrefix(rest, "[") {
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				continue
			}
			from, rest = rest[1:end], strings.TrimSpace(rest[end+1:])
		}
		if kind == "Remv" {
			n, a := splitArch(name, "")
			out = append(out, Change{Name: n, Arch: a, From: from})
			continue
		}
		if !strings.HasPrefix(rest, "(") {
			continue
		}
		inner := rest[1:]
		if end := strings.IndexByte(inner, ')'); end >= 0 {
			inner = inner[:end]
		}
		f := strings.Fields(inner)
		if len(f) == 0 {
			continue
		}
		arch := ""
		if i := strings.LastIndexByte(inner, '['); i >= 0 {
			if j := strings.IndexByte(inner[i:], ']'); j > 0 {
				arch = inner[i+1 : i+j]
			}
		}
		n, a := splitArch(name, arch)
		out = append(out, Change{Name: n, Arch: a, From: from, To: f[0]})
	}
	return out
}

// DownloadSize sums the sizes apt-get --print-uris reports for the targets.
func (a *apt) DownloadSize(ctx context.Context, s Sources, targets []Pkg) (uint64, error) {
	specs, err := aptSpecs(targets)
	if err != nil {
		return 0, err
	}
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	// APT omits files it finds in the archive cache. Use an empty archive
	// directory for this query only, so even a fully cached retry includes
	// the sizes of all incoming packages and dependencies.
	// https://manpages.debian.org/bookworm/apt/apt.conf.5.en.html (Dir::Cache)
	// https://manpages.debian.org/bookworm/apt/apt-get.8.en.html (--print-uris)
	archives, err := os.MkdirTemp("", "scve-apt-size-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(archives)
	if err := os.Mkdir(filepath.Join(archives, "partial"), 0700); err != nil {
		return 0, err
	}
	args := append([]string{"install", "--print-uris", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::archives=" + archives, "-qq", "--no-install-recommends", "--allow-downgrades"}, aptReadOpts...)
	args = append(args, opts...)
	out, err := run(ctx, a.run, aptEnv, "", "apt-get", append(args, specs...)...)
	if err != nil {
		return 0, err
	}
	return printSize(out)
}

func printSize(b []byte) (uint64, error) {
	var total uint64
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) == 0 || !strings.HasPrefix(f[0], "'") {
			continue
		}
		if len(f) < 3 {
			return 0, detailError(ReasonSpaceUnknown)
		}
		n, err := strconv.ParseUint(f[2], 10, 64)
		if err != nil || n == 0 || n > ^uint64(0)-total {
			return 0, detailError(ReasonSpaceUnknown)
		}
		total += n
	}
	if total == 0 {
		return 0, detailError(ReasonSpaceUnknown)
	}
	return total, nil
}

func (a *apt) cachedArchive(src Sources, p Pkg) string {
	if !src.InternalOnly && len(src.Repos) == 0 && a.cache != "" {
		return findIn(a.cache, p)
	}
	return ""
}

// Fetch tries the cache and enabled repositories before installed files.
func (a *apt) Fetch(ctx context.Context, dir string, pkgs []Pkg) ([]string, []Pkg, error) {
	if err := durableDir(dir); err != nil {
		return nil, nil, err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, nil, err
	}
	src := policy(ctx)
	opts, cleanup, err := a.policyOptions(ctx, src)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	var files []string
	var missing []Pkg
	for _, p := range pkgs {
		if _, err := aptSpecs([]Pkg{p}); err != nil {
			return files, missing, err
		}
		cache := a.cachedArchive(src, p)
		f, err := saveArchive(ctx, a, dir, p, cache, func(stage string) error {
			args := append([]string{"download", "-q"}, opts...)
			_, err := run(ctx, a.run, aptEnv, stage, "apt-get", append(args, aptSpec(p))...)
			return err
		})
		if err == nil && f == "" && ctx.Err() == nil {
			// Use a fresh stage. Never adopt a partial download or overwrite
			// a rejected archive from an earlier attempt.
			report, _ := ctx.Value(rebuildKeyContext{}).(*rebuildReport)
			var size uint64
			f, err = saveArchive(ctx, a, dir, p, "", func(stage string) error {
				var buildErr error
				size, buildErr = a.rebuild(ctx, p, stage, report)
				return buildErr
			})
			if err == nil && f != "" && report != nil && size != 0 {
				report.saved(p, f, size)
			}
		}
		if err != nil {
			return files, missing, err
		}
		if f != "" {
			files = append(files, f)
		} else {
			missing = append(missing, p)
		}
	}
	return files, missing, nil
}

// findIn looks for the package file of p in dir.
func findIn(dir string, p Pkg) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, en := range entries {
		if en.Type().IsRegular() {
			names = append(names, filepath.Join(dir, en.Name()))
		}
	}
	return oldFileFor(names, p.Name, p.Arch, p.Version)
}

func copyInto(dir, src string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dst := filepath.Join(dir, filepath.Base(src))
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	_, cerr := io.Copy(out, bufio.NewReader(in))
	if err := errors.Join(cerr, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return dst, nil
}

// https://salsa.debian.org/apt-team/apt/-/blob/main/apt-pkg/deb/debsystem.cc
// Bound only lock acquisition, never dpkg itself.
func aptWriteOptions(ctx context.Context) []string {
	opts := slices.Clone(aptConfOpts)
	// With a snapshot we must observe each wait and recheck inventory.
	// Timeout=0 makes apt try once, leaving the bounded retry to scve.
	// https://github.com/Debian/apt/blob/main/apt-pkg/deb/debsystem.cc
	if w, ok := ctx.Value(writerKey{}).(writerInfo); ok && w.before != nil {
		return opts
	}
	if left, ok := ctx.Value(lockBudget{}).(time.Duration); ok {
		opts[1] = "DPkg::Lock::Timeout=" + strconv.Itoa(int(left/time.Second))
	}
	return opts
}

func (a *apt) Install(ctx context.Context, s Sources, targets []Pkg) (result error) {
	specs, err := aptSpecs(targets)
	if err != nil {
		return &probeFailure{err}
	}
	opts, cleanup, err := a.policyOptions(ctx, s)
	if err != nil {
		return &probeFailure{err}
	}
	defer cleanupWriterInput(&result, cleanup)
	args := append([]string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades"}, aptWriteOptions(ctx)...)
	args = append(args, opts...)
	if err := prepareWriter(ctx, a, nil); err != nil {
		return err
	}
	_, err = run(writeContext(ctx), a.run, aptEnv, "", "apt-get", append(args, specs...)...)
	return err
}

type forbidRemoval struct{}

// Restore installs the previous package files and removes the new packages
// in one apt-get call.
func (a *apt) Restore(ctx context.Context, files []string, remove []Pkg) (result error) {
	if len(files)+len(remove) == 0 {
		return nil
	}
	args := append([]string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades"}, aptWriteOptions(ctx)...)
	opts, cleanup, err := a.policyOptions(ctx, policy(ctx))
	if err != nil {
		return err
	}
	defer cleanupWriterInput(&result, cleanup)
	// Reject even implicit removals by the dependency solver.
	// https://manpages.debian.org/bookworm/apt/apt-get.8.en.html#OPTIONS
	if ctx.Value(forbidRemoval{}) == true {
		args = append(args, "--no-remove")
	}
	args = append(args, opts...)
	for _, f := range files {
		abs, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(abs), "-") {
			return detailError("patch.invalidFile", f)
		}
		args = append(args, abs)
	}
	for _, p := range remove {
		name := p.Name
		if p.Arch != "" && p.Arch != "all" && !strings.Contains(name, ":") {
			name += ":" + p.Arch
		}
		if !ValidName(name) {
			return detailError("patch.invalidPkg", name)
		}
		args = append(args, name+"-")
	}
	_, err = run(writeContext(ctx), a.run, aptEnv, "", "apt-get", args...)
	return err
}

// Available lists the versions apt-cache madison reports for names from the
// allowed sources (used by scve fix to choose targets).
func (a *apt) Available(ctx context.Context, s Sources, names []string) ([]Offer, error) {
	for _, n := range names {
		if !ValidName(n) {
			return nil, detailError("patch.invalidPkg", n)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	out, err := run(ctx, a.run, []string{"LC_ALL=C"}, "", "apt-cache", append(append(append(opts, aptReadOpts...), "madison"), names...)...)
	if err != nil {
		return nil, err
	}
	return parseMadison(out), nil
}

func parseMadison(b []byte) []Offer {
	var out []Offer
	for _, l := range lines(b) {
		parts := strings.Split(l, "|")
		if len(parts) != 3 {
			continue
		}
		name, version := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		f := strings.Fields(parts[2])
		if name == "" || version == "" || len(f) < 2 || !validURI(f[0]) || f[len(f)-1] != "Packages" {
			continue
		}
		arch := ""
		if len(f) >= 4 {
			arch = f[len(f)-2]
		}
		n, a := splitArch(name, arch)
		out = append(out, Offer{Name: n, Arch: a, Version: version, Repo: f[0]})
	}
	return out
}

func validURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme != "" && (u.Host != "" || u.Scheme == "file" && strings.HasPrefix(u.Path, "/"))
}

// Source versions are in the binary Packages record, not the madison table.
// https://manpages.debian.org/bookworm/apt/apt-cache.8.en.html
// https://www.debian.org/doc/debian-policy/ch-controlfields.html#source
func (a *apt) SourceOffers(ctx context.Context, s Sources, names []string) ([]Offer, error) {
	offers, err := a.Available(ctx, s, names)
	if err != nil || len(offers) == 0 {
		return offers, err
	}
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	args := append(append(opts, aptReadOpts...), "show")
	b, err := run(ctx, a.run, aptEnv, "", "apt-cache", append(args, names...)...)
	if err != nil {
		return nil, err
	}
	return sourceRecords(offers, b), nil
}
func sourceRecords(offers []Offer, b []byte) []Offer {
	var out []Offer
	for _, para := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(para, "\n") {
			k, v, _ := strings.Cut(line, ":")
			switch k {
			case "Package", "Version", "Architecture", "Source":
				fields[k] = strings.TrimSpace(v)
			}
		}
		for _, o := range offers {
			if o.Name != fields["Package"] || o.Version != fields["Version"] || !offerArch(fields["Architecture"], o.Arch) {
				continue
			}
			o.Arch = fields["Architecture"]
			src, version, _ := strings.Cut(fields["Source"], "(")
			o.SourceName = strings.TrimSpace(src)
			if o.SourceName == "" {
				o.SourceName = o.Name
			}
			o.SourceVersion = strings.TrimSpace(strings.TrimSuffix(version, ")"))
			if o.SourceVersion == "" {
				o.SourceVersion = o.Version
			}
			out = append(out, o)
		}
	}
	return out
}

func (a apt) policyOptions(ctx context.Context, s Sources) ([]string, func(), error) {
	a.suffixes = policySuffixes(ctx, a.suffixes)
	parent, err := writerInputDir(ctx)
	if err != nil {
		return nil, nil, err
	}
	return a.sourceOptsIn(s, parent)
}
