package patch

// apt/dpkg backend.
//
// Sources of the command-line facts (docs/spec/m3-patch.md, "Backend facts to
// VERIFY"). None of them could be checked against the live documentation or
// a real host while this was written (no network, no Linux); each is marked
// UNVERIFIED with the page that must confirm it. Run the M3a Linux check
// (WSL or CI) before relying on this backend.
//
//  1. DEBIAN_FRONTEND=noninteractive: debconf(7)
//     https://manpages.debian.org/debconf.7 (UNVERIFIED)
//     -o Dpkg::Options::=--force-confdef / --force-confold: dpkg(1), --force-things
//     https://manpages.debian.org/dpkg.1 (UNVERIFIED)
//     NEEDRESTART_SUSPEND=1 keeps needrestart's apt hook from restarting
//     services inside apt: https://github.com/liske/needrestart README (UNVERIFIED);
//     NEEDRESTART_MODE=l (list only) is set as a second guard (UNVERIFIED).
//  2. apt-get -s prints "Inst name [old] (new release [arch])" and
//     "Remv name [old]"; apt-get download name=ver saves name_ver_arch.deb with
//     ':' as %3a; local ./file.deb and "name-" removal in one apt-get install:
//     apt-get(8) https://manpages.debian.org/apt-get.8 (UNVERIFIED; the
//     parser also accepts trailing "[...]" after the parenthesis).
//  3. -o Dir::Etc::SourceList=<file> -o Dir::Etc::SourceParts=<dir>
//     -o APT::Get::List-Cleanup=0 limits apt to the allowed repositories;
//     deb822 .sources files are read from SourceParts:
//     apt.conf(5) https://manpages.debian.org/apt.conf.5 and sources.list(5)
//     https://manpages.debian.org/sources.list.5 (UNVERIFIED).
//  4. dpkg-query -W -f='${binary:Package}\t${Version}\t${db:Status-Abbrev}\n';
//     Status-Abbrev is three characters (want, status, error flag); only
//     "ii"/"hi" count: dpkg-query(1) https://manpages.debian.org/dpkg-query.1 (UNVERIFIED).
//  -  apt-cache madison prints "name | version | URL suite/component arch Packages":
//     apt-cache(8) https://manpages.debian.org/apt-cache.8 (UNVERIFIED).
//  -  apt-get --print-uris prints "'URI' file size hash" per download:
//     apt-get(8) (UNVERIFIED).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kwl3434/scve/internal/repo"
)

const dpkgFormat = `${binary:Package}\t${Version}\t${db:Status-Abbrev}\n`

var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "NEEDRESTART_MODE=l", "LC_ALL=C"}

var aptConfOpts = []string{"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

type apt struct {
	run   Runner
	root  string // host root, "/" in production
	cache string // apt's package cache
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
		if len(f) < 3 || len(f[2]) < 2 {
			continue
		}
		if st := f[2][:2]; st != "ii" && st != "hi" {
			continue
		}
		name, arch := splitArch(strings.TrimSpace(f[0]), "")
		version := strings.TrimSpace(f[1])
		if name == "" || version == "" {
			continue
		}
		out = append(out, Pkg{Name: name, Arch: arch, Version: version})
	}
	return out
}

func (a *apt) Holds(ctx context.Context) ([]string, error) {
	out, err := run(ctx, a.run, []string{"LC_ALL=C"}, "", "apt-mark", "showhold")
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
			return nil, fmt.Errorf("invalid package %q=%q", p.Name, p.Version)
		}
		out = append(out, aptSpec(p))
	}
	return out, nil
}

// sourceOpts writes the allowed repositories into a temporary SourceList
// (one-line entries) and SourceParts directory (deb822 entries) and returns
// the apt options that use them. Without a limit it returns no options.
func (a *apt) sourceOpts(s Sources) ([]string, func(), error) {
	noop := func() {}
	repos := s.Repos
	if len(repos) == 0 {
		if !s.InternalOnly {
			return nil, noop, nil
		}
		host, err := repo.ParseApt(a.root)
		if err != nil {
			return nil, noop, err
		}
		for _, r := range host {
			if r.Enabled {
				repos = append(repos, r)
			}
		}
	}
	var list, deb822 []string
	for _, r := range repos {
		if r.Kind != "" && r.Kind != "apt" || s.InternalOnly && r.Location != "internal" || r.URL == "" {
			continue
		}
		l, d := aptEntries(a.root, r)
		list = appendNew(list, l...)
		deb822 = appendNew(deb822, d...)
	}
	if len(list)+len(deb822) == 0 {
		return nil, noop, errors.New("no allowed apt repository")
	}
	dir, err := os.MkdirTemp("", "scve-apt-sources-")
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
	return []string{"-o", "Dir::Etc::SourceList=" + listFile, "-o", "Dir::Etc::SourceParts=" + parts, "-o", "APT::Get::List-Cleanup=0"}, cleanup, nil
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

// aptEntries copies the entry of r from its source file, keeping options such
// as signed-by; when the file cannot be read it writes a plain entry.
func aptEntries(root string, r repo.Repo) (list, deb822 []string) {
	plain := strings.TrimSpace("deb " + r.URL + " " + r.Suite + " " + strings.Join(r.Components, " "))
	if r.File == "" {
		return []string{plain}, nil
	}
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(r.File)))
	if err != nil {
		return []string{plain}, nil
	}
	if path.Ext(r.File) == ".sources" {
		if d := deb822Entry(string(b), r); d != "" {
			return nil, []string{d}
		}
		return []string{plain}, nil
	}
	for _, raw := range lines(b) {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "deb" {
			continue
		}
		rest := f[1:]
		if strings.HasPrefix(rest[0], "[") {
			_, after, ok := strings.Cut(line, "]")
			if !ok {
				continue
			}
			rest = strings.Fields(after)
		}
		if len(rest) >= 2 && rest[0] == r.URL && rest[1] == r.Suite {
			return []string{line}, nil
		}
	}
	return []string{plain}, nil
}

// deb822Entry returns the paragraph of a .sources file that holds r,
// narrowed to r's URI and suite.
func deb822Entry(text string, r repo.Repo) string {
	for _, para := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		var keep []string
		fields := map[string]string{}
		key := ""
		for _, l := range strings.Split(para, "\n") {
			if strings.HasPrefix(l, "#") || strings.TrimSpace(l) == "" {
				continue
			}
			if l[0] == ' ' || l[0] == '\t' {
				if key != "types" && key != "uris" && key != "suites" && key != "enabled" {
					keep = append(keep, l)
				}
				continue
			}
			name, value, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			key = strings.ToLower(strings.TrimSpace(name))
			fields[key] = strings.TrimSpace(value)
			if key != "types" && key != "uris" && key != "suites" && key != "enabled" {
				keep = append(keep, l)
			}
		}
		if !containsField(fields["types"], "deb") || !containsField(fields["uris"], r.URL) || !containsField(fields["suites"], r.Suite) {
			continue
		}
		head := []string{"Types: deb", "URIs: " + r.URL, "Suites: " + r.Suite}
		return strings.Join(append(head, keep...), "\n")
	}
	return ""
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
	args := append([]string{"-s", "-q", "install", "--no-install-recommends", "--allow-downgrades"}, opts...)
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
	args := append([]string{"install", "--print-uris", "-qq", "--no-install-recommends", "--allow-downgrades"}, opts...)
	out, err := run(ctx, a.run, aptEnv, "", "apt-get", append(args, specs...)...)
	if err != nil {
		return 0, err
	}
	return parsePrintURIs(out), nil
}

func parsePrintURIs(b []byte) uint64 {
	var total uint64
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) < 3 || !strings.HasPrefix(f[0], "'") {
			continue
		}
		if n, err := strconv.ParseUint(f[2], 10, 64); err == nil {
			total += n
		}
	}
	return total
}

// Fetch saves the package file of each version: from apt's cache when it is
// still there, otherwise with apt-get download from the enabled repositories.
func (a *apt) Fetch(ctx context.Context, dir string, pkgs []Pkg) ([]string, []Pkg, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, nil, err
	}
	var files []string
	var missing []Pkg
	for _, p := range pkgs {
		if _, err := aptSpecs([]Pkg{p}); err != nil {
			return files, missing, err
		}
		if f := findIn(dir, p); f != "" {
			files = append(files, f)
			continue
		}
		if cached := findIn(a.cache, p); cached != "" {
			if f, err := copyInto(dir, cached); err == nil {
				files = append(files, f)
				continue
			}
		}
		if _, err := run(ctx, a.run, aptEnv, dir, "apt-get", "download", "-q", aptSpec(p)); err != nil {
			if errors.Is(err, ErrDBLocked) || ctx.Err() != nil {
				return files, missing, err
			}
		}
		if f := findIn(dir, p); f != "" {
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

func (a *apt) Install(ctx context.Context, s Sources, targets []Pkg) error {
	specs, err := aptSpecs(targets)
	if err != nil {
		return err
	}
	opts, cleanup, err := a.sourceOpts(s)
	if err != nil {
		return err
	}
	defer cleanup()
	args := append([]string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades"}, aptConfOpts...)
	args = append(args, opts...)
	_, err = run(ctx, a.run, aptEnv, "", "apt-get", append(args, specs...)...)
	return err
}

// Restore installs the previous package files and removes the new packages
// in one apt-get call.
func (a *apt) Restore(ctx context.Context, files []string, remove []Pkg) error {
	if len(files)+len(remove) == 0 {
		return nil
	}
	args := append([]string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades"}, aptConfOpts...)
	for _, f := range files {
		abs, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(abs), "-") {
			return fmt.Errorf("invalid package file %q", f)
		}
		args = append(args, abs)
	}
	for _, p := range remove {
		name := p.Name
		if p.Arch != "" && p.Arch != "all" && !strings.Contains(name, ":") {
			name += ":" + p.Arch
		}
		if !ValidName(name) {
			return fmt.Errorf("invalid package %q", name)
		}
		args = append(args, name+"-")
	}
	_, err := run(ctx, a.run, aptEnv, "", "apt-get", args...)
	return err
}

// Available lists the versions apt-cache madison reports for names from the
// allowed sources (used by scve fix to choose targets).
func (a *apt) Available(ctx context.Context, s Sources, names []string) ([]Offer, error) {
	for _, n := range names {
		if !ValidName(n) {
			return nil, fmt.Errorf("invalid package %q", n)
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
	out, err := run(ctx, a.run, []string{"LC_ALL=C"}, "", "apt-cache", append(append(opts, "madison"), names...)...)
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
		if name == "" || version == "" || len(f) < 2 || !strings.Contains(f[0], "://") || f[len(f)-1] != "Packages" {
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
