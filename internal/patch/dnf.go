package patch

// dnf (4 and 5) and yum backend.
//
// Sources of the command-line facts (docs/spec/m3-patch.md, "Backend facts to
// VERIFY", item 5). None could be checked against the documentation or a real
// host while this was written (no network, no Linux); each is UNVERIFIED and
// must be confirmed by the M3a Linux check (WSL or CI):
//
//   - rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n' prints
//     "(none)" for a missing epoch, written here as "0":
//     https://rpm.org/docs/ (query formats) (UNVERIFIED)
//   - --disablerepo='*' --enablerepo=<id,...> (dnf4, yum; dnf5 is expected to
//     keep these as aliases): https://dnf.readthedocs.io/en/latest/command_ref.html
//     and https://dnf5.readthedocs.io/ (UNVERIFIED)
//   - install --assumeno prints the transaction table and exits 1 without
//     changing anything (dnf4/dnf5/yum) (UNVERIFIED)
//   - dnf download --destdir=<dir> (dnf-plugins-core / dnf5), yumdownloader
//     --destdir=<dir> (yum-utils) (UNVERIFIED)
//   - one transaction with downgrades of local rpm files and removals: dnf4 and
//     yum "shell <script>" with "downgrade", "install", "remove", "run";
//     dnf5 "do --action=..." (UNVERIFIED)
//   - versionlock list: dnf4 "name-epoch:version-release.arch", yum
//     "epoch:name-version-release.arch", dnf5 "Package name: name" (UNVERIFIED)
//   - dnf repoquery --available --qf, yum repoquery --show-duplicates --qf
//     (UNVERIFIED)

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kwl3434/scve/internal/repo"
)

const rpmFormat = `%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n`

var rpmEnv = []string{"LC_ALL=C"}

type dnf struct {
	run  Runner
	yum  bool
	root string
	five *bool // dnf5, detected once
}

// NewDnf returns the dnf backend, or the yum backend when yum is true.
func NewDnf(run Runner, yum bool) PackageManager { return &dnf{run: run, yum: yum, root: "/"} }

func (d *dnf) Name() string {
	if d.yum {
		return "yum"
	}
	return "dnf"
}

func (d *dnf) Installed(ctx context.Context) ([]Pkg, error) {
	out, err := run(ctx, d.run, rpmEnv, "", "rpm", "-qa", "--qf", rpmFormat)
	if err != nil {
		return nil, err
	}
	return parseRPMQuery(out), nil
}

func parseRPMQuery(b []byte) []Pkg {
	var out []Pkg
	for _, l := range lines(b) {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if len(f) != 3 || f[0] == "" || f[2] == "(none)" {
			continue // gpg-pubkey entries have no arch
		}
		v := f[1]
		if rest, ok := strings.CutPrefix(v, "(none):"); ok {
			v = "0:" + rest
		}
		out = append(out, Pkg{Name: f[0], Arch: f[2], Version: v})
	}
	return out
}

func (d *dnf) Holds(ctx context.Context) ([]string, error) {
	stdout, _, code, err := d.run.Run(ctx, d.Name(), []string{"versionlock", "list", "-q"}, rpmEnv, "")
	if err != nil || code != 0 {
		// The versionlock plugin is not installed, so nothing is locked
		// through it; the dry run still fails for versions excluded otherwise.
		return nil, nil
	}
	return parseVersionlock(stdout), nil
}

var (
	lockNEVRA = regexp.MustCompile(`^(.+?)-\d+:[^-]+-[^-]+$`) // dnf4: name-epoch:version-release.arch
	lockENVRA = regexp.MustCompile(`^\d+:(.+)-[^-]+-[^-]+$`)  // yum: epoch:name-version-release.arch
)

func parseVersionlock(b []byte) []string {
	var out []string
	for _, l := range lines(b) {
		l = strings.TrimSpace(l)
		if name, ok := strings.CutPrefix(l, "Package name:"); ok {
			out = appendNew(out, strings.TrimSpace(name))
			continue
		}
		if l == "" || strings.ContainsAny(l, " \t") || strings.HasPrefix(l, "#") {
			continue
		}
		l = strings.TrimPrefix(l, "!")
		if m := lockNEVRA.FindStringSubmatch(l); m != nil {
			out = appendNew(out, m[1])
		} else if m := lockENVRA.FindStringSubmatch(l); m != nil {
			out = appendNew(out, m[1])
		}
	}
	return out
}

// nevra is "name-epoch:version-release.arch" (arch omitted when empty).
func nevra(p Pkg) (string, error) {
	if !ValidName(p.Name) || !ValidName(p.Version) || (p.Arch != "" && !ValidName(p.Arch)) {
		return "", fmt.Errorf("invalid package %q=%q", p.Name, p.Version)
	}
	v := p.Version
	if !strings.Contains(v, ":") {
		v = "0:" + v
	}
	s := p.Name + "-" + v
	if p.Arch != "" {
		s += "." + p.Arch
	}
	return s, nil
}

func nevras(ps []Pkg) ([]string, error) {
	var out []string
	for _, p := range ps {
		s, err := nevra(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// yumSection is one repository of /etc/yum.repos.d.
type yumSection struct {
	id, file string
	urls     []string
	enabled  bool
}

func yumSections(root string) ([]yumSection, error) {
	dir := filepath.Join(root, "etc", "yum.repos.d")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []yumSection
	for _, en := range entries {
		if !strings.HasSuffix(en.Name(), ".repo") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, en.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, parseRepoFile(b, "etc/yum.repos.d/"+en.Name())...)
	}
	return out, nil
}

func parseRepoFile(b []byte, file string) []yumSection {
	var out []yumSection
	var cur *yumSection
	inURL := false
	for _, raw := range lines(b) {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			out = append(out, yumSection{id: strings.TrimSpace(line[1 : len(line)-1]), file: file, enabled: true})
			cur = &out[len(out)-1]
			inURL = false
			continue
		}
		if cur == nil {
			continue
		}
		if inURL && (raw[0] == ' ' || raw[0] == '\t') && strings.Contains(line, "://") && !strings.Contains(line, "=") {
			cur.urls = append(cur.urls, strings.Fields(line)...)
			continue
		}
		inURL = false
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "enabled":
			switch strings.ToLower(value) {
			case "0", "no", "false", "off":
				cur.enabled = false
			}
		case "baseurl", "mirrorlist", "metalink":
			cur.urls = append(cur.urls, strings.Fields(value)...)
			inURL = true
		}
	}
	return out
}

var yumVar = regexp.MustCompile(`\\\$(?:\\\{)?[A-Za-z0-9_]+(?:\\\})?`)

// urlMatches compares a configured URL (which may hold $releasever and
// similar variables) with an expanded one.
func urlMatches(raw, expanded string) bool {
	if raw == expanded {
		return true
	}
	pattern := yumVar.ReplaceAllString(regexp.QuoteMeta(raw), `[^/]+`)
	re, err := regexp.Compile("^" + pattern + "$")
	return err == nil && re.MatchString(expanded)
}

// repoIDs maps the allowed sources to yum repository ids; nil means no limit.
func (d *dnf) repoIDs(s Sources) ([]string, error) {
	if len(s.Repos) == 0 && !s.InternalOnly {
		return nil, nil
	}
	secs, err := yumSections(d.root)
	if err != nil {
		return nil, err
	}
	var ids []string
	if len(s.Repos) == 0 {
		for _, sec := range secs {
			internal := sec.enabled && len(sec.urls) > 0
			for _, u := range sec.urls {
				if repo.Classify(u, nil) != "internal" {
					internal = false
				}
			}
			if internal {
				ids = appendNew(ids, sec.id)
			}
		}
	}
	for _, r := range s.Repos {
		if r.Kind != "" && r.Kind != "yum" || s.InternalOnly && r.Location != "internal" {
			continue
		}
		id := ""
		for pass := 0; pass < 2 && id == ""; pass++ {
			for _, sec := range secs {
				if pass == 0 && sec.file != r.File {
					continue
				}
				for _, u := range sec.urls {
					if urlMatches(u, r.URL) {
						id = sec.id
					}
				}
			}
		}
		if id != "" {
			ids = appendNew(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("no allowed yum repository")
	}
	for _, id := range ids {
		if !ValidName(id) {
			return nil, fmt.Errorf("invalid repository id %q", id)
		}
	}
	return ids, nil
}

func (d *dnf) repoOpts(s Sources) ([]string, error) {
	ids, err := d.repoIDs(s)
	if err != nil || ids == nil {
		return nil, err
	}
	return []string{"--disablerepo=*", "--enablerepo=" + strings.Join(ids, ",")}, nil
}

func (d *dnf) Refresh(ctx context.Context, s Sources) error {
	opts, err := d.repoOpts(s)
	if err != nil {
		return err
	}
	_, err = run(ctx, d.run, rpmEnv, "", d.Name(), append([]string{"makecache", "-q"}, opts...)...)
	return err
}

func (d *dnf) installArgs(verb string, opts []string) []string {
	args := []string{verb, "-y", "-q"}
	if !d.yum {
		args = append(args, "--setopt=install_weak_deps=False")
	}
	return append(args, opts...)
}

func (d *dnf) Plan(ctx context.Context, s Sources, targets []Pkg) ([]Change, error) {
	specs, err := nevras(targets)
	if err != nil {
		return nil, err
	}
	opts, err := d.repoOpts(s)
	if err != nil {
		return nil, err
	}
	inst, err := d.Installed(ctx)
	if err != nil {
		return nil, err
	}
	args := []string{"install", "--assumeno"}
	if !d.yum {
		args = append(args, "--setopt=install_weak_deps=False")
	}
	args = append(append(args, opts...), specs...)
	stdout, stderr, code, err := d.run.Run(ctx, d.Name(), args, rpmEnv, "")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.Name(), err)
	}
	text := string(stdout) + "\n" + string(stderr)
	if code != 0 && !(code == 1 && (strings.Contains(text, "Operation aborted") || strings.Contains(text, "Exiting on user command"))) {
		ce := &cmdError{name: d.Name(), code: code, stderr: text}
		if isLockError(ce) {
			return nil, fmt.Errorf("%w: %w", ErrDBLocked, ce)
		}
		return nil, ce
	}
	return parseDnfTable(stdout, inst), nil
}

// parseDnfTable reads the transaction table of dnf/yum install --assumeno.
// From versions come from the installed list (the table shows only the new
// ones); versions without an epoch get "0:".
func parseDnfTable(b []byte, installed []Pkg) []Change {
	inst := stateOf(installed)
	var out []Change
	section, pending := "", ""
	for _, raw := range lines(b) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "=") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "transaction summary") {
			break
		}
		if raw[0] != ' ' && raw[0] != '\t' && strings.HasSuffix(trimmed, ":") {
			section, pending = dnfSection(low), ""
			continue
		}
		if section == "" || section == "skip" {
			continue
		}
		f := strings.Fields(trimmed)
		if pending != "" {
			f = append([]string{pending}, f...)
			pending = ""
		}
		if f[0] == "replacing" {
			continue
		}
		if len(f) == 1 {
			pending = f[0] // dnf4 wraps a long name onto its own line
			continue
		}
		if len(f) < 4 {
			continue
		}
		name, arch, version := f[0], f[1], f[2]
		if !strings.Contains(version, ":") {
			version = "0:" + version
		}
		if section == "remove" {
			out = append(out, Change{Name: name, Arch: arch, From: version})
			continue
		}
		from := ""
		if vs := inst.versions(name, arch); len(vs) == 1 {
			from = vs[0]
		}
		out = append(out, Change{Name: name, Arch: arch, From: from, To: version})
	}
	return out
}

func dnfSection(header string) string {
	switch {
	case strings.Contains(header, "remov") || strings.Contains(header, "erasing"):
		return "remove"
	case strings.Contains(header, "skip"):
		return "skip"
	case strings.Contains(header, "install") || strings.Contains(header, "upgrad") || strings.Contains(header, "updat") ||
		strings.Contains(header, "downgrad"):
		return "install"
	}
	return "skip"
}

// rpmFileName is the file name dnf download and yumdownloader write.
func rpmFileName(p Pkg) string {
	arch := p.Arch
	if arch == "" {
		arch = "*"
	}
	return p.Name + "-" + stripEpoch(p.Version) + "." + arch + ".rpm"
}

func (d *dnf) Fetch(ctx context.Context, dir string, pkgs []Pkg) ([]string, []Pkg, error) {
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
		spec, err := nevra(p)
		if err != nil {
			return files, missing, err
		}
		if f := findIn(dir, p); f != "" {
			files = append(files, f)
			continue
		}
		if cached := d.cached(p); cached != "" {
			if f, err := copyInto(dir, cached); err == nil {
				files = append(files, f)
				continue
			}
		}
		name, args := "dnf", []string{"download", "-q", "--destdir=" + dir, spec}
		if d.yum {
			name, args = "yumdownloader", []string{"-q", "--destdir=" + dir, spec}
		}
		if _, err := run(ctx, d.run, rpmEnv, dir, name, args...); err != nil {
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

// cached finds a kept package file in the dnf, dnf5 or yum cache.
func (d *dnf) cached(p Pkg) string {
	for _, pattern := range []string{"var/cache/dnf/*/packages", "var/cache/libdnf5/*/packages", "var/cache/yum/*/*/*/packages"} {
		matches, _ := filepath.Glob(filepath.Join(d.root, filepath.FromSlash(pattern), rpmFileName(p)))
		if f := oldFileFor(matches, p.Name, p.Arch, p.Version); f != "" {
			return f
		}
	}
	return ""
}

func (d *dnf) Install(ctx context.Context, s Sources, targets []Pkg) error {
	specs, err := nevras(targets)
	if err != nil {
		return err
	}
	opts, err := d.repoOpts(s)
	if err != nil {
		return err
	}
	_, err = run(ctx, d.run, rpmEnv, "", d.Name(), append(d.installArgs("install", opts), specs...)...)
	return err
}

func (d *dnf) isDnf5(ctx context.Context) bool {
	if d.five != nil {
		return *d.five
	}
	five := false
	if !d.yum {
		if out, _, code, err := d.run.Run(ctx, "dnf", []string{"--version"}, rpmEnv, ""); err == nil && code == 0 {
			five = strings.Contains(strings.ToLower(string(out)), "dnf5")
		}
	}
	d.five = &five
	return five
}

// Restore downgrades or reinstalls the previous package files and removes
// the new packages in one transaction.
func (d *dnf) Restore(ctx context.Context, files []string, remove []Pkg) error {
	if len(files)+len(remove) == 0 {
		return nil
	}
	var abs []string
	for _, f := range files {
		a, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		abs = append(abs, a)
	}
	var down, add []string
	if len(abs) > 0 {
		out, err := run(ctx, d.run, rpmEnv, "", "rpm", append([]string{"-qp", "--qf", `%{NAME}\t%{ARCH}\n`}, abs...)...)
		if err != nil {
			return err
		}
		inst, err := d.Installed(ctx)
		if err != nil {
			return err
		}
		cur := stateOf(inst)
		names := strings.Fields(strings.ReplaceAll(string(out), "\t", " "))
		for i, f := range abs {
			if 2*i+1 < len(names) && len(cur.versions(names[2*i], names[2*i+1])) > 0 {
				down = append(down, f)
			} else {
				add = append(add, f)
			}
		}
	}
	var rm []string
	for _, p := range remove {
		s, err := nevra(p)
		if p.Version == "" {
			s, err = p.Name, nil
			if p.Arch != "" {
				s += "." + p.Arch
			}
			if !ValidName(p.Name) {
				err = fmt.Errorf("invalid package %q", p.Name)
			}
		}
		if err != nil {
			return err
		}
		rm = append(rm, s)
	}
	if d.isDnf5(ctx) {
		args := []string{"do", "-y"}
		if len(down) > 0 {
			args = append(append(args, "--action=downgrade"), down...)
		}
		if len(add) > 0 {
			args = append(append(args, "--action=install"), add...)
		}
		if len(rm) > 0 {
			args = append(append(args, "--action=remove"), rm...)
		}
		_, err := run(ctx, d.run, rpmEnv, "", "dnf", args...)
		return err
	}
	var script strings.Builder
	if len(down) > 0 {
		script.WriteString("downgrade " + strings.Join(down, " ") + "\n")
	}
	if len(add) > 0 {
		script.WriteString("install " + strings.Join(add, " ") + "\n")
	}
	if len(rm) > 0 {
		script.WriteString("remove " + strings.Join(rm, " ") + "\n")
	}
	script.WriteString("run\n")
	f, err := os.CreateTemp("", "scve-restore-*.txt")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, werr := f.WriteString(script.String())
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	_, err = run(ctx, d.run, rpmEnv, "", d.Name(), "shell", "-y", f.Name())
	return err
}

// Available lists the versions the allowed repositories offer for names.
func (d *dnf) Available(ctx context.Context, s Sources, names []string) ([]Offer, error) {
	for _, n := range names {
		if !ValidName(n) {
			return nil, fmt.Errorf("invalid package %q", n)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	opts, err := d.repoOpts(s)
	if err != nil {
		return nil, err
	}
	qf := `%{name}\t%{epoch}:%{version}-%{release}\t%{arch}\t%{repoid}\n`
	name, args := "dnf", []string{"repoquery", "-q", "--available", "--qf", qf}
	if d.yum {
		name, args = "repoquery", []string{"-q", "--show-duplicates", "--qf", qf}
	}
	out, err := run(ctx, d.run, rpmEnv, "", name, append(append(args, opts...), names...)...)
	if err != nil {
		return nil, err
	}
	secs, _ := yumSections(d.root)
	return parseRepoquery(out, secs), nil
}

func parseRepoquery(b []byte, secs []yumSection) []Offer {
	var out []Offer
	for _, l := range lines(b) {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if len(f) != 4 || f[0] == "" {
			continue
		}
		v := f[1]
		if rest, ok := strings.CutPrefix(v, "(none):"); ok {
			v = "0:" + rest
		}
		if !strings.Contains(v, ":") {
			v = "0:" + v
		}
		url := f[3]
		for _, sec := range secs {
			if sec.id == f[3] && len(sec.urls) > 0 {
				url = sec.urls[0]
			}
		}
		out = append(out, Offer{Name: f[0], Arch: f[2], Version: v, Repo: url})
	}
	return out
}
