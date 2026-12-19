package patch

// dnf (4 and 5) and yum backend.
//
// Command references:
// https://dnf.readthedocs.io/en/latest/conf_ref.html (exit_on_lock)
// https://dnf.readthedocs.io/en/latest/command_ref.html#shell-command
// https://dnf5.readthedocs.io/en/latest/commands/do.8.html
// https://dnf5.readthedocs.io/en/latest/commands/download.8.html
// https://dnf-plugins-core.readthedocs.io/en/latest/download.html
// https://man7.org/linux/man-pages/man8/yum.8.html
// https://man7.org/linux/man-pages/man1/yumdownloader.1.html
// https://rpm.org/docs/6.0.x/man/rpm.8
//   - rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n' prints
//     "(none)" for a missing epoch, written here as "0":
//     https://rpm.org/docs/ (query formats)
//   - --disablerepo='*' --enablerepo=<id,...> (dnf4, yum), --repo=<ids> (dnf5)
//     https://dnf5.readthedocs.io/en/latest/dnf5.8.html
//     and https://dnf.readthedocs.io/en/latest/command_ref.html
//     and https://dnf5.readthedocs.io/
//   - install --assumeno prints the transaction table and exits 1 without
//     changing anything (dnf4/dnf5/yum)
//   - dnf download --destdir=<dir> (dnf-plugins-core / dnf5), yumdownloader
//     --destdir=<dir> (yum-utils)
//   - one transaction with downgrades of local rpm files and removals: dnf4 and
//     yum "shell <script>" with "downgrade", "install", "remove", "run";
//     dnf5 "do --action=..."
//   - versionlock list: dnf4 "name-epoch:version-release.arch", yum
//     "epoch:name-version-release.arch", dnf5 "Package name: name"
//   - dnf repoquery --available --qf, yum repoquery --show-duplicates --qf
//

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
)

const rpmFormat = `%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n`

var rpmEnv = []string{"LC_ALL=C"}

type dnf struct {
	run       Runner
	yum       bool
	root      string
	suffixes  []string
	five      *bool // dnf5, detected once
	versionMu sync.Mutex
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

// https://rpm.org/docs/6.0.x/man/rpmdb.8
func (d *dnf) databaseHealth(ctx context.Context) error {
	out, stderr, code, err := d.run.Run(ctx, "rpmdb", []string{"--verifydb"}, rpmEnv, "")
	if err != nil {
		return err
	}
	if code != 0 || len(out) > 0 || len(stderr) > 0 {
		return detailError("patch.badDatabase", "rpm")
	}
	return nil
}

func (d *dnf) Holds(ctx context.Context) ([]string, error) {
	opts, cleanup, err := d.queryOptions(ctx, false)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	out, err := run(ctx, d.run, rpmEnv, "", d.Name(), append([]string{"versionlock", "list", "-q", "--cacheonly"}, opts...)...)
	if err != nil {
		// An absent optional plugin is distinct from a broken lock file.
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "no such command: versionlock") || strings.Contains(msg, "no such command: 'versionlock'") || strings.Contains(msg, "unknown command: versionlock") {
			return nil, nil
		}
		return nil, err
	}
	return parseVersionlock(out), nil
}

var lockENVRA = regexp.MustCompile(`^\d+:(.+)-[^-]+-[^-]+$`) // yum: epoch:name-version-release.arch

// nevra is "name-epoch:version-release.arch" (arch omitted when empty).
func nevra(p Pkg) (string, error) {
	if !ValidName(p.Name) || !ValidName(p.Version) || (p.Arch != "" && !ValidName(p.Arch)) {
		return "", detailError("patch.invalidPkg", p.Name+"="+p.Version)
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
	id, file           string
	urls, keys         []string
	mirror, hasEnabled bool
	enabled            bool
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
	inKey := false
	inMirror := false
	for _, raw := range lines(b) {
		line := strings.TrimSpace(raw)
		// Match repo.ParseYum's inline comment handling for enabled and
		// baseurl, including disabled entries sharing a URL with another id.
		for i, ch := range line {
			if (ch == '#' || ch == ';') && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
				line = strings.TrimSpace(line[:i])
				break
			}
		}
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
		scheme, _, hasScheme := strings.Cut(line, "://")
		if inURL && (raw[0] == ' ' || raw[0] == '\t') && hasScheme && !strings.Contains(scheme, "=") {
			if inKey {
				cur.keys = append(cur.keys, strings.Fields(line)...)
			} else {
				if inMirror {
					cur.mirror = true
				}
				cur.urls = append(cur.urls, strings.Fields(line)...)
			}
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
			cur.hasEnabled = true
			switch strings.ToLower(value) {
			case "1", "yes", "true", "on":
			default:
				cur.enabled = false
			}
		case "gpgkey":
			cur.keys = append(cur.keys, strings.Fields(value)...)
			inKey, inURL = true, true
		case "baseurl", "mirrorlist", "metalink":
			inMirror = !strings.EqualFold(strings.TrimSpace(key), "baseurl")
			if inMirror && value != "" {
				cur.mirror = true
			}
			inKey = false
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
	return d.configuredIDs(s, d.suffixes, false)
}

func sectionCounts(secs []yumSection) map[string]int {
	counts := make(map[string]int)
	for _, sec := range secs {
		counts[sec.id]++
	}
	return counts
}

func (d *dnf) configuredIDs(s Sources, suffixes []string, overrides bool) ([]string, error) {
	if len(s.Repos) == 0 && !s.InternalOnly {
		return nil, nil
	}
	secs, err := yumSections(d.root)
	if err != nil {
		return nil, err
	}
	host, err := repo.ParseYum(d.root, nil)
	if err != nil {
		return nil, err
	}
	var ids []string
	seen := sectionCounts(secs)
	for _, sec := range secs {
		if s.InternalOnly && !safeEndpoints(sec, suffixes) {
			continue
		}
		if (!sec.enabled && !overrides) || len(sec.urls) == 0 || seen[sec.id] != 1 || sec.id == "main" {
			continue
		}
		ok := true
		for _, u := range sec.urls {
			if strings.Contains(u, ",") || !slices.ContainsFunc(host, func(r repo.Repo) bool { return (r.Enabled || overrides) && r.File == sec.file && r.URL == u }) ||
				s.InternalOnly && repo.Classify(u, suffixes) != "internal" {
				ok = false
				break
			}
			if len(s.Repos) > 0 && !slices.ContainsFunc(s.Repos, func(r repo.Repo) bool {
				return (r.Kind == "" || r.Kind == "yum") && r.Suite == "" && len(r.Components) == 0 && urlMatches(u, r.URL)
			}) {
				ok = false
				break
			}
		}
		if ok {
			ids = append(ids, sec.id)
		}
	}
	if len(ids) == 0 {
		return nil, detailError("patch.noRepo", "yum")
	}
	for _, id := range ids {
		if !ValidName(id) {
			return nil, detailError("patch.invalidRepo", id)
		}
	}
	return ids, nil
}

func (d *dnf) repoOpts(ctx context.Context, s Sources) ([]string, error) {
	suffixes := policySuffixes(ctx, d.suffixes)
	if len(s.Repos) == 0 && !s.InternalOnly {
		return nil, nil
	}
	if err := checkDNFVariables(); err != nil {
		return nil, err
	}
	five, err := d.detectDnf5(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := d.configuredIDs(s, suffixes, five)
	if err != nil || ids == nil {
		return nil, err
	}
	if !d.yum {
		ids, err = d.effectiveIDs(ctx, s, ids, suffixes)
		if err != nil {
			return nil, err
		}
		if five {
			return []string{"--repo=" + strings.Join(ids, ",")}, nil
		}
	}
	return []string{"--disablerepo=*", "--enablerepo=" + strings.Join(ids, ",")}, nil
}

func (d *dnf) lockOpts(ctx context.Context) []string {
	if d.isDnf5(ctx) {
		return nil
	}
	return []string{"--setopt=exit_on_lock=True"}
}

// DNF5 waits inside a blocking fcntl call and has no exit_on_lock.
// Check for competing readers and writers before starting the transaction.
// DNF5 has no bounded write lock. A competitor can still win the small
// race after this probe. Accept that wait rather than kill a live transaction.
// https://dnf5.readthedocs.io/en/latest/dnf5.8.html (dump-main-config)
// https://github.com/rpm-software-management/dnf5/blob/main/libdnf5/base/base.cpp
// https://github.com/rpm-software-management/dnf5/blob/main/libdnf5/utils/locker.cpp
func (d *dnf) checkWriteLock(ctx context.Context) error {
	out, err := run(ctx, d.run, rpmEnv, "", d.Name(), "--dump-main-config")
	if err != nil {
		return err
	}
	// 5.4.2.0 moved the lock to the state directory, 5.4.2.1 moved
	// it back. Probe both so vendor backports need no version heuristic.
	// https://github.com/rpm-software-management/dnf5/blob/main/CHANGELOG.md
	// https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html
	for _, path := range repoLockPaths(d.root, out) {
		if err := checkRepoLock(path); err != nil {
			return err
		}
	}
	return nil
}

func repoLockPaths(root string, config []byte) []string {
	dirs := []string{"/var/lib/dnf", "/usr/lib/sysimage/libdnf5"}
	for _, line := range lines(config) {
		k, dir, ok := strings.Cut(line, "=")
		switch strings.TrimSpace(k) {
		case "persistdir", "system_state_dir":
			if ok && strings.TrimSpace(dir) != "" {
				dirs = appendNew(dirs, strings.TrimSpace(dir))
			}
		}
	}
	for i, dir := range dirs {
		dirs[i] = filepath.Join(root, dir, "system-repo.lock")
	}
	return dirs
}

// A probe failure precedes the writer and must never expand rollback scope.
type probeFailure struct{ error }

func (p *probeFailure) Unwrap() error { return p.error }

// Probe after repository validation and reading local RPM headers, as
// close as possible to the actual systemd-run invocation.
func (d *dnf) probeWriter(ctx context.Context) error {
	if left, ok := ctx.Value(lockBudget{}).(time.Duration); ok {
		probe, cancel := context.WithTimeout(ctx, left)
		defer cancel()
		five, err := d.detectDnf5(probe)
		if err == nil && five {
			err = d.checkWriteLock(probe)
		}
		if probe.Err() != nil {
			return ErrDBLocked
		}
		return err
	}
	return nil
}

func (d *dnf) write(ctx context.Context, args []string) error {
	if err := prepareWriter(ctx, d, d.probeWriter); err != nil {
		return err
	}
	_, err := run(writeContext(ctx), d.run, rpmEnv, "", d.Name(), args...)
	return err
}

func (d *dnf) Refresh(ctx context.Context, s Sources) error {
	opts, err := d.repoOpts(ctx, s)
	if err != nil {
		return err
	}
	_, err = run(ctx, d.run, rpmEnv, "", d.Name(), append(append([]string{"makecache", "-q"}, d.lockOpts(ctx)...), opts...)...)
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
	opts, err := d.repoOpts(ctx, s)
	if err != nil {
		return nil, err
	}
	inst, err := d.Installed(ctx)
	if err != nil {
		return nil, err
	}
	query, cleanup, err := d.queryOptions(ctx, true)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	args := append([]string{"install", "--assumeno", "--cacheonly"}, query...)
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
		if code == 200 || isLockError(ce) {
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
		// https://github.com/rpm-software-management/dnf/blob/master/dnf/cli/output.py
		if f[0] == "replacing" {
			if len(f) >= 3 {
				n, a, v := f[1], "", f[2]
				if len(f) >= 4 && !strings.Contains(f[2], "-") {
					a, v = f[2], f[3]
				} else if i := strings.LastIndex(n, "."); i > 0 {
					n, a = n[:i], n[i+1:]
				}
				if !strings.Contains(v, ":") {
					v = "0:" + v
				}
				c := Change{Name: n, Arch: a, From: v}
				if !slices.Contains(out, c) && !slices.ContainsFunc(out, func(x Change) bool { return x.Name == n && x.Arch == a && x.From == v }) {
					out = append(out, c)
				}
			}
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
		// Installing a new kernel is an addition even when there is
		// currently just one installed version. Removals have their own row.
		if vs := inst.versions(name, arch); len(vs) == 1 && !kernelName(name) {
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
	if err := durableDir(dir); err != nil {
		return nil, nil, err
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, nil, err
	}
	src := policy(ctx)
	opts, err := d.repoOpts(ctx, src)
	if err != nil {
		return nil, nil, err
	}
	if !d.yum {
		opts = append(opts, d.lockOpts(ctx)...)
	}
	var files []string
	var missing []Pkg
	for _, p := range pkgs {
		spec, err := nevra(p)
		if err != nil {
			return files, missing, err
		}
		cache := ""
		if !src.InternalOnly && len(src.Repos) == 0 {
			cache = d.cached(p)
		}
		f, err := saveArchive(ctx, d, dir, p, cache, func(stage string) error {
			name, args := "dnf", []string{"download", "-q", "--destdir=" + stage}
			if d.yum {
				name, args = "yumdownloader", []string{"-q", "--destdir=" + stage}
			}
			_, err := run(ctx, d.run, rpmEnv, stage, name, append(append(args, opts...), spec)...)
			return err
		})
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
		return &probeFailure{err}
	}
	opts, err := d.repoOpts(ctx, s)
	if err != nil {
		return &probeFailure{err}
	}
	return d.write(ctx, append(d.installArgs("install", append(opts, d.lockOpts(ctx)...)), specs...))
}

func (d *dnf) isDnf5(ctx context.Context) bool {
	five, _ := d.detectDnf5(ctx)
	return five
}

// A failed version probe is not proof that DNF4 policy or query options
// are safe. Do not cache failures.
func (d *dnf) detectDnf5(ctx context.Context) (bool, error) {
	d.versionMu.Lock()
	defer d.versionMu.Unlock()
	if d.five != nil {
		return *d.five, nil
	}
	five := false
	if !d.yum {
		out, err := run(ctx, d.run, rpmEnv, "", "dnf", "--version")
		if err != nil || ctx.Err() != nil {
			return false, errors.Join(err, ctx.Err())
		}
		five = strings.Contains(strings.ToLower(string(out)), "dnf5")
	}
	d.five = &five
	return five, nil
}

// Restore downgrades or reinstalls the previous package files and removes
// the new packages in one transaction.
func (d *dnf) Restore(ctx context.Context, files []string, remove []Pkg) (result error) {
	if len(files)+len(remove) == 0 {
		return nil
	}
	opts, err := d.repoOpts(ctx, policy(ctx))
	if err != nil {
		return err
	}
	opts = append(opts, d.lockOpts(ctx)...)
	var abs []string
	for _, f := range files {
		if strings.ContainsAny(f, "\r\n\x00") || filepath.Ext(f) != ".rpm" {
			return detailError("patch.invalidFile", "RPM")
		}
		a, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		if strings.ContainsAny(a, "\r\n\x00") {
			return detailError("patch.invalidFile", "RPM")
		}
		abs = append(abs, a)
	}
	actions := map[string][]string{}
	byAction := map[string][]string{}
	if len(abs) > 0 {
		out, err := run(ctx, d.run, rpmEnv, "", "rpm", append([]string{"-qp", "--qf", rpmFormat}, abs...)...)
		if err != nil {
			return err
		}
		meta := parseRPMQuery(out)
		if len(meta) != len(abs) {
			return detailError("patch.invalidFile", "RPM")
		}
		inst, err := d.Installed(ctx)
		if err != nil {
			return err
		}
		cur := stateOf(inst)
		for i, p := range meta {
			spec, err := nevra(p)
			if err != nil {
				return err
			}
			action, err := restoreAction(p, cur.versions(p.Name, p.Arch))
			if err != nil {
				return err
			}
			byAction[action] = append(byAction[action], spec)
			actions[action] = append(actions[action], abs[i])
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
			if !ValidName(p.Name) || (p.Arch != "" && !ValidName(p.Arch)) {
				err = detailError("patch.invalidPkg", p.Name)
			}
		}
		if err != nil {
			return err
		}
		rm = append(rm, s)
	}
	if d.isDnf5(ctx) {
		args := append([]string{"do", "-y"}, opts...)
		for _, action := range []string{"downgrade", "upgrade", "reinstall", "install"} {
			if fs := actions[action]; len(fs) > 0 {
				args = append(append(args, "--action="+action), fs...)
			}
		}
		if len(rm) > 0 {
			args = append(append(args, "--action=remove"), rm...)
		}
		return d.write(ctx, args)
	}
	var script strings.Builder
	if len(abs) > 0 {
		// DNF4 can add local files only before the first goal. For a mixed
		// transaction "install" selects exact local RPMs in either direction.
		// Equal EVRs require an explicit reinstall using the now-loaded NEVRA.
		// https://github.com/rpm-software-management/dnf/blob/master/dnf/base.py
		// https://github.com/rpm-software-management/dnf/blob/master/dnf/cli/commands/shell.py
		verb := "install"
		if len(actions) == 1 {
			for k := range actions {
				verb = k
			}
		}
		script.WriteString(verb)
		for _, p := range abs {
			script.WriteString(" '" + strings.ReplaceAll(p, "'", "'\"'\"'") + "'")
		}
		script.WriteString("\n")
		if len(actions) > 1 {
			// The command-line repository is now populated. Refine the goals by
			// exact NEVRA without passing a local file in another subcommand.
			for _, action := range []string{"upgrade", "downgrade", "reinstall"} {
				if names := byAction[action]; len(names) > 0 {
					script.WriteString(action + " " + strings.Join(names, " ") + "\n")
				}
			}
		}
	}
	if len(rm) > 0 {
		script.WriteString("remove " + strings.Join(rm, " ") + "\n")
	}
	script.WriteString("run\n")
	parent, err := writerInputDir(ctx)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(parent, "scve-restore-*.txt")
	if err != nil {
		return err
	}
	defer cleanupWriterInput(&result, func() { _ = os.Remove(f.Name()) })
	_, werr := f.WriteString(script.String())
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	return d.write(ctx, append(append([]string{"shell", "-y"}, opts...), f.Name()))
}

// Available lists the versions the allowed repositories offer for names.
func (d *dnf) Available(ctx context.Context, s Sources, names []string) ([]Offer, error) {
	ctx, cancel := withDefault(ctx, defaultLockWait)
	defer cancel()
	for _, n := range names {
		if !ValidName(n) {
			return nil, detailError("patch.invalidPkg", n)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	opts, err := d.repoOpts(ctx, s)
	if err != nil {
		return nil, err
	}
	qf := `%{name}\t%{epoch}:%{version}-%{release}\t%{arch}\t%{repoid}\n`
	name, args := "dnf", []string{"repoquery", "-q", "--available", "--qf", qf}
	if d.yum {
		name, args = "repoquery", []string{"-q", "--show-duplicates", "--cache", "--qf", qf}
	} else {
		args = append(args, "--cacheonly")
		if d.isDnf5(ctx) {
			args[3] = "--queryformat"
			// DNF5 expands only the newline escape, not backslash-t.
			// https://github.com/rpm-software-management/dnf5/blob/main/libdnf5-cli/output/repoqueryformat.cpp
			args[4] = strings.ReplaceAll(qf, `\t`, "\t")
		}
		query, cleanup, err := d.queryOptions(ctx, true)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		args = append(args, query...)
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

// Query every incoming NEVRA in the solved plan (including dependencies).
// https://dnf5.readthedocs.io/en/latest/commands/repoquery.8.html
// https://dnf.readthedocs.io/en/latest/command_ref.html#repoquery-command
func (d *dnf) DownloadSize(ctx context.Context, s Sources, pkgs []Pkg) (uint64, error) {
	opts, err := d.repoOpts(ctx, s)
	if err != nil {
		return 0, err
	}
	query, cleanup, err := d.queryOptions(ctx, true)
	if err != nil {
		return 0, err
	}
	defer cleanup()
	var total uint64
	for _, p := range pkgs {
		spec, err := nevra(p)
		if err != nil {
			return 0, err
		}
		name, args := "dnf", []string{"repoquery", "--available", "-q", "--cacheonly", "--qf", "%{downloadsize}"}
		if d.yum {
			name, args = "repoquery", []string{"-q", "--cache", "--show-duplicates", "--qf", "%{packagesize}"}
		}
		if !d.yum {
			if d.isDnf5(ctx) {
				args[4] = "--queryformat"
				args[5] += `\n`
			}
			args = append(args, query...)
		}
		out, err := run(ctx, d.run, rpmEnv, "", name, append(append(args, opts...), spec)...)
		if err != nil {
			return 0, err
		}
		var size uint64
		for _, v := range strings.Fields(string(out)) {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, err
			}
			size = max(size, n)
		}
		if size == 0 || size > ^uint64(0)-total {
			return 0, detailError(ReasonSpaceUnknown)
		}
		total += size
	}
	return total, nil
}

// https://rpm.org/docs/6.0.x/man/rpm-version.7
func restoreAction(p Pkg, versions []string) (string, error) {
	if len(versions) == 0 {
		return "install", nil
	}
	if slices.Contains(versions, p.Version) {
		return "reinstall", nil
	}
	if kernelName(p.Name) || len(versions) > 1 {
		return "install", nil
	}
	c, err := match.CompareVersions("Red Hat", p.Version, versions[0])
	if err != nil {
		return "", err
	}
	if c < 0 {
		return "downgrade", nil
	}
	if c > 0 {
		return "upgrade", nil
	}
	return "reinstall", nil
}
