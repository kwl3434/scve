package patch_test

// In-memory fakes for the M3a engine tests (docs/spec/m3-patch.md, "Tests").
// Nothing here runs apt, dpkg, rpm, dnf, yum or systemctl, and nothing uses
// the network. All waiting goes through a fake clock (Engine.Now, Engine.Sleep).
//
// Expected values in the tests are derived from the spec rules, not from an
// implementation. Assumptions the spec does not spell out are marked "assumption".

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// t0 is where every fake clock starts.
var t0 = time.Date(2026, time.December, 18, 0, 0, 0, 0, time.UTC)

const (
	verOld    = "3.0.2-0ubuntu1.10"
	verFix    = "3.0.2-0ubuntu1.12"
	verNext   = "3.0.2-0ubuntu1.13"
	verNginx  = "1.18.0-6ubuntu14.4"
	curlOld   = "0:7.76.1-26.el9"
	curlNew   = "0:7.76.1-29.el9"
	nghttpOld = "0:1.43.0-5.el9"
	nghttpNew = "0:1.43.0-6.el9"
	healthURL = "http://127.0.0.1:8080/health"
	mib       = uint64(1) << 20
)

var (
	internalRepo = repo.Repo{Kind: "apt", URL: "http://mirror.corp.example/ubuntu", Suite: "jammy-security", Components: []string{"main"}, Enabled: true, Location: "internal", File: "etc/apt/sources.list.d/corp.list"}
	externalRepo = repo.Repo{Kind: "apt", URL: "http://security.ubuntu.com/ubuntu", Suite: "jammy-security", Components: []string{"main"}, Enabled: true, Location: "external", File: "etc/apt/sources.list"}
	yumInternal  = repo.Repo{Kind: "yum", URL: "http://mirror.corp.example/rocky/9/BaseOS/x86_64/os/", Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}
)

// errDBLocked is what the fake package manager returns while another process
// holds the package database lock. The contract has no sentinel for this, so
// the engine can only see an error from the package manager (assumption: it
// retries such errors through Engine.Sleep until LockWait has passed).
var errDBLocked = errors.New("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (unattended-upgr)")

var terminalStates = map[string]bool{
	"done": true, "refused": true, "unhealthy-before": true, "aborted": true,
	"rolled-back": true, "rollback-failed": true, "failed-needs-human": true,
}

func pkg(name, arch, version string) patch.Pkg {
	return patch.Pkg{Name: name, Arch: arch, Version: version}
}

func chg(name, arch, from, to string) patch.Change {
	return patch.Change{Name: name, Arch: arch, From: from, To: to}
}

// pkgFile is the base name the fake gives a fetched package file. ':' (rpm and
// dpkg epochs) is encoded as %3a so the name is valid on Windows too.
func pkgFile(ext string, p patch.Pkg) string {
	safe := strings.NewReplacer(":", "%3a", "/", "_", `\`, "_", " ", "_", "\n", "_", ";", "_")
	return safe.Replace(p.Name) + "_" + safe.Replace(p.Version) + "_" + safe.Replace(p.Arch) + "." + ext
}

// ---------------------------------------------------------------- fake clock

type fakeClock struct {
	t       *testing.T
	mu      sync.Mutex
	now     time.Time
	sleeps  int
	onSleep func(ctx context.Context, d time.Duration)
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Sleep advances the fake clock instead of waiting. It returns ctx.Err() when
// the context is done, like a real sleep would.
func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps++
	n := c.sleeps
	hook := c.onSleep
	c.mu.Unlock()
	if n > 200000 {
		c.t.Errorf("fake clock: more than 200000 sleeps; the engine seems to loop forever")
		return errors.New("fake clock: too many sleeps")
	}
	if hook != nil {
		hook(ctx, d)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	if d > 0 {
		c.now = c.now.Add(d)
	}
	c.mu.Unlock()
	return nil
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// ------------------------------------------------------- fake PackageManager

type pmCall struct {
	Method  string
	Phase   string // "before" (no Install yet), "after" (installed), "rollback" (Restore called)
	Time    time.Time
	Sources patch.Sources
	Pkgs    []patch.Pkg
	Dir     string
	Files   []string
	Remove  []patch.Pkg
}

type fakePM struct {
	t   *testing.T
	clk *fakeClock

	mu             sync.Mutex
	name, ext      string
	installed      map[string]patch.Pkg       // name\x00arch -> package
	enabled        []repo.Repo                // what "empty Sources.Repos" means on this host
	offers         map[string]map[string]bool // repo URL -> "name=version"
	holds          []string
	planExtra      []patch.Change                           // extra changes the dry run reports
	planOverride   func(targets []patch.Pkg) []patch.Change // replaces the dry run result
	extra          []patch.Change                           // changes the "real" tool makes beyond the targets
	missing        map[string]bool                          // "name=version" whose package file cannot be fetched
	fetchErr       map[string]error                         // "name=version" -> error returned after earlier pkgs in the same Fetch are saved
	files          map[string]patch.Pkg                     // base name of a known package file -> package it installs
	lockedUntil    time.Time                                // package database locked while clock < lockedUntil
	errs           map[string]error                         // injected error per method
	installApplies int                                      // -1: all targets and extras; n >= 0: only the first n targets
	restoreSkip    map[string]bool                          // packages Restore silently fails to put back
	restoreErrOnly bool                                     // errs["Restore"] is returned before anything is applied
	installs       int
	restores       int
	calls          []pmCall
	multi          map[string]bool // names installed side by side (kernels): one entry per version
	downloadSize   uint64          // what DownloadSize reports (errs["DownloadSize"] makes it unknown)
	// reuseExisting makes Fetch keep a package file that is already in the
	// target directory instead of downloading it again (what a backend does
	// when it finds a matching file it saved earlier).
	reuseExisting bool

	onFetch, onInstall, onRestore func(ctx context.Context)
	// onInstalled runs at the start of every Installed call (before the list
	// is read), so a test can see when the engine reads the installed list.
	onInstalled func()
	// beforeRestore sees the arguments of Restore before anything is applied;
	// changes it makes to the installed set happen inside the same transaction.
	beforeRestore func(files []string, remove []patch.Pkg)
}

func newFakePM(t *testing.T, clk *fakeClock, name, ext string) *fakePM {
	return &fakePM{
		t: t, clk: clk, name: name, ext: ext,
		installed: map[string]patch.Pkg{}, offers: map[string]map[string]bool{},
		missing: map[string]bool{}, fetchErr: map[string]error{}, files: map[string]patch.Pkg{}, errs: map[string]error{},
		restoreSkip: map[string]bool{}, installApplies: -1, multi: map[string]bool{},
	}
}

func pkey(name, arch string) string { return name + "\x00" + arch }

// skeyLocked is the storage key of an installed package: name and arch, plus
// the version for packages that install side by side (p.multi).
func (p *fakePM) skeyLocked(x patch.Pkg) string {
	if p.multi[x.Name] {
		return pkey(x.Name, x.Arch) + "\x00" + x.Version
	}
	return pkey(x.Name, x.Arch)
}

func (p *fakePM) setInstalled(pkgs ...patch.Pkg) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, x := range pkgs {
		p.installed[p.skeyLocked(x)] = x
	}
}

func (p *fakePM) removeInstalled(name, arch string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, x := range p.installed {
		if x.Name == name && x.Arch == arch {
			delete(p.installed, k)
		}
	}
}

func (p *fakePM) hasVersionLocked(name, arch, version string) bool {
	for _, x := range p.installed {
		if x.Name == name && (arch == "" || x.Arch == arch) && x.Version == version {
			return true
		}
	}
	return false
}

func (p *fakePM) offer(r repo.Repo, nameVersions ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.offers[r.URL]
	if m == nil {
		m = map[string]bool{}
		p.offers[r.URL] = m
	}
	for _, nv := range nameVersions {
		m[nv] = true
	}
}

func (p *fakePM) setMissing(name, version string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.missing[name+"="+version] = true
}

func (p *fakePM) phaseLocked() string {
	switch {
	case p.restores > 0:
		return "rollback"
	case p.installs > 0:
		return "after"
	}
	return "before"
}

func (p *fakePM) phase() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.phaseLocked()
}

func (p *fakePM) recordLocked(c pmCall) {
	c.Time = p.clk.Now()
	c.Phase = p.phaseLocked()
	p.calls = append(p.calls, c)
}

func (p *fakePM) lockedLocked() bool { return p.clk.Now().Before(p.lockedUntil) }

// effective returns the repositories a Sources value allows, the way a correct
// backend reads it: empty Repos means every enabled repository, and
// InternalOnly drops everything that is not internal.
func (p *fakePM) effective(s patch.Sources) []repo.Repo {
	repos := s.Repos
	if len(repos) == 0 {
		repos = p.enabled
	}
	var out []repo.Repo
	for _, r := range repos {
		if s.InternalOnly && r.Location != "internal" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (p *fakePM) allowsExternal(s patch.Sources) bool {
	for _, r := range p.effective(s) {
		if r.Location != "internal" {
			return true
		}
	}
	return false
}

func (p *fakePM) offeredLocked(s patch.Sources, name, version string) bool {
	for _, r := range p.effective(s) {
		if p.offers[r.URL][name+"="+version] {
			return true
		}
	}
	return false
}

func (p *fakePM) currentLocked(name, arch string) (patch.Pkg, bool) {
	if arch != "" && !p.multi[name] {
		x, ok := p.installed[pkey(name, arch)]
		return x, ok
	}
	for _, x := range p.installed {
		if x.Name == name && (arch == "" || x.Arch == arch) {
			return x, true
		}
	}
	return patch.Pkg{}, false
}

func (p *fakePM) applyTargetLocked(tg patch.Pkg) {
	arch := tg.Arch
	if cur, ok := p.currentLocked(tg.Name, tg.Arch); ok {
		arch = cur.Arch
	}
	x := patch.Pkg{Name: tg.Name, Arch: arch, Version: tg.Version}
	p.installed[p.skeyLocked(x)] = x
}

func (p *fakePM) applyChangeLocked(c patch.Change) {
	if c.To == "" {
		delete(p.installed, p.skeyLocked(patch.Pkg{Name: c.Name, Arch: c.Arch, Version: c.From}))
		return
	}
	x := patch.Pkg{Name: c.Name, Arch: c.Arch, Version: c.To}
	p.installed[p.skeyLocked(x)] = x
}

func (p *fakePM) listLocked() []patch.Pkg {
	out := make([]patch.Pkg, 0, len(p.installed))
	for _, x := range p.installed {
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b patch.Pkg) int {
		if c := strings.Compare(pkey(a.Name, a.Arch), pkey(b.Name, b.Arch)); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return out
}

func (p *fakePM) list() []patch.Pkg {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.listLocked()
}

func (p *fakePM) count(method string) int {
	return len(p.callsOf(method))
}

func (p *fakePM) callsOf(method string) []pmCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []pmCall
	for _, c := range p.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (p *fakePM) allCalls() []pmCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func (p *fakePM) Name() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.name
}

func (p *fakePM) Installed(ctx context.Context) ([]patch.Pkg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	hook := p.onInstalled
	p.mu.Unlock()
	if hook != nil {
		hook()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Installed"})
	if err := p.errs["Installed"]; err != nil {
		return nil, err
	}
	return p.listLocked(), nil
}

func (p *fakePM) Holds(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Holds"})
	if err := p.errs["Holds"]; err != nil {
		return nil, err
	}
	return slices.Clone(p.holds), nil
}

func (p *fakePM) Refresh(ctx context.Context, s patch.Sources) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Refresh", Sources: s})
	if p.lockedLocked() {
		return errDBLocked
	}
	return p.errs["Refresh"]
}

func (p *fakePM) Plan(ctx context.Context, s patch.Sources, targets []patch.Pkg) ([]patch.Change, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Plan", Sources: s, Pkgs: slices.Clone(targets)})
	if p.lockedLocked() {
		return nil, errDBLocked
	}
	if err := p.errs["Plan"]; err != nil {
		return nil, err
	}
	if p.planOverride != nil {
		return p.planOverride(targets), nil
	}
	var out []patch.Change
	for _, tg := range targets {
		if !p.offeredLocked(s, tg.Name, tg.Version) {
			return nil, fmt.Errorf("E: Version '%s' for '%s' was not found", tg.Version, tg.Name)
		}
		cur, ok := p.currentLocked(tg.Name, tg.Arch)
		arch, from := tg.Arch, ""
		if ok {
			arch, from = cur.Arch, cur.Version
		}
		if p.multi[tg.Name] { // installs next to the versions already there
			if p.hasVersionLocked(tg.Name, arch, tg.Version) {
				continue
			}
			from = ""
		}
		if from == tg.Version {
			continue
		}
		out = append(out, patch.Change{Name: tg.Name, Arch: arch, From: from, To: tg.Version})
	}
	return append(out, p.planExtra...), nil
}

func (p *fakePM) Fetch(ctx context.Context, dir string, pkgs []patch.Pkg) ([]string, []patch.Pkg, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	hook := p.onFetch
	p.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Fetch", Dir: dir, Pkgs: slices.Clone(pkgs)})
	if err := p.errs["Fetch"]; err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	var files []string
	var missing []patch.Pkg
	for _, x := range pkgs {
		if err := p.fetchErr[x.Name+"="+x.Version]; err != nil {
			return files, missing, err
		}
		if p.missing[x.Name+"="+x.Version] {
			missing = append(missing, x)
			continue
		}
		path := filepath.Join(dir, pkgFile(p.ext, x))
		if p.reuseExisting && fileExists(path) {
			p.files[filepath.Base(path)] = x
			files = append(files, path)
			continue
		}
		if err := os.WriteFile(path, []byte("fake package "+x.Name+" "+x.Version+"\n"), 0o644); err != nil {
			return files, missing, err
		}
		p.files[filepath.Base(path)] = x
		files = append(files, path)
	}
	return files, missing, nil
}

func (p *fakePM) Install(ctx context.Context, s patch.Sources, targets []patch.Pkg) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	hook := p.onInstall
	p.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Install", Sources: s, Pkgs: slices.Clone(targets)})
	if p.lockedLocked() {
		return errDBLocked
	}
	for _, tg := range targets {
		if !p.offeredLocked(s, tg.Name, tg.Version) {
			return fmt.Errorf("E: Version '%s' for '%s' was not found", tg.Version, tg.Name)
		}
	}
	p.installs++
	n := len(targets)
	if p.installApplies >= 0 && p.installApplies < n {
		n = p.installApplies
	}
	for _, tg := range targets[:n] {
		p.applyTargetLocked(tg)
	}
	if p.installApplies < 0 {
		for _, c := range p.extra {
			p.applyChangeLocked(c)
		}
	}
	return p.errs["Install"]
}

// Restore behaves like one package-manager transaction: every file is checked
// first, then everything is applied.
func (p *fakePM) Restore(ctx context.Context, files []string, remove []patch.Pkg) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	hook, before := p.onRestore, p.beforeRestore
	p.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	if before != nil {
		before(slices.Clone(files), slices.Clone(remove))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Restore", Files: slices.Clone(files), Remove: slices.Clone(remove)})
	p.restores++
	if p.lockedLocked() {
		return errDBLocked
	}
	if err := p.errs["Restore"]; err != nil && p.restoreErrOnly {
		return err
	}
	var apply []patch.Pkg
	for _, f := range files {
		x, ok := p.files[filepath.Base(f)]
		if !ok {
			return fmt.Errorf("fake %s: %s is not a package file this test knows", p.name, f)
		}
		if _, err := os.Stat(f); err != nil {
			return fmt.Errorf("fake %s: %w", p.name, err)
		}
		apply = append(apply, x)
	}
	for _, x := range apply {
		if !p.restoreSkip[x.Name] {
			p.installed[p.skeyLocked(x)] = x
		}
	}
	// A remove entry with a version removes only that version (rpm NEVRA);
	// without a version it removes every installed version of name/arch.
	for _, r := range remove {
		if p.restoreSkip[r.Name] {
			continue
		}
		for k, x := range p.installed {
			if x.Name == r.Name && (r.Arch == "" || x.Arch == r.Arch) && (r.Version == "" || x.Version == r.Version) {
				delete(p.installed, k)
			}
		}
	}
	return p.errs["Restore"]
}

// DownloadSize reports the download size of the targets from repository
// metadata (apt-get --print-uris; nothing is downloaded). errs["DownloadSize"]
// makes the size unknown.
func (p *fakePM) DownloadSize(ctx context.Context, s patch.Sources, targets []patch.Pkg) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "DownloadSize", Sources: s, Pkgs: slices.Clone(targets)})
	if err := p.errs["DownloadSize"]; err != nil {
		return 0, err
	}
	return p.downloadSize, nil
}

// Available lists the versions the allowed repositories offer (repository
// metadata only: apt-cache madison, dnf repoquery). Nothing is downloaded.
func (p *fakePM) Available(ctx context.Context, s patch.Sources, names []string) ([]patch.Offer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recordLocked(pmCall{Method: "Available", Sources: s})
	if err := p.errs["Available"]; err != nil {
		return nil, err
	}
	var out []patch.Offer
	for _, r := range p.effective(s) {
		for nv := range p.offers[r.URL] {
			name, version, _ := strings.Cut(nv, "=")
			if !slices.Contains(names, name) {
				continue
			}
			arch := ""
			if cur, ok := p.currentLocked(name, ""); ok {
				arch = cur.Arch
			}
			out = append(out, patch.Offer{Name: name, Arch: arch, Version: version, Repo: r.URL})
		}
	}
	slices.SortFunc(out, func(a, b patch.Offer) int {
		return strings.Compare(a.Name+"="+a.Version+" "+a.Repo, b.Name+"="+b.Version+" "+b.Repo)
	})
	return out, nil
}

// unoffer withdraws versions from a repository's metadata.
func (p *fakePM) unoffer(r repo.Repo, nameVersions ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, nv := range nameVersions {
		delete(p.offers[r.URL], nv)
	}
}

// ------------------------------------------------------------- fake Services

type svcCall struct {
	Method, Unit, Phase string
	Changed             []patch.Change
	Time                time.Time
}

type fakeSvc struct {
	clk *fakeClock
	pm  *fakePM

	mu          sync.Mutex
	needRestart func(changed []patch.Change) ([]string, error)
	active      func(unit, phase string, n int) (bool, error) // nil: always active
	reboot      func(phase string) (bool, error)              // nil: never
	restartErr  error
	onRestart   func(unit, phase string)
	counts      map[string]int
	calls       []svcCall
	// txUnit answers Active for the transient units scve runs package
	// changes in ("scve-tx-<id>-<step>", spec "Rules added after the second
	// review"). nil: such a unit is not running (systemctl is-active prints
	// "inactive" for a unit that does not exist). These calls are recorded as
	// "TxUnitActive" so they do not count as health checks.
	txUnit func(unit string, n int) bool
}

const txUnitPrefix = "scve-tx-"

func (s *fakeSvc) record(c svcCall) {
	c.Time = s.clk.Now()
	s.mu.Lock()
	s.calls = append(s.calls, c)
	s.mu.Unlock()
}

func (s *fakeSvc) callsOf(method string) []svcCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []svcCall
	for _, c := range s.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (s *fakeSvc) restartedIn(phase string) []string {
	var out []string
	for _, c := range s.callsOf("Restart") {
		if c.Phase == phase {
			out = append(out, c.Unit)
		}
	}
	return out
}

func (s *fakeSvc) NeedRestart(ctx context.Context, changed []patch.Change) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.record(svcCall{Method: "NeedRestart", Phase: s.pm.phase(), Changed: slices.Clone(changed)})
	s.mu.Lock()
	fn := s.needRestart
	s.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(changed)
}

func (s *fakeSvc) Restart(ctx context.Context, unit string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	phase := s.pm.phase()
	s.mu.Lock()
	hook := s.onRestart
	err := s.restartErr
	s.mu.Unlock()
	if hook != nil {
		hook(unit, phase)
	}
	s.record(svcCall{Method: "Restart", Unit: unit, Phase: phase})
	return err
}

func (s *fakeSvc) Active(ctx context.Context, unit string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	phase := s.pm.phase()
	if strings.HasPrefix(unit, txUnitPrefix) {
		s.mu.Lock()
		k := "txunit\x00" + unit
		s.counts[k]++
		n := s.counts[k]
		fn := s.txUnit
		s.mu.Unlock()
		s.record(svcCall{Method: "TxUnitActive", Unit: unit, Phase: phase})
		if fn == nil {
			return false, nil
		}
		return fn(unit, n), nil
	}
	s.mu.Lock()
	k := unit + "\x00" + phase
	s.counts[k]++
	n := s.counts[k]
	fn := s.active
	s.mu.Unlock()
	s.record(svcCall{Method: "Active", Unit: unit, Phase: phase})
	if fn == nil {
		return true, nil
	}
	return fn(unit, phase, n)
}

func (s *fakeSvc) RebootRequired(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	phase := s.pm.phase()
	s.record(svcCall{Method: "RebootRequired", Phase: phase})
	s.mu.Lock()
	fn := s.reboot
	s.mu.Unlock()
	if fn == nil {
		return false, nil
	}
	return fn(phase)
}

// --------------------------------------------------------------- fake Prober

type probeCall struct {
	Kind, Target, Phase string
	N                   int
	Insecure            bool
	Time                time.Time
}

type fakeProber struct {
	clk *fakeClock
	pm  *fakePM

	mu      sync.Mutex
	http    func(url, phase string, n int) (int, error) // nil: 200
	port    func(addr, phase string, n int) error       // nil: open
	command func(argv []string, phase string, n int) error
	onProbe func(kind, target, phase string, n int)
	onHook  func(argv []string) // called before a hook seen through Command runs
	counts  map[string]int
	calls   []probeCall
	hooks   [][]string // hook argv seen through Command (if the engine runs hooks that way)
}

func (f *fakeProber) note(kind, target string, insecure bool) (string, int) {
	phase := f.pm.phase()
	f.mu.Lock()
	k := kind + "\x00" + target + "\x00" + phase
	f.counts[k]++
	n := f.counts[k]
	f.calls = append(f.calls, probeCall{Kind: kind, Target: target, Phase: phase, N: n, Insecure: insecure, Time: f.clk.Now()})
	hook := f.onProbe
	f.mu.Unlock()
	if hook != nil {
		hook(kind, target, phase, n)
	}
	return phase, n
}

// callsOf returns probes of one kind; empty target or phase matches any.
func (f *fakeProber) callsOf(kind, target, phase string) []probeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []probeCall
	for _, c := range f.calls {
		if c.Kind == kind && (target == "" || c.Target == target) && (phase == "" || c.Phase == phase) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeProber) Port(ctx context.Context, addr string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	phase, n := f.note("port", addr, false)
	f.mu.Lock()
	fn := f.port
	f.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(addr, phase, n)
}

func (f *fakeProber) HTTP(ctx context.Context, url string, insecure bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	phase, n := f.note("http", url, insecure)
	f.mu.Lock()
	fn := f.http
	f.mu.Unlock()
	if fn == nil {
		return 200, nil
	}
	return fn(url, phase, n)
}

func (f *fakeProber) Command(ctx context.Context, argv []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if marker, mode, ok := hookFromArgv(argv); ok {
		f.mu.Lock()
		f.hooks = append(f.hooks, slices.Clone(argv))
		hook := f.onHook
		f.mu.Unlock()
		if hook != nil {
			hook(slices.Clone(argv))
		}
		return runHook(marker, mode)
	}
	phase, n := f.note("command", strings.Join(argv, " "), false)
	f.mu.Lock()
	fn := f.command
	f.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(argv, phase, n)
}

// ------------------------------------------------------------- hook helper
//
// Hooks are argv lists. The engine may run them itself (os/exec) or through
// Prober.Command; both paths are covered: the argv re-runs this test binary
// as TestHookHelper, and the fake Prober recognises the same argv.

const hookTag = "scve-hook"

func hookArgv(marker, mode string) []string {
	return []string{os.Args[0], "-test.run=^TestHookHelper$", "--", hookTag, marker, mode}
}

func hookFromArgv(argv []string) (marker, mode string, ok bool) {
	if len(argv) == 6 && argv[3] == hookTag {
		return argv[4], argv[5], true
	}
	return "", "", false
}

func runHook(marker, mode string) error {
	if f, err := os.OpenFile(marker, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		_, _ = f.WriteString("ran\n")
		_ = f.Close()
	}
	if mode == "fail" {
		return errors.New("exit status 7")
	}
	return nil
}

func TestHookHelper(t *testing.T) {
	args := flag.Args()
	if len(args) != 3 || args[0] != hookTag {
		t.Skip("runs only as a hook helper process")
	}
	if runHook(args[1], args[2]) != nil {
		os.Exit(7)
	}
	os.Exit(0)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ---------------------------------------------------------------- test env

type env struct {
	t     *testing.T
	dir   string
	clk   *fakeClock
	pm    *fakePM
	svc   *fakeSvc
	probe *fakeProber
	eng   *patch.Engine

	mu       sync.Mutex
	free     uint64
	freeDirs []string
}

func debianInitial() []patch.Pkg {
	return []patch.Pkg{pkg("libssl3", "amd64", verOld), pkg("openssl", "amd64", verOld), pkg("nginx", "amd64", verNginx)}
}

func debianFixed() []patch.Pkg {
	return []patch.Pkg{pkg("libssl3", "amd64", verFix), pkg("openssl", "amd64", verFix), pkg("nginx", "amd64", verNginx)}
}

func debianPlan() []patch.Change {
	return []patch.Change{chg("libssl3", "amd64", verOld, verFix), chg("openssl", "amd64", verOld, verFix)}
}

func debianOldFiles() []string {
	return []string{pkgFile("deb", pkg("libssl3", "amd64", verOld)), pkgFile("deb", pkg("openssl", "amd64", verOld))}
}

func debianRequest() patch.Request {
	return patch.Request{
		Targets: []patch.Pkg{pkg("libssl3", "amd64", verFix), pkg("openssl", "amd64", verFix)},
		Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{internalRepo, externalRepo}},
		Checks:  []patch.Check{{Kind: "http", URL: healthURL}},
		Origin:  "cli",
	}
}

func newEnv(t *testing.T) *env { return newEnvAt(t, t.TempDir()) }

// newEnvAt builds a Debian host: libssl3 and openssl at 1.10, nginx; the
// internal mirror offers 1.10 and 1.12, the external one 1.13. Every package
// change restarts nginx.service.
func newEnvAt(t *testing.T, dir string) *env {
	clk := &fakeClock{t: t, now: t0}
	pm := newFakePM(t, clk, "apt", "deb")
	pm.enabled = []repo.Repo{internalRepo, externalRepo}
	pm.setInstalled(debianInitial()...)
	pm.offer(internalRepo, "libssl3="+verOld, "libssl3="+verFix, "openssl="+verOld, "openssl="+verFix, "nginx="+verNginx)
	pm.offer(externalRepo, "libssl3="+verNext, "openssl="+verNext)
	svc := &fakeSvc{clk: clk, pm: pm, counts: map[string]int{}}
	svc.needRestart = func(changed []patch.Change) ([]string, error) {
		if len(changed) == 0 {
			return nil, nil
		}
		return []string{"nginx.service"}, nil
	}
	probe := &fakeProber{clk: clk, pm: pm, counts: map[string]int{}}
	e := &env{t: t, dir: dir, clk: clk, pm: pm, svc: svc, probe: probe, free: 1 << 40}
	e.eng = &patch.Engine{
		PM: pm, Svc: svc, Probe: probe, StateDir: dir,
		Now: clk.Now, Sleep: clk.Sleep, FreeSpace: e.freeSpace,
	}
	return e
}

func dnfInitial() []patch.Pkg {
	return []patch.Pkg{
		pkg("curl", "x86_64", curlOld), pkg("libcurl", "x86_64", curlOld),
		pkg("libnghttp2", "x86_64", nghttpOld), pkg("libcurl-compat", "x86_64", curlOld),
	}
}

func dnfRequest() patch.Request {
	return patch.Request{
		Targets: []patch.Pkg{pkg("curl", "x86_64", curlNew), pkg("libcurl", "x86_64", curlNew)},
		Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{yumInternal}},
		Checks:  []patch.Check{{Kind: "http", URL: healthURL}},
		Origin:  "cli",
	}
}

// newDnfEnv builds a RHEL-family host (versions keep the "0:" epoch).
func newDnfEnv(t *testing.T) *env {
	e := newEnv(t)
	p := e.pm
	p.mu.Lock()
	p.name, p.ext = "dnf", "rpm"
	p.installed = map[string]patch.Pkg{}
	p.offers = map[string]map[string]bool{}
	p.enabled = []repo.Repo{yumInternal}
	p.mu.Unlock()
	p.setInstalled(dnfInitial()...)
	p.offer(yumInternal, "curl="+curlOld, "curl="+curlNew, "libcurl="+curlOld, "libcurl="+curlNew)
	return e
}

func (e *env) freeSpace(dir string) (uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.freeDirs = append(e.freeDirs, dir)
	return e.free, nil
}

// seedOldFile puts a previous-version package file where the engine keeps
// them (StateDir/tx/<id>/old/) and tells the fake what it installs.
func (e *env) seedOldFile(id string, p patch.Pkg) string {
	e.t.Helper()
	dir := filepath.Join(e.dir, "tx", id, "old")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	path := filepath.Join(dir, pkgFile(e.pm.ext, p))
	if err := os.WriteFile(path, []byte("fake package "+p.Name+" "+p.Version+"\n"), 0o644); err != nil {
		e.t.Fatal(err)
	}
	e.pm.mu.Lock()
	e.pm.files[filepath.Base(path)] = p
	e.pm.mu.Unlock()
	return path
}

// within runs f and fails the test if it does not return within 60 s of real
// time: the engine must wait only through Engine.Sleep (fake clock).
func within[T any](t *testing.T, what string, f func() (T, error)) (T, error) {
	t.Helper()
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f()
		ch <- result{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-time.After(60 * time.Second):
		t.Fatalf("%s did not return within 60 s of real time; the engine must wait only through Engine.Sleep", what)
	}
	var zero T
	return zero, nil
}

func (e *env) apply(r patch.Request) (patch.Tx, error) {
	return e.applyCtx(context.Background(), r)
}

func (e *env) applyCtx(ctx context.Context, r patch.Request) (patch.Tx, error) {
	e.t.Helper()
	return within(e.t, "Apply", func() (patch.Tx, error) { return e.eng.Apply(ctx, r) })
}

func (e *env) plan(r patch.Request) (patch.Tx, error) {
	e.t.Helper()
	return within(e.t, "Plan", func() (patch.Tx, error) { return e.eng.Plan(context.Background(), r) })
}

func (e *env) rollback(id string) (patch.Tx, error) {
	e.t.Helper()
	return within(e.t, "Rollback", func() (patch.Tx, error) { return e.eng.Rollback(context.Background(), id) })
}

func (e *env) recover() ([]patch.Tx, error) {
	e.t.Helper()
	return within(e.t, "Recover", func() ([]patch.Tx, error) { return e.eng.Recover(context.Background()) })
}

// failHTTPAfterInstall makes the health URL return 500 once the packages are
// installed and 200 before and after a rollback.
func (e *env) failHTTPAfterInstall() {
	e.probe.mu.Lock()
	defer e.probe.mu.Unlock()
	e.probe.http = func(url, phase string, n int) (int, error) {
		if phase == "after" {
			return 500, nil
		}
		return 200, nil
	}
}

// ---------------------------------------------------------------- asserts

func keysPkgs(ps []patch.Pkg) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Name+"/"+p.Arch+"="+p.Version)
	}
	slices.Sort(out)
	return out
}

func keysChanges(cs []patch.Change) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, fmt.Sprintf("%s/%s %q->%q", c.Name, c.Arch, c.From, c.To))
	}
	slices.Sort(out)
	return out
}

func baseNames(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, filepath.Base(p))
	}
	slices.Sort(out)
	return out
}

func sameSet(t *testing.T, what string, got, want []string) {
	t.Helper()
	g, w := slices.Clone(got), slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	if !slices.Equal(g, w) {
		t.Errorf("%s:\n got  %q\n want %q", what, g, w)
	}
}

func expectInstalled(t *testing.T, pm *fakePM, want []patch.Pkg) {
	t.Helper()
	sameSet(t, "installed packages", keysPkgs(pm.list()), keysPkgs(want))
}

func eventsText(tx patch.Tx) string {
	var b strings.Builder
	for _, ev := range tx.Events {
		fmt.Fprintf(&b, "  %s %-16s %-8s %s\n", ev.Time.Format(time.RFC3339), ev.Step, ev.Status, ev.Detail)
	}
	return b.String()
}

func expectState(t *testing.T, tx patch.Tx, err error, want string) {
	t.Helper()
	if tx.State != want {
		t.Fatalf("state %q, want %q (reason %q, err %v)\nevents:\n%s", tx.State, want, tx.Reason, err, eventsText(tx))
	}
	if want == "done" && err != nil {
		t.Fatalf("state done but Apply returned error %v", err)
	}
	if err != nil {
		t.Logf("returned error with state %q: %v", tx.State, err)
	}
}

func expectRefused(t *testing.T, tx patch.Tx, err error) {
	t.Helper()
	expectState(t, tx, err, "refused")
	if tx.Reason == "" {
		t.Errorf("refused without a Reason")
	}
}

// expectNoPackageChange: on a refusal path none of the methods that download
// or change packages may run.
func expectNoPackageChange(t *testing.T, pm *fakePM) {
	t.Helper()
	for _, m := range []string{"Fetch", "Install", "Restore"} {
		if n := pm.count(m); n != 0 {
			t.Errorf("%s called %d times on a refusal path", m, n)
		}
	}
}

// expectRemove checks a Restore remove list by name/arch; a non-empty Version
// must be the version installed now (Change.To).
func expectRemove(t *testing.T, got []patch.Pkg, want []patch.Change) {
	t.Helper()
	var g, w []string
	for _, p := range got {
		g = append(g, p.Name+"/"+p.Arch)
	}
	for _, c := range want {
		w = append(w, c.Name+"/"+c.Arch)
		for _, p := range got {
			if p.Name == c.Name && p.Arch == c.Arch && p.Version != "" && p.Version != c.To {
				t.Errorf("remove %s/%s with version %q, want %q (the installed one) or empty", p.Name, p.Arch, p.Version, c.To)
			}
		}
	}
	sameSet(t, "Restore remove list (name/arch)", g, w)
}

func firstEvent(tx patch.Tx, step string) int {
	for i, ev := range tx.Events {
		if ev.Step == step {
			return i
		}
	}
	return -1
}

// statusAfterRollback reports whether an event with this status was recorded
// after the rollback started (the after-rollback checks).
func statusAfterRollback(tx patch.Tx, status string) bool {
	i := firstEvent(tx, "rolling-back")
	if i < 0 {
		return false
	}
	for _, ev := range tx.Events[i+1:] {
		if ev.Status == status {
			return true
		}
	}
	return false
}

// refusalText collects everything a refusal may use to explain itself.
func refusalText(err error, txs ...patch.Tx) string {
	var b strings.Builder
	if err != nil {
		b.WriteString(err.Error())
		b.WriteString("\n")
	}
	for _, tx := range txs {
		b.WriteString(tx.Reason)
		b.WriteString("\n")
		for _, ev := range tx.Events {
			b.WriteString(ev.Detail)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func expectMentions(t *testing.T, text string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("explanation does not name %q; got:\n%s", w, text)
		}
	}
}

// ---------------------------------------------------------------- journal

func journalPath(dir, id string) string { return filepath.Join(dir, "tx", id, "tx.json") }

func readJournal(t *testing.T, dir, id string) patch.Tx {
	t.Helper()
	b, err := os.ReadFile(journalPath(dir, id))
	if err != nil {
		t.Errorf("read journal: %v", err)
		return patch.Tx{}
	}
	var tx patch.Tx
	if err := json.Unmarshal(b, &tx); err != nil {
		t.Errorf("journal %s is not a Tx: %v", id, err)
	}
	return tx
}

func allJournals(t *testing.T, dir string) []patch.Tx {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "tx"))
	if err != nil {
		return nil
	}
	var out []patch.Tx
	for _, en := range entries {
		if en.IsDir() && fileExists(journalPath(dir, en.Name())) {
			out = append(out, readJournal(t, dir, en.Name()))
		}
	}
	return out
}

// liveJournal returns the one journal that is not in a terminal state.
func liveJournal(t *testing.T, dir string) patch.Tx {
	t.Helper()
	js := allJournals(t, dir)
	var live []patch.Tx
	for _, j := range js {
		if !terminalStates[j.State] {
			live = append(live, j)
		}
	}
	if len(live) != 1 {
		t.Errorf("want exactly one unfinished journal under %s, found %d (of %d)", dir, len(live), len(js))
		return patch.Tx{}
	}
	return live[0]
}

// writeJournal writes the journal the current engine would write: the Tx as
// JSON with "schema": 1 (spec "Rules added after the second review": a
// journal without it is corrupt).
func writeJournal(t *testing.T, dir string, tx patch.Tx) {
	t.Helper()
	writeJournalFields(t, dir, tx, map[string]any{"schema": 1})
}

// writeJournalFields writes the Tx as JSON after setting (non-nil value) or
// deleting (nil value) top-level fields, for journals of other formats.
func writeJournalFields(t *testing.T, dir string, tx patch.Tx, fields map[string]any) {
	t.Helper()
	b, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	writeRawJournal(t, dir, tx.ID, m)
}

// writeRawJournal writes v (JSON-encoded unless it is already []byte) as
// StateDir/tx/<id>/tx.json.
func writeRawJournal(t *testing.T, dir, id string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "tx", id), 0o755); err != nil {
		t.Fatal(err)
	}
	b, ok := v.([]byte)
	if !ok {
		var err error
		if b, err = json.MarshalIndent(v, "", "  "); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(journalPath(dir, id), b, 0o644); err != nil {
		t.Fatal(err)
	}
}
