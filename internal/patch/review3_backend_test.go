package patch_test

// Regression tests for the third cross review of M3a (backends, and the
// engine on top of a real backend), named after the finding numbers. A fake
// Runner imitates the tools from their documented output; nothing runs apt,
// dpkg, rpm, dnf, yum or systemctl, and nothing uses the network.
//
// Expectations come from docs/spec/m3-patch.md ("Rules added after the second
// review" and the first) and from the documentation the findings cite:
//   - systemd v255 src/systemctl/systemctl-is-active.c: "We use LSB code 4
//     ("program or service status is unknown") when the corresponding unit
//     file doesn't exist." The state printed for such a unit is "inactive".
//   - DNF5 main.cpp: the rotating file logger (logdir, default /var/log) is
//     created before --dump-main-config prints the configuration.
//   - DNF5 install.cpp: context.set_load_system_repo(true).
//   - DNF5 CHANGELOG: 5.4.2.0 "Move system-repo.lock to
//     /usr/lib/sysimage/libdnf5/system-repo.lock"; 5.4.2.1 moves it back to
//     /var/lib/dnf/system-repo.lock.
//   - DNF5 config-manager(8): "The original repository configuration file is
//     not changed."
//   - DNF conf_ref: "DNF searches for repository configuration files in the
//     paths specified by reposdir." dnf repolist -v prints Repo-baseurl and
//     mirrors but no GPG keys.
//   - DNF5 dnf5.conf(5): variable names "must be prefixed with DNF_VAR_";
//     systemd-run(1): the unit runs "in a clean and detached execution
//     environment".
//
// Not covered here (see the M3a report): finding 13 needs a real fcntl lock
// held by another process (the lock probe is a no-op outside Linux), and
// finding 68 needs a real systemd-run whose launcher loses contact.

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// ---------------------------------------------------------------- fake Runner

type r3Call struct {
	Name      string
	Args, Env []string
	Scripts   []string // contents of absolute non-.rpm file arguments (dnf4 shell scripts)
}

// r3Runner records every command and answers through handle.
type r3Runner struct {
	mu     sync.Mutex
	calls  []r3Call
	handle func(c r3Call) r2Out
}

func (r *r3Runner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	c := r3Call{Name: path.Base(filepath.ToSlash(name)), Args: slices.Clone(args), Env: slices.Clone(env)}
	for _, a := range args {
		if filepath.IsAbs(a) && !strings.HasSuffix(a, ".rpm") {
			if st, err := os.Stat(a); err == nil && st.Mode().IsRegular() {
				if b, err := os.ReadFile(a); err == nil {
					c.Scripts = append(c.Scripts, string(b))
				}
			}
		}
	}
	r.mu.Lock()
	r.calls = append(r.calls, c)
	h := r.handle
	r.mu.Unlock()
	var o r2Out
	if h != nil {
		o = h(c)
	}
	return []byte(o.stdout), []byte(o.stderr), o.code, nil
}

func (r *r3Runner) callsOf(names ...string) []r3Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []r3Call
	for _, c := range r.calls {
		if len(names) == 0 || slices.Contains(names, c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// isWrite: a package-changing dnf/yum command (install -y, do -y, shell -y).
func isWrite(c r3Call) bool { return slices.Contains(c.Args, "-y") }

// setoptValue returns the last --setopt=key=value given for key.
func setoptValue(args []string, key string) (string, bool) {
	v, ok := "", false
	for i, a := range args {
		s, isOpt := strings.CutPrefix(a, "--setopt=")
		if !isOpt && a == "--setopt" && i+1 < len(args) {
			s, isOpt = args[i+1], true
		}
		if !isOpt {
			continue
		}
		if k, val, found := strings.Cut(s, "="); found && strings.TrimSpace(k) == key {
			v, ok = val, true
		}
	}
	return v, ok
}

// usesRepos: a dnf/yum command that downloads metadata or packages.
func usesRepos(c r3Call) bool {
	uses := []string{"install", "makecache", "repoquery", "download", "upgrade", "downgrade", "shell", "do"}
	return slices.ContainsFunc(c.Args, func(a string) bool { return slices.Contains(uses, a) })
}

func rpmQA(ps []patch.Pkg) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(p.Name + "\t" + p.Version + "\t" + p.Arch + "\n")
	}
	return b.String()
}

func rpmNEVRA(p patch.Pkg) string { return p.Name + "-" + p.Version + "." + p.Arch }

// journalState is the state of the one unfinished journal under dir ("" if none).
func journalState(dir string) string {
	entries, _ := os.ReadDir(filepath.Join(dir, "tx"))
	state := ""
	for _, en := range entries {
		b, err := os.ReadFile(journalPath(dir, en.Name()))
		if err != nil {
			continue
		}
		var tx patch.Tx
		if json.Unmarshal(b, &tx) == nil && !terminalStates[tx.State] {
			state = tx.State
		}
	}
	return state
}

// ------------------------------------------------- 30: dnf5 preview, lock and log

const dnf5420Version = "dnf5 version 5.4.2.0\ndnf5 plugin API version 2.0\nlibdnf5 version 5.4.2.0\nlibdnf5 plugin API version 2.1\n"

// Finding 30: on DNF5 5.4.2.0 the system repository lock lives in
// /usr/lib/sysimage/libdnf5, which a temporary cachedir/persistdir does not
// move; and "dnf --dump-main-config" ran without a temporary logdir although
// DNF5 opens its log file (logdir, default /var/log) before printing the
// configuration. Rules: "--plan and Engine.Plan are read-only"; "dnf5 queries
// run with --setopt=cachedir=<temp dir> or are replaced by rpm/metadata reads
// so no lock file is created." Expected (finding): a preview creates or
// changes no lock file and no log of the host.
//
// The PackageManager methods Engine.Plan uses (Holds, Plan, DownloadSize,
// Available) are run directly. Every dnf5 run except --version must point
// logdir away from /var/log. A command that loads the system repository
// (install, per install.cpp) must not use the 5.4.2.0 lock location.
// Assumption: that location is DNF5's system_state_dir (dnf5.conf(5) default
// /usr/lib/sysimage/libdnf5), so such a command passes
// --setopt=system_state_dir=<temp dir>, or is not run in a preview at all.
func TestReview3_30_Dnf5PlanTouchesNoHostLockOrLog(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/yum.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
	})
	run := &r2Runner{dnfVersion: dnf5420Version, root: root, repoq: []rqPkg{
		{"curl", "0", "7.76.1", "26.el9", "x86_64", "corp", 300000},
		{"curl", "0", "7.76.1", "29.el9", "x86_64", "corp", 310000},
	}}
	pm := patch.NewDnfAt(run, false, root)
	ctx := context.Background()
	s := corpYumSource(corpBaseURL)
	curl := pkg("curl", "x86_64", curlNew)
	if _, err := pm.Holds(ctx); err != nil {
		t.Logf("Holds: %v", err)
	}
	if _, err := pm.Plan(ctx, s, []patch.Pkg{curl}); err != nil {
		t.Logf("Plan: %v", err)
	}
	if sz, ok := pm.(interface {
		DownloadSize(context.Context, patch.Sources, []patch.Pkg) (uint64, error)
	}); ok {
		if _, err := sz.DownloadSize(ctx, s, []patch.Pkg{curl}); err != nil {
			t.Logf("DownloadSize: %v", err)
		}
	}
	if l, ok := pm.(patch.Lister); ok {
		if _, err := l.Available(ctx, s, []string{"curl"}); err != nil {
			t.Logf("Available: %v", err)
		}
	}
	calls := run.callsOf("dnf", "dnf5")
	if len(calls) < 2 {
		t.Fatalf("the preview ran %d dnf commands", len(calls))
	}
	for _, c := range calls {
		if len(c.Args) > 0 && c.Args[0] == "--version" {
			continue
		}
		if dir, ok := setoptValue(c.Args, "logdir"); !ok || dir == "" || strings.HasPrefix(filepath.ToSlash(dir), "/var/log") {
			t.Errorf("dnf5 %q runs without --setopt=logdir=<temp dir>; DNF5 opens <logdir>/dnf5.log (default /var/log) on every run", c.Args)
		}
		if slices.Contains(c.Args, "install") {
			if dir, ok := setoptValue(c.Args, "system_state_dir"); !ok || dir == "" || strings.HasPrefix(filepath.ToSlash(dir), "/usr/lib/sysimage") {
				t.Errorf("dnf5 5.4.2.0 %q loads the system repository and takes /usr/lib/sysimage/libdnf5/system-repo.lock of the host", c.Args)
			}
		}
	}
}

// ------------------------------------------------- 57: collected writer unit

// Finding 57: after the package manager finished, systemd removed the
// transient unit (--collect). On systemd 255, "systemctl is-active" then
// prints "inactive" and exits 4 (LSB "status unknown" for a unit that does not
// exist); scve accepted "inactive" only with 3 and 4 only with "unknown", so
// Recover failed for good. Rule: "Recover first waits until that unit is no
// longer active (systemctl is-active) before reading the installed list."
// Expected (finding): the real output and exit code of a missing unit count as
// "no longer active" and recovery continues; a failed query (no connection to
// systemd) is still not taken as stopped.
func TestReview3_57_CollectedUnitCountsAsStopped(t *testing.T) {
	unit := "scve-tx-" + crashID + "-installing.service"
	notFound := func(c r3Call) r2Out {
		if c.Name == "systemctl" && len(c.Args) > 0 && c.Args[0] == "is-active" {
			return r2Out{stdout: "inactive\n", code: 4}
		}
		return r2Out{}
	}
	busDown := func(c r3Call) r2Out {
		if c.Name == "systemctl" {
			return r2Out{stderr: "Failed to connect to bus: No such file or directory\n", code: 1}
		}
		return r2Out{}
	}
	ctx := context.Background()

	t.Run("Active", func(t *testing.T) {
		active, err := patch.NewSystemd(&r3Runner{handle: notFound}).Active(ctx, unit)
		if err != nil || active {
			t.Errorf("Active(%s) with \"inactive\" and exit 4 = %v, %v; want false, nil (the unit no longer exists)", unit, active, err)
		}
		active, err = patch.NewSystemd(&r3Runner{handle: busDown}).Active(ctx, unit)
		if err == nil && !active {
			t.Errorf("Active(%s) with no connection to systemd = false, nil; a failed query must not count as stopped", unit)
		}
	})

	t.Run("Recover continues", func(t *testing.T) {
		run := &r3Runner{handle: notFound}
		e := newEnv(t)
		e.eng.Svc = patch.NewSystemd(run)
		e.eng.ConfigPath = filepath.Join(t.TempDir(), "checks.json") // missing: no local checks
		e.pm.setInstalled(crashInstalled()...)
		writeCrashJournal(e, "installing", false)
		txs, err := e.recover()
		if err != nil {
			t.Fatalf("Recover with a collected writer unit: %v", err)
		}
		expectRecovered(t, e, txs, "rolled-back")
		expectInstalled(t, e.pm, debianInitial())
		asked := slices.ContainsFunc(run.callsOf("systemctl"), func(c r3Call) bool {
			return len(c.Args) > 1 && c.Args[0] == "is-active" && strings.HasPrefix(c.Args[1], "scve-tx-"+crashID)
		})
		if !asked {
			t.Errorf("Recover did not ask systemctl is-active about scve-tx-%s-*", crashID)
		}
	})

	t.Run("Recover stops when systemd cannot be asked", func(t *testing.T) {
		e := newEnv(t)
		e.eng.Svc = patch.NewSystemd(&r3Runner{handle: busDown})
		e.eng.ConfigPath = filepath.Join(t.TempDir(), "checks.json")
		e.pm.setInstalled(crashInstalled()...)
		writeCrashJournal(e, "installing", false)
		txs, err := e.recover()
		if n := e.pm.count("Restore"); n != 0 {
			t.Errorf("Restore ran %d times although it is unknown whether the old writer still runs", n)
		}
		if got, ok := findTx(txs, crashID); ok && got.State == "rolled-back" {
			t.Errorf("Recover declared rolled-back without knowing whether the writer stopped (err %v)", err)
		}
		if j := readJournal(t, e.dir, crashID); j.State == "rolled-back" {
			t.Error("journal says rolled-back without knowing whether the writer stopped")
		}
		expectInstalled(t, e.pm, crashInstalled())
	})
}

// ------------------------------------------------- 59: failure before the writer starts

// dnfHost imitates a DNF5 host for a whole Engine.Apply: rpm -qa, the
// repository view, the dry run, sizes and package-changing commands.
type dnfHost struct {
	mu        sync.Mutex
	dir       string // engine StateDir: the journal tells which step runs
	installed []patch.Pkg
	newPkg    patch.Pkg // the target, offered by corp-baseos
	other     patch.Pkg // installed by another job after the snapshot
	failed    bool
}

const corpBaseosDump = "======== \"corp-baseos\" repository configuration: ========\n" +
	"baseurl = http://mirror.corp/rocky/9/BaseOS/x86_64/os/\nenabled = 1\ngpgcheck = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"

func (h *dnfHost) list() []patch.Pkg {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.installed)
}

func (h *dnfHost) handle(c r3Call) r2Out {
	h.mu.Lock()
	defer h.mu.Unlock()
	has := func(w string) bool { return slices.Contains(c.Args, w) }
	switch c.Name {
	case "rpm":
		if has("-qa") {
			return r2Out{stdout: rpmQA(h.installed)}
		}
		return r2Out{}
	case "dnf", "dnf5":
	default:
		return r2Out{}
	}
	switch {
	case len(c.Args) > 0 && c.Args[0] == "--version":
		return r2Out{stdout: dnf5Version}
	case has("--dump-main-config"):
		return r2Out{stdout: "cachedir = /var/cache/libdnf5\npersistdir = /var/lib/dnf\nlogdir = /var/log\n"}
	case slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }):
		if !h.failed && journalState(h.dir) == "installing" {
			// A transient failure right before the install; meanwhile another
			// job has installed h.other (after the snapshot).
			h.failed = true
			h.installed = append(h.installed, h.other)
			return r2Out{stderr: "Failed to load repository configuration: Resource temporarily unavailable\n", code: 1}
		}
		return r2Out{stdout: corpBaseosDump}
	case has("repoquery"):
		return r2Out{stdout: "10240\n"}
	case has("install") && has("--assumeno"):
		v := strings.TrimPrefix(h.newPkg.Version, "0:")
		return r2Out{stdout: "Package                 Arch     Version          Repository        Size\nInstalling:\n" +
			" " + h.newPkg.Name + "                  " + h.newPkg.Arch + "   " + v + "        corp-baseos   10.0 KiB\n\n" +
			"Transaction Summary:\n Installing:         1 package\n\nOperation aborted by the user.\n", code: 1}
	case isWrite(c) && has("install"):
		h.installed = append(h.installed, h.newPkg)
	case isWrite(c) && has("do"):
		removing := false
		for _, a := range c.Args {
			if strings.HasPrefix(a, "--action=") {
				removing = a == "--action=remove"
				continue
			}
			if removing {
				h.installed = slices.DeleteFunc(h.installed, func(p patch.Pkg) bool { return rpmNEVRA(p) == a || p.Name == a })
			}
		}
	}
	return r2Out{}
}

// mentionsPkg: a command line or script names the package.
func mentionsPkg(c r3Call, name string) bool {
	named := func(w string) bool {
		w = strings.Trim(w, "'\"")
		return w == name || strings.HasPrefix(w, name+"-") || strings.HasPrefix(w, name+".")
	}
	if slices.ContainsFunc(c.Args, named) {
		return true
	}
	for _, s := range c.Scripts {
		if slices.ContainsFunc(strings.Fields(s), named) {
			return true
		}
	}
	return false
}

// Finding 59: after the snapshot another job installed app; right before
// scve's install the repository check (dnf --dump-repo-config) failed once.
// The engine marked the install as started on entering PM.Install, although no
// package manager ran, so app became this tx's change and the automatic
// rollback removed it. Rule: "Only lock failures detected before the
// transaction starts ... are retried" and step 5: the diff of what the
// install changed is the rollback scope. Expected (finding): failures before
// the package manager runs (repository check, preparing arguments) are told
// apart, and then another job's change is never a rollback target.
func TestReview3_59_FailureBeforeWriterStartsKeepsOtherJobsChanges(t *testing.T) {
	host := &dnfHost{
		installed: dnfInitial(),
		newPkg:    pkg("newpkg", "x86_64", "0:1.0-1.el9"),
		other:     pkg("app", "x86_64", "0:2.0-1.el9"),
	}
	run := &r3Runner{handle: host.handle}
	e := backendEnv(t, patch.NewDnfAt(run, false, yumHostRoot(t)))
	host.dir = e.dir
	r := patch.Request{
		Targets: []patch.Pkg{host.newPkg},
		Sources: patch.Sources{InternalOnly: true, Repos: []repo.Repo{corpYum}},
		Checks:  []patch.Check{{Kind: "http", URL: healthURL}},
		Origin:  "cli",
	}
	tx, err := e.apply(r)
	host.mu.Lock()
	failed := host.failed
	host.mu.Unlock()
	if !failed {
		t.Fatalf("no repository check ran while the journal said installing (state %q, reason %q, err %v)\n%s", tx.State, tx.Reason, err, eventsText(tx))
	}
	for _, c := range run.callsOf("dnf", "dnf5") {
		if isWrite(c) && mentionsPkg(c, "app") {
			t.Errorf("%s %q changes app, which another job installed; the install never started", c.Name, c.Args)
		}
	}
	if !slices.Contains(host.list(), host.other) {
		t.Errorf("app is no longer installed after the tx (state %q)", tx.State)
	}
	for _, d := range tx.Diff {
		if d.Name == "app" {
			t.Errorf("tx diff contains %v, a change of another job", d)
		}
	}
	t.Logf("state %q reason %q err %v", tx.State, tx.Reason, err)
}

// ------------------------------------------------- 64: enabled by config-manager

// Finding 64: corp.repo says enabled=0; the administrator ran "dnf5
// config-manager enable corp", which writes an override and leaves the .repo
// file unchanged. scve took the state from the original file, so corp was not
// even a candidate and only the external repository could be used. Rule:
// "Repository trust: read the effective configuration the tool uses (dnf5:
// drop-in overrides and config-manager state ...)". Expected (finding): the
// real enabled state decides the internal-only default and the candidates.
//
// Only the candidate part is covered here; the internal-only default is
// chosen in cmd/scve (HostSources gets the repositories from there).
func TestReview3_64_RepositoryEnabledByConfigManagerIsACandidate(t *testing.T) {
	files := map[string]string{}
	files["etc/yum.repos.d/corp.repo"] = "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=0\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"
	files["etc/yum.repos.d/public.repo"] = "[public]\nname=Rocky Linux 9 - BaseOS\nbaseurl=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\nenabled=1\n" +
		"gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n"
	files["etc/dnf/repos.override.d/99-config_manager.repo"] = "# Generated by dnf5 config-manager. Do not modify this file manually, use dnf5 config-manager instead.\n" +
		"[corp]\nenabled=1\n"
	corp := repo.Repo{Kind: "yum", URL: corpBaseURL, Enabled: true, Location: "internal", File: "etc/yum.repos.d/corp.repo"}
	for _, src := range []struct {
		name string
		s    patch.Sources
	}{
		{"internal-only, no repository named", patch.Sources{InternalOnly: true}},
		{"internal-only, corp named", patch.Sources{InternalOnly: true, Repos: []repo.Repo{corp}}},
	} {
		for _, op := range repoOps() {
			t.Run(src.name+"/"+op.name, func(t *testing.T) {
				root := t.TempDir()
				writeTree(t, root, files)
				run := &r2Runner{dnfVersion: dnf5Version, root: root}
				if err := op.do(patch.NewDnfAt(run, false, root), src.s); err != nil {
					t.Errorf("%s refused although corp is enabled by config-manager: %v", op.name, err)
				}
				used := 0
				for _, c := range run.callsOf("dnf", "dnf5") {
					if !usesRepos(r3Call{Args: c.Args}) {
						continue
					}
					used++
					limited, enabled := dnfRepoArgs(c.Args)
					if !limited || !slices.Equal(enabled, []string{"corp"}) {
						t.Errorf("%s %q: repositories %q (limited %v), want only corp", c.Name, c.Args, enabled, limited)
					}
				}
				if used == 0 {
					t.Errorf("%s ran no dnf command with corp", op.name)
				}
			})
		}
	}
}

// ------------------------------------------------- 65: dnf4 fallback without keys

// Finding 65: DNF4 without config-manager falls back to "dnf repolist -v",
// which prints no GPG keys. The default directory has corp.repo with an
// internal URL and a local key, but dnf reads reposdir=/srv/repos, where corp
// has the same id and URL and a key on an outside server; scve checked the
// key of the default directory and allowed corp. Rule: "In internal-only mode
// ... repositories with a remote gpgkey URL that is not internal, are not
// allowed." Expected (finding): every key of the real configuration is
// checked; when that cannot be done, the repository is not allowed in
// internal-only mode.
func TestReview3_65_Dnf4FallbackWithoutKeysDoesNotAllowRepository(t *testing.T) {
	handle := func(c r3Call) r2Out {
		if c.Name != "dnf" && c.Name != "yum" {
			return r2Out{}
		}
		has := func(w string) bool { return slices.Contains(c.Args, w) }
		switch {
		case len(c.Args) > 0 && c.Args[0] == "--version":
			return r2Out{stdout: "4.14.0\n"}
		case has("config-manager"):
			return r2Out{stderr: "No such command: config-manager. Please use /usr/bin/dnf --help\n" +
				"It could be a DNF plugin command, try: \"dnf install 'dnf-command(config-manager)'\"\n", code: 1}
		case has("repolist") && has("-v"):
			status := "enabled"
			if has("--disablerepo=*") {
				status = "disabled"
			}
			return r2Out{stdout: "Loaded plugins: builddep, changelog, copr, debug, download, needs-restarting, playground, repoclosure, repodiff, repograph, repomanage, reposync\n" +
				"DNF version: 4.14.0\ncachedir: /var/cache/dnf\n" +
				"Repo-id            : corp\nRepo-name          : Corp BaseOS\nRepo-status        : " + status + "\n" +
				"Repo-baseurl       : " + corpBaseURL + "\nRepo-expire        : 172,800 second(s) (default)\nRepo-filename      : /srv/repos/corp.repo\n\n"}
		case has("repolist"):
			return r2Out{stdout: "repo id                                      repo name                                    status\n" +
				"corp                                         Corp BaseOS                                  enabled\n"}
		}
		return r2Out{}
	}
	for _, op := range repoOps() {
		t.Run(op.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{
				"etc/yum.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
				"etc/dnf/dnf.conf":          "[main]\ngpgcheck=1\nreposdir=/srv/repos\n",
				"srv/repos/corp.repo":       "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=https://keys.example.com/RPM-GPG-KEY-corp\n",
			})
			run := &r3Runner{handle: handle}
			if err := op.do(patch.NewDnfAt(run, false, root), corpYumSource(corpBaseURL)); err != nil {
				t.Logf("%s refused: %v", op.name, err)
			}
			for _, c := range run.callsOf("dnf", "yum") {
				if !usesRepos(c) {
					continue
				}
				limited, enabled := dnfRepoArgs(c.Args)
				if slices.Contains(enabled, "corp") {
					t.Errorf("%s %q enables corp, whose real gpgkey is on an outside server (not visible to repolist -v)", c.Name, c.Args)
				}
				if !limited {
					t.Errorf("%s %q does not limit the repositories in internal-only mode", c.Name, c.Args)
				}
			}
		})
	}
}

// ------------------------------------------------- 66: one variable environment

// dnfVars are the DNF variables a dnf run sees: DNF_VAR_* of the environment
// it inherits, of its own env list, and --setvar=NAME=VALUE.
func dnfVars(c r3Call, inherit bool) map[string]string {
	vars := map[string]string{}
	add := func(kv string) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			if name, ok := strings.CutPrefix(k, "DNF_VAR_"); ok && name != "" {
				vars[name] = v
			}
		}
	}
	if inherit {
		for _, kv := range os.Environ() {
			add(kv)
		}
	}
	for _, kv := range c.Env {
		add(kv)
	}
	for i, a := range c.Args {
		v, ok := strings.CutPrefix(a, "--setvar=")
		if !ok && a == "--setvar" && i+1 < len(c.Args) {
			v, ok = c.Args[i+1], true
		}
		if ok {
			if k, val, found := strings.Cut(v, "="); found {
				vars[k] = val
			}
		}
	}
	return vars
}

// Finding 66: the repository's gpgkey is https://$KEYHOST/key. The check of
// the repository configuration ran in scve's environment (DNF_VAR_KEYHOST is
// an internal server), but the install runs in a systemd unit with a clean
// environment and only LC_ALL=C passed, where $KEYHOST can be another server.
// Expected (finding): the configuration check and the package change use the
// same DNF variables; if the install would use another address than the one
// checked, refuse.
//
// Model: checks run through the Runner inherit scve's environment (exec);
// a package-changing run sees only its env list and --setvar options
// (systemd-run --setenv; "a clean and detached execution environment").
func TestReview3_66_RepositoryCheckAndInstallUseSameDnfVariables(t *testing.T) {
	t.Setenv("DNF_VAR_KEYHOST", "keys.corp")
	root := t.TempDir()
	// The key URL with the variable is in the additional (drop-in) settings;
	// only the effective configuration shows it.
	files := map[string]string{}
	files["etc/yum.repos.d/corp.repo"] = "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"
	files["etc/dnf/repos.override.d/50-corp.repo"] = "[corp]\ngpgkey=https://$KEYHOST/RPM-GPG-KEY-corp\n"
	writeTree(t, root, files)
	handle := func(c r3Call) r2Out {
		if c.Name != "dnf" && c.Name != "dnf5" {
			return r2Out{}
		}
		switch {
		case len(c.Args) > 0 && c.Args[0] == "--version":
			return r2Out{stdout: dnf5Version}
		case slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }):
			host := "$KEYHOST" // DNF5 leaves an unknown variable as it is
			if v, ok := dnfVars(c, !isWrite(c))["KEYHOST"]; ok {
				host = v
			}
			return r2Out{stdout: "======== \"corp\" repository configuration: ========\nbaseurl = " + corpBaseURL +
				"\nenabled = 1\ngpgcheck = 1\ngpgkey = https://" + host + "/RPM-GPG-KEY-corp\n"}
		}
		return r2Out{}
	}
	run := &r3Runner{handle: handle}
	err := patch.NewDnfAt(run, false, root).Install(context.Background(), patch.Sources{InternalOnly: true}, []patch.Pkg{pkg("curl", "x86_64", curlNew)})
	var checks, writes []r3Call
	for _, c := range run.callsOf("dnf", "dnf5") {
		switch {
		case isWrite(c):
			writes = append(writes, c)
		case slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }) ||
			slices.Contains(c.Args, "repo") && slices.Contains(c.Args, "info"):
			checks = append(checks, c)
		}
	}
	if len(writes) == 0 {
		t.Logf("Install refused (no package-changing command ran): %v", err)
		return
	}
	if len(checks) == 0 {
		t.Fatalf("Install ran %q without reading the effective repository configuration", writes[0].Args)
	}
	for _, w := range writes {
		got, ok := dnfVars(w, false)["KEYHOST"]
		for _, c := range checks {
			want, wok := dnfVars(c, true)["KEYHOST"]
			if got != want || ok != wok {
				t.Errorf("repository checked with KEYHOST=%q (set %v), but %s %q runs with KEYHOST=%q (set %v); env %q",
					want, wok, w.Name, w.Args, got, ok, w.Env)
			}
		}
	}
}
