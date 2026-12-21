package patch

// Backend tests of the implementation: parsers fed with the output files in
// testdata/ and the exact argument lists of the commands.
//
// The files in testdata/ added with these tests were written by hand from the
// tools' documented formats, not recorded on a real host (there was no Linux
// host or network while they were written). Replace each with a real
// recording during the M3a Linux check (WSL or CI) and keep these tests.

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/repo"
)

type stubCall struct {
	name      string
	args, env []string
	dir       string
}

// stubRunner returns recorded output per "name first-arg" or per "name"; an
// entry in missing makes the command "not installed".
type stubRunner struct {
	mu      sync.Mutex
	out     map[string][]byte
	code    map[string]int
	missing map[string]bool
	calls   []stubCall
}

func (s *stubRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, stubCall{name, slices.Clone(args), slices.Clone(env), dir})
	keys := []string{name}
	if len(args) > 0 {
		keys = []string{name + " " + args[0], name}
	}
	for _, k := range keys {
		if s.missing[k] {
			return nil, nil, -1, errors.New("exec: \"" + name + "\": executable file not found in $PATH")
		}
	}
	for _, k := range keys {
		if out, ok := s.out[k]; ok {
			return out, nil, s.code[k], nil
		}
	}
	for _, k := range keys {
		if c, ok := s.code[k]; ok {
			return nil, nil, c, nil
		}
	}
	return nil, nil, 0, nil
}

func (s *stubRunner) only(t *testing.T, name string) stubCall {
	t.Helper()
	var found []stubCall
	for _, c := range s.calls {
		if c.name == "sh" || c.name == "bash" || c.name == "/bin/sh" {
			t.Errorf("command run through a shell: %q %q", c.name, c.args)
		}
		if c.name == name {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s ran %d times, want once; calls %+v", name, len(found), s.calls)
	}
	return found[0]
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(b), "\r\n", "\n"))
}

func changeKeys(cs []Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Name+"/"+c.Arch+" "+c.From+" -> "+c.To)
	}
	slices.Sort(out)
	return out
}

func sortedEq(t *testing.T, what string, got, want []string) {
	t.Helper()
	got, want = slices.Clone(got), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got  %q\n want %q", what, got, want)
	}
}

func TestAptPlanParsesSimulation(t *testing.T) {
	run := &stubRunner{out: map[string][]byte{"apt-get": fixture(t, "apt-get-s-install.txt")}}
	targets := []Pkg{{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12"}, {Name: "openssl", Version: "3.0.2-0ubuntu1.12"}}
	got, err := NewApt(run).Plan(context.Background(), Sources{}, targets)
	if err != nil {
		t.Fatal(err)
	}
	sortedEq(t, "plan", changeKeys(got), []string{
		"libfoo-old/ 1.0-1 -> ",
		"libssl3/amd64 3.0.2-0ubuntu1.10 -> 3.0.2-0ubuntu1.12",
		"openssl/amd64 3.0.2-0ubuntu1.10 -> 3.0.2-0ubuntu1.12",
		"libfoo2/amd64  -> 2.0-1",
		"libbar/i386 1:1.0-1 -> 1:1.1-1",
	})
	c := run.only(t, "apt-get")
	want := []string{"-s", "-q", "install", "--no-install-recommends", "--allow-downgrades", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "libssl3:amd64=3.0.2-0ubuntu1.12", "openssl=3.0.2-0ubuntu1.12"}
	if !slices.Equal(c.args, want) {
		t.Errorf("apt-get args %q, want %q", c.args, want)
	}
	for _, v := range []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1"} {
		if !slices.Contains(c.env, v) {
			t.Errorf("apt-get env %q lacks %s", c.env, v)
		}
	}
}

func TestAptInstallAndRestoreArgs(t *testing.T) {
	run := &stubRunner{}
	pm := NewApt(run)
	if err := pm.Install(context.Background(), Sources{}, []Pkg{{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12"}}); err != nil {
		t.Fatal(err)
	}
	c := run.only(t, "apt-get")
	want := []string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades",
		"-o", "DPkg::Lock::Timeout=0", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "libssl3:amd64=3.0.2-0ubuntu1.12"}
	if !slices.Equal(c.args, want) {
		t.Errorf("install args %q, want %q", c.args, want)
	}

	run = &stubRunner{}
	dir := t.TempDir()
	file := filepath.Join(dir, "libssl3_3.0.2-0ubuntu1.10_amd64.deb")
	if err := NewApt(run).Restore(context.Background(), []string{file}, []Pkg{{Name: "libfoo", Arch: "amd64", Version: "1.0-1"}, {Name: "libbar", Version: "2"}}); err != nil {
		t.Fatal(err)
	}
	c = run.only(t, "apt-get")
	abs, _ := filepath.Abs(file)
	want = []string{"install", "-y", "-q", "--no-install-recommends", "--allow-downgrades",
		"-o", "DPkg::Lock::Timeout=0", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", abs, "libfoo:amd64-", "libbar-"}
	if !slices.Equal(c.args, want) {
		t.Errorf("restore args %q, want %q", c.args, want)
	}
	if err := NewApt(run).Install(context.Background(), Sources{}, []Pkg{{Name: "-y", Version: "1"}}); err == nil {
		t.Error("an option-like package name was accepted")
	}
}

func TestAptLockErrorIsRecognised(t *testing.T) {
	run := &lockedRunner{}
	err := NewApt(run).Refresh(context.Background(), Sources{})
	if !errors.Is(err, ErrDBLocked) || !isLockError(err) {
		t.Errorf("lock message not recognised: %v", err)
	}
}

type lockedRunner struct{}

func (lockedRunner) Run(context.Context, string, []string, []string, string) ([]byte, []byte, int, error) {
	return nil, []byte("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (unattended-upgr)\n"), 100, nil
}

func TestAptSourcesLimitedToAllowedRepos(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/apt/sources.list", "deb http://security.ubuntu.com/ubuntu jammy-security main\n")
	write("etc/apt/sources.list.d/corp.list", "deb [signed-by=/usr/share/keyrings/corp.gpg] http://mirror.corp/ubuntu jammy-security main # corp\n")
	write("etc/apt/sources.list.d/corp2.sources", "Types: deb\nURIs: http://mirror2.corp/ubuntu\nSuites: jammy jammy-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/corp2.gpg\n")
	repos, err := repo.ParseApt(root) // ".corp" hosts are classified internal
	if err != nil {
		t.Fatal(err)
	}
	a := &apt{run: &stubRunner{}, root: root}

	var listText, partsText string
	read := func(opts []string) {
		for i := 0; i+1 < len(opts); i++ {
			if v, ok := strings.CutPrefix(opts[i+1], "Dir::Etc::SourceList="); ok {
				b, _ := os.ReadFile(v)
				listText = string(b)
			}
			if v, ok := strings.CutPrefix(opts[i+1], "Dir::Etc::SourceParts="); ok {
				b, _ := os.ReadFile(filepath.Join(v, "scve.sources"))
				partsText = string(b)
			}
		}
	}
	opts, cleanup, err := a.sourceOpts(Sources{InternalOnly: true, Repos: repos})
	if err != nil {
		t.Fatal(err)
	}
	read(opts)
	cleanup()
	if !slices.Contains(opts, "APT::Get::List-Cleanup=0") {
		t.Errorf("options %q lack List-Cleanup=0", opts)
	}
	if !strings.Contains(listText, "[signed-by=/usr/share/keyrings/corp.gpg] http://mirror.corp/ubuntu jammy-security main") {
		t.Errorf("list file lost the entry or its options:\n%s", listText)
	}
	if strings.Contains(listText+partsText, "security.ubuntu.com") {
		t.Errorf("internal-only sources contain the external mirror:\n%s\n%s", listText, partsText)
	}
	for _, want := range []string{"URIs: http://mirror2.corp/ubuntu", "Suites: jammy", "Signed-By: /usr/share/keyrings/corp2.gpg", "Components: main universe"} {
		if !strings.Contains(partsText, want) {
			t.Errorf("deb822 entry lacks %q:\n%s", want, partsText)
		}
	}

	// Internal only without a list reads the host's repositories.
	opts, cleanup, err = a.sourceOpts(Sources{InternalOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	listText, partsText = "", ""
	read(opts)
	cleanup()
	if strings.Contains(listText+partsText, "security.ubuntu.com") || !strings.Contains(listText, "mirror.corp/ubuntu") {
		t.Errorf("internal-only sources from the host files:\n%s\n%s", listText, partsText)
	}
	// No limit: no options at all.
	if opts, cleanup, err := a.sourceOpts(Sources{}); err != nil || opts != nil {
		t.Errorf("unlimited sources gave options %q, err %v", opts, err)
	} else {
		cleanup()
	}
}

func TestAptMadisonAndPrintURIs(t *testing.T) {
	run := &stubRunner{out: map[string][]byte{"apt-cache": fixture(t, "apt-cache-madison.txt")}}
	offers, err := NewApt(run).(Lister).Available(context.Background(), Sources{}, []string{"libssl3", "openssl"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range offers {
		got = append(got, o.Name+"/"+o.Arch+"="+o.Version+" "+o.Repo)
	}
	sortedEq(t, "offers", got, []string{
		"libssl3/amd64=3.0.2-0ubuntu1.13 http://security.ubuntu.com/ubuntu",
		"libssl3/amd64=3.0.2-0ubuntu1.12 http://mirror.corp.example/ubuntu",
		"libssl3/amd64=3.0.2-0ubuntu1 http://mirror.corp.example/ubuntu",
		"openssl/amd64=3.0.2-0ubuntu1.12 http://mirror.corp.example/ubuntu",
	})
	if c := run.only(t, "apt-cache"); !slices.Equal(c.args, []string{"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "madison", "libssl3", "openssl"}) {
		t.Errorf("apt-cache args %q", c.args)
	}
	if n, err := printSize(fixture(t, "apt-get-print-uris.txt")); err != nil || n != 1902384+1186528 {
		t.Errorf("download size %d", n)
	}
}

func TestDnfParsers(t *testing.T) {
	inst := parseRPMQuery(fixture(t, "rpm-qa.txt"))
	var got []string
	for _, p := range inst {
		got = append(got, p.Name+"/"+p.Arch+"="+p.Version)
	}
	sortedEq(t, "rpm -qa", got, []string{
		"curl/x86_64=0:7.76.1-26.el9", "libcurl/x86_64=0:7.76.1-26.el9", "shadow-utils/x86_64=2:4.9-8.el9",
		"kernel-core/x86_64=0:5.14.0-427.13.1.el9_4", "kernel-core/x86_64=0:5.14.0-503.14.1.el9_5",
	})

	inst = append(inst, Pkg{Name: "libcurl-compat", Arch: "x86_64", Version: "0:7.76.1-26.el9"})
	plan := parseDnfTable(fixture(t, "dnf-install-assumeno.txt"), inst)
	sortedEq(t, "dnf plan", changeKeys(plan), []string{
		"curl/x86_64 0:7.76.1-26.el9 -> 0:7.76.1-29.el9",
		"libcurl/x86_64 0:7.76.1-26.el9 -> 0:7.76.1-29.el9",
		"libcurl-common/x86_64  -> 0:7.76.1-29.el9",
		"a-package-with-a-very-long-name-that-wraps/noarch  -> 1:2.0-1.el9",
		"libcurl-compat/x86_64 0:7.76.1-26.el9 -> ",
	})

	sortedEq(t, "dnf4 versionlock", parseVersionlock(fixture(t, "versionlock-dnf4.txt")), []string{"curl-0:7.76.1-26.el9.*", "!kernel-core-0:5.14.0-503.14.1.el9_5.*"})
	sortedEq(t, "yum versionlock", parseVersionlock(fixture(t, "versionlock-yum.txt")), []string{"0:openssl-1.0.2k-26.el7_9.*"})
	sortedEq(t, "dnf5 versionlock", parseVersionlock(fixture(t, "versionlock-dnf5.txt")), []string{"Package name: nginx\nevr = 1:1.20.1-14.el9"})

	offers := parseRepoquery(fixture(t, "repoquery.txt"), []yumSection{{id: "corp-baseos", urls: []string{"http://mirror.corp.example/rocky/9/BaseOS/x86_64/os/"}}})
	if len(offers) != 3 || offers[1].Version != "0:7.76.1-29.el9" || offers[1].Repo != "http://mirror.corp.example/rocky/9/BaseOS/x86_64/os/" {
		t.Errorf("repoquery offers %+v", offers)
	}
}

func TestDnfArgs(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "yum.repos.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoFile := "[corp-baseos]\nname=Corp BaseOS\nbaseurl=http://mirror.corp/rocky/$releasever/BaseOS/$basearch/os/\nenabled=1\n\n[baseos]\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever\nenabled=1\n"
	if err := os.WriteFile(filepath.Join(root, "etc", "yum.repos.d", "corp.repo"), []byte(repoFile), 0o644); err != nil {
		t.Fatal(err)
	}
	run := &stubRunner{out: map[string][]byte{"dnf config-manager": []byte("[corp-baseos]\nenabled = 1\nbaseurl = http://mirror.corp/rocky/9/BaseOS/x86_64/os/\n\n[baseos]\nenabled = 1\nmirrorlist = https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9\n"), "dnf install": fixture(t, "dnf-install-assumeno.txt"), "rpm": fixture(t, "rpm-qa.txt")}, code: map[string]int{"dnf install": 1}}
	d := &dnf{run: run, root: root}
	src := Sources{InternalOnly: true, Repos: []repo.Repo{{Kind: "yum", URL: "http://mirror.corp/rocky/9/BaseOS/x86_64/os/", Location: "internal", File: "etc/yum.repos.d/corp.repo", Enabled: true}}}
	plan, err := d.Plan(context.Background(), src, []Pkg{{Name: "curl", Arch: "x86_64", Version: "0:7.76.1-29.el9"}})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan) == 0 {
		t.Fatal("empty plan")
	}
	if len(run.calls) != 4 || !slices.Equal(run.calls[0].args, []string{"--version"}) || !slices.Equal(run.calls[1].args, []string{"config-manager", "--dump", "--cacheonly", "--setopt=exit_on_lock=True", "*"}) || run.calls[2].name != "rpm" || run.calls[3].name != "dnf" {
		t.Fatalf("unexpected commands: %+v", run.calls)
	}
	c := run.calls[3]
	want := []string{"install", "--assumeno", "--cacheonly", "--setopt=exit_on_lock=True", "--setopt=install_weak_deps=False", "--disablerepo=*", "--enablerepo=corp-baseos", "curl-0:7.76.1-29.el9.x86_64"}
	if !slices.Equal(c.args, want) {
		t.Errorf("dnf args %q, want %q", c.args, want)
	}

	// Internal only without a list: only repositories whose URLs are internal.
	ids, _, err := d.effectiveIDs(context.Background(), Sources{InternalOnly: true}, nil)
	if err != nil || !slices.Equal(ids, []string{"corp-baseos"}) {
		t.Errorf("internal repo ids %q, err %v", ids, err)
	}

	// A real install error (exit 1 without "Operation aborted") is an error.
	run = &stubRunner{code: map[string]int{"dnf install": 1}, out: map[string][]byte{"rpm": fixture(t, "rpm-qa.txt")}}
	d = &dnf{run: run, root: root}
	if _, err := d.Plan(context.Background(), Sources{}, []Pkg{{Name: "curl", Version: "0:9-1"}}); err == nil {
		t.Error("dnf exit 1 without a transaction table was not an error")
	}
}

func TestDnfRestoreOneTransaction(t *testing.T) {
	run := &stubRunner{out: map[string][]byte{
		"rpm -qp": []byte("curl\t0:7.76.1-26.el9\tx86_64\nlibcurl-compat\t0:7.76.1-26.el9\tx86_64\n"),
		"rpm -qa": fixture(t, "rpm-qa.txt"),
		"dnf":     []byte("dnf 4.14.0\n"),
	}}
	d := &dnf{run: run, root: t.TempDir()}
	files := []string{filepath.Join(t.TempDir(), "curl-7.76.1-26.el9.x86_64.rpm"), filepath.Join(t.TempDir(), "libcurl-compat-7.76.1-26.el9.x86_64.rpm")}
	if err := d.Restore(context.Background(), files, []Pkg{{Name: "libcurl-common", Arch: "x86_64", Version: "0:7.76.1-29.el9"}}); err != nil {
		t.Fatal(err)
	}
	var shell *stubCall
	for i, c := range run.calls {
		if c.name == "dnf" && len(c.args) > 0 && c.args[0] == "shell" {
			shell = &run.calls[i]
		}
	}
	if shell == nil || len(shell.args) != 5 || shell.args[1] != "-y" || shell.args[2] != "--setopt=exit_on_lock=True" {
		t.Fatalf("no dnf shell call: %+v", run.calls)
	}
	// A rollback restores, it never adds weak dependencies (openssl-pkcs11 on
	// AlmaLinux 8 when openssl-libs is downgraded).
	if shell.args[3] != "--setopt=install_weak_deps=False" {
		t.Fatalf("dnf shell args %q, want install_weak_deps=False", shell.args)
	}
}

func TestDnf5RestoreSkipsWeakDeps(t *testing.T) {
	run := &stubRunner{out: map[string][]byte{
		"rpm -qp": []byte("curl\t0:7.76.1-26.el9\tx86_64\n"),
		"rpm -qa": fixture(t, "rpm-qa.txt"),
		"dnf":     []byte("dnf5 version 5.2.6.2\n"),
	}}
	d := &dnf{run: run, root: t.TempDir()}
	files := []string{filepath.Join(t.TempDir(), "curl-7.76.1-26.el9.x86_64.rpm")}
	if err := d.Restore(context.Background(), files, nil); err != nil {
		t.Fatal(err)
	}
	var do *stubCall
	for i, c := range run.calls {
		if c.name == "dnf" && len(c.args) > 0 && c.args[0] == "do" {
			do = &run.calls[i]
		}
	}
	if do == nil {
		t.Fatalf("no dnf do call: %+v", run.calls)
	}
	if !slices.Contains(do.args, "--setopt=install_weak_deps=False") {
		t.Fatalf("dnf do args %q, want install_weak_deps=False", do.args)
	}
}

func TestSystemdBackend(t *testing.T) {
	units, ksta := parseNeedrestart(fixture(t, "needrestart-b.txt"))
	sortedEq(t, "needrestart units", units, []string{"nginx.service", "ssh.service"})
	if ksta != "3" {
		t.Errorf("KSTA %q", ksta)
	}
	sortedEq(t, "needs-restarting units", parseNeedsRestarting(fixture(t, "needs-restarting-s.txt")), []string{"nginx.service", "sshd.service"})

	// needrestart missing: needs-restarting -s is used.
	run := &stubRunner{missing: map[string]bool{"needrestart": true}, out: map[string][]byte{"needs-restarting -s": fixture(t, "needs-restarting-s.txt")}}
	got, err := NewSystemd(run).NeedRestart(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sortedEq(t, "fallback units", got, []string{"nginx.service", "sshd.service"})
	// Neither installed.
	run = &stubRunner{missing: map[string]bool{"needrestart": true, "needs-restarting": true, "dnf5": true, "dnf": true}}
	if _, err := NewSystemd(run).NeedRestart(context.Background(), nil); !errors.Is(err, ErrNoRestartDetection) {
		t.Errorf("err %v, want ErrNoRestartDetection", err)
	}

	for _, c := range []struct {
		out  string
		code int
		want bool
		err  bool
	}{
		{"active\n", 0, true, false}, {"inactive\n", 3, false, false}, {"failed\n", 3, false, false},
		{"activating\n", 3, false, false}, {"", 1, false, true},
	} {
		got, err := parseIsActive([]byte(c.out), []byte("Failed to connect to bus"), c.code)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("is-active %q code %d: %v %v", c.out, c.code, got, err)
		}
	}
	run = &stubRunner{out: map[string][]byte{"systemctl is-active": []byte("active\n")}}
	s := NewSystemd(run)
	if ok, err := s.Active(context.Background(), "nginx.service"); !ok || err != nil {
		t.Errorf("Active = %v %v", ok, err)
	}
	if c := run.only(t, "systemctl"); !slices.Equal(c.args, []string{"is-active", "nginx.service"}) {
		t.Errorf("systemctl args %q", c.args)
	}
	if err := s.Restart(context.Background(), "--now"); err == nil {
		t.Error("an option-like unit was accepted")
	}
}

func TestOldFileFor(t *testing.T) {
	files := []string{
		"/s/tx/1/old/libssl3_3.0.2-0ubuntu1.10_amd64.deb",
		"/s/tx/1/old/zlib1g_1%3a1.2.11.dfsg-2ubuntu9.2_amd64.deb",
		"/s/tx/1/old/curl-7.76.1-26.el9.x86_64.rpm",
		"/s/tx/1/old/libcurl-7.76.1-26.el9.x86_64.rpm",
		"/s/tx/1/old/tzdata_2024a-0ubuntu0.22.04_all.deb",
	}
	for _, c := range []struct{ name, arch, version, want string }{
		{"libssl3", "amd64", "3.0.2-0ubuntu1.10", files[0]},
		{"libssl3", "", "3.0.2-0ubuntu1.10", files[0]},
		{"libssl3", "i386", "3.0.2-0ubuntu1.10", ""},
		{"libssl3", "amd64", "3.0.2-0ubuntu1.12", ""},
		{"zlib1g", "amd64", "1:1.2.11.dfsg-2ubuntu9.2", files[1]},
		{"curl", "x86_64", "0:7.76.1-26.el9", files[2]},
		{"libcurl", "x86_64", "0:7.76.1-26.el9", files[3]},
		{"tzdata", "amd64", "2024a-0ubuntu0.22.04", files[4]},
		{"lib", "x86_64", "0:7.76.1-26.el9", ""},
	} {
		if got := oldFileFor(files, c.name, c.arch, c.version); filepath.ToSlash(got) != c.want {
			t.Errorf("oldFileFor(%s %s %s) = %q, want %q", c.name, c.arch, c.version, got, c.want)
		}
	}
}

// rpm install-only packages (kernel-core) keep several versions; the diff
// lists each added version and a rollback removes only that one.
func TestDiffMultiVersion(t *testing.T) {
	before := []Pkg{{"kernel-core", "x86_64", "0:5.14.0-427"}, {"kernel-core", "x86_64", "0:5.14.0-503"}, {"curl", "x86_64", "0:1"}}
	after := []Pkg{{"kernel-core", "x86_64", "0:5.14.0-427"}, {"kernel-core", "x86_64", "0:5.14.0-503"}, {"kernel-core", "x86_64", "0:5.14.0-611"}, {"curl", "x86_64", "0:2"}}
	d := diffOf(before, after)
	sortedEq(t, "diff", changeKeys(d), []string{"curl/x86_64 0:1 -> 0:2", "kernel-core/x86_64  -> 0:5.14.0-611"})
	snap, cur := stateOf(before), stateOf(after)
	for _, c := range d {
		if restored(c, snap, cur) {
			t.Errorf("%v counted as restored", c)
		}
		if !leftAsTx(c, snap, cur) {
			t.Errorf("%v not left as the tx left it", c)
		}
		if !restored(c, snap, snap) {
			t.Errorf("%v not restored at the snapshot", c)
		}
	}
	// A package removed by the tx and later re-installed at another version
	// is no longer where the tx left it.
	remSnap := stateOf([]Pkg{{"foo", "amd64", "1.0"}})
	remAfter := stateOf(nil)
	remReinstalled := stateOf([]Pkg{{"foo", "amd64", "2.0"}})
	remChange := Change{Name: "foo", Arch: "amd64", From: "1.0"}
	if !leftAsTx(remChange, remSnap, remAfter) {
		t.Errorf("removed package still absent should satisfy leftAsTx")
	}
	if leftAsTx(remChange, remSnap, remReinstalled) {
		t.Errorf("removed package reinstalled at another version must not satisfy leftAsTx")
	}
}

func TestLocalURL(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("10.1.2.3"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	for url, want := range map[string]bool{
		"http://127.0.0.1:8080/health":       true,
		"http://localhost/health":            true,
		"http://10.1.2.3:8080/health":        true,
		"http://10.1.2.4:8080/health":        false,
		"http://[::ffff:127.0.0.1]/":         true,
		"http://example.com/":                false,
		"http://u:p@127.0.0.1/":              false,
		"ftp://127.0.0.1/":                   false,
		"http://0.0.0.0/":                    false,
		"http://127.0.0.1.attacker.example/": false,
	} {
		got := validateCheck(Check{Kind: "http", URL: url}) == ""
		if got != want {
			t.Errorf("server-defined %s allowed = %v, want %v", url, got, want)
		}
	}
}

func TestParseLocalConfig(t *testing.T) {
	c, err := ParseLocalConfig(strings.NewReader(`{"checks":[{"kind":"command","argv":["/usr/local/sbin/check-app"]},{"kind":"http","url":"http://203.0.113.5/health"}],"stateful":true,"hooks":{"pre_patch":["/usr/local/sbin/snap"],"post_rollback":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Stateful || len(c.Checks) != 2 || !c.Checks[0].Local || !c.Checks[1].Local || len(c.EngineHooks().PrePatch) != 1 {
		t.Errorf("config %+v", c)
	}
	if _, err := ParseLocalConfig(strings.NewReader(`{"checks":[{"kind":"shell","argv":["id"]}]}`)); err == nil {
		t.Error("unknown check kind accepted")
	}
	if _, err := ParseLocalConfig(strings.NewReader(`{"checks":[],"extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if c, err := LoadLocalConfig(filepath.Join(t.TempDir(), "missing.json")); err != nil || len(c.Checks) != 0 {
		t.Errorf("missing file: %+v %v", c, err)
	}
}

func TestSelectTargets(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	installed := []inventory.Package{
		{Name: "libssl3", Version: "3.0.2-0ubuntu1.10", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
		{Name: "openssl", Version: "3.0.2-0ubuntu1.10", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2-0ubuntu1.10"},
		{Name: "curl", Version: "7.81.0-1ubuntu1.14", Arch: "amd64", SourceName: "curl"},
		{Name: "nginx", Version: "1.18.0-6ubuntu14.4", Arch: "amd64"},
	}
	findings := []match.Finding{
		{Package: "libssl3", Source: "openssl", ID: "CVE-2026-1", FixedVersion: "3.0.2-0ubuntu1.12"},
		{Package: "openssl", ID: "CVE-2026-2", FixedVersion: "3.0.2-0ubuntu1.11"},
		{Package: "curl", ID: "CVE-2026-3", FixedVersion: "7.81.0-1ubuntu1.16"},
		{Package: "nginx", ID: "CVE-2026-4"},
	}
	offers := []Offer{
		{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.12", Repo: "http://mirror.corp.example/ubuntu"},
		{Name: "libssl3", Arch: "amd64", Version: "3.0.2-0ubuntu1.13", Repo: "http://mirror.corp.example/ubuntu"},
		{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.11", Repo: "http://mirror.corp.example/ubuntu"},
		{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.12", Repo: "http://mirror.corp.example/ubuntu"},
		{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.13", Repo: "http://mirror.corp.example/ubuntu"},
		{Name: "curl", Arch: "amd64", Version: "7.81.0-1ubuntu1.15", Repo: "http://mirror.corp.example/ubuntu"},
	}
	targets, skipped := SelectTargets(eco, findings, installed, offers)
	var got []string
	for _, tg := range targets {
		got = append(got, tg.Pkg.Name+"="+tg.Pkg.Version)
	}
	// Both binaries of source openssl move together to the lowest version that
	// fixes every finding of the source (1.12, not 1.11 and not 1.13).
	sortedEq(t, "targets", got, []string{"libssl3=3.0.2-0ubuntu1.12", "openssl=3.0.2-0ubuntu1.12"})
	var sk []string
	for _, s := range skipped {
		sk = append(sk, s.Package+" "+s.Reason)
	}
	sortedEq(t, "skipped", sk, []string{"curl needs-import", "nginx no-fix"})
}
