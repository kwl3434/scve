package patch

// Additional internal tests for the fourth cross review (findings 69-74),
// covering areas not directly exercisable from external package patch_test
// (such as execDNF/writerArgs, internal oldFile/fetch digest tracking, and
// end-to-end SourcesForFix -> Plan/Install/Available flows with custom
// reposdir / dnf.conf / repos.override.d).
//
// Nothing runs real apt, dpkg, rpm, dnf, yum or systemctl, and nothing uses
// the network.

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/repo"
)

type extraRunner struct {
	mu     sync.Mutex
	calls  []extraCall
	handle func(c extraCall) (stdout, stderr string, code int, err error)
}

type extraCall struct {
	name string
	args []string
	env  []string
	dir  string
}

func (r *extraRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	c := extraCall{
		name: path.Base(filepath.ToSlash(name)),
		args: slices.Clone(args),
		env:  slices.Clone(env),
		dir:  dir,
	}
	r.mu.Lock()
	r.calls = append(r.calls, c)
	h := r.handle
	r.mu.Unlock()
	if h == nil {
		return nil, nil, 0, nil
	}
	out, errOut, code, err := h(c)
	return []byte(out), []byte(errOut), code, err
}

func writeExtraTree(t *testing.T, root string, files map[string]string) {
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

// ------------------------------------------------- 73: ExecDNFWriter & yum 3

func TestReview4Extra_73_ExecDNFWriterFiltersYumVars(t *testing.T) {
	env := []string{
		"PATH=/usr/bin:/bin",
		"HTTPS_PROXY=http://proxy.corp:3128",
		"LC_ALL=C",
		"DNF_VAR_KEYHOST=external.example.com",
		"DNF0=bad0",
		"DNF9=bad9",
		"YUM0=external.example.com",
		"YUM5=mid.example.com",
		"YUM9=last.example.com",
		"YUM_CUSTOM=keep",
		"YUM10=keep10",
	}
	orig := slices.Clone(env)

	for _, tc := range []struct {
		wantPath string
		args     []string
	}{
		{"/usr/bin/yum", []string{"yum", "install", "-y", "curl-0:7.76.1-29.el9.x86_64"}},
		{"/usr/bin/yum", []string{"yum", "shell", "-y", "/var/lib/scve/tx/1/writer-input/restore.txt"}},
		{"/usr/bin/dnf", []string{"dnf", "do", "-y", "--action=downgrade", "/var/lib/scve/tx/1/old/curl.rpm"}},
	} {
		t.Run(tc.args[0]+"/"+tc.args[1], func(t *testing.T) {
			var gotPath string
			var gotArgs, gotEnv []string
			err := execDNF(tc.args, env, func(p string, a, e []string) error {
				gotPath, gotArgs, gotEnv = p, a, e
				return nil
			})
			if err != nil {
				t.Fatalf("execDNF(%q): %v", tc.args, err)
			}
			if gotPath != tc.wantPath {
				t.Errorf("exec path = %q, want %q", gotPath, tc.wantPath)
			}
			if !slices.Equal(gotArgs, tc.args) {
				t.Errorf("exec args = %q, want %q", gotArgs, tc.args)
			}
			for _, kv := range gotEnv {
				k, _, _ := strings.Cut(kv, "=")
				if strings.HasPrefix(k, "DNF_VAR_") ||
					(len(k) == 4 && (strings.HasPrefix(k, "DNF") || strings.HasPrefix(k, "YUM")) && k[3] >= '0' && k[3] <= '9') {
					t.Errorf("execDNF leaked variable %q into %s", kv, gotPath)
				}
			}
			for _, want := range []string{"PATH=/usr/bin:/bin", "HTTPS_PROXY=http://proxy.corp:3128", "LC_ALL=C", "YUM_CUSTOM=keep", "YUM10=keep10"} {
				if !slices.Contains(gotEnv, want) {
					t.Errorf("execDNF dropped non-repo variable %q", want)
				}
			}
		})
	}
	if !slices.Equal(env, orig) {
		t.Errorf("dnfEnvironment mutated caller env slice")
	}

	w := writerInfo{unit: "scve-tx-test-installing.service", dir: "/var/lib/scve/tx/test", executable: "/usr/bin/scve"}
	wargs := writerArgs(w, "/var/lib/scve/tx/test/attempt/package.log", "yum", []string{"install", "-y", "curl"}, []string{"LC_ALL=C"}, "")
	idx := slices.Index(wargs, "--")
	if idx < 0 || idx+3 >= len(wargs) || wargs[idx+1] != "/usr/bin/scve" || wargs[idx+2] != DNFWriterCommand || wargs[idx+3] != "yum" {
		t.Errorf("writerArgs for yum did not route through %s: %q", DNFWriterCommand, wargs)
	}
}

func TestReview4Extra_73_Yum3RepolistFallback(t *testing.T) {
	const corpURL = "http://mirror.corp/centos/7/os/x86_64/"
	root := t.TempDir()
	writeExtraTree(t, root, map[string]string{
		"etc/yum.repos.d/corp.repo": "[corp]\nname=Corp CentOS 7\nbaseurl=" + corpURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
	})
	run := &extraRunner{handle: func(c extraCall) (string, string, int, error) {
		has := func(w string) bool { return slices.Contains(c.args, w) }
		switch {
		case has("config-manager"):
			return "", "No such command: config-manager. Please use /usr/bin/yum --help\n", 1, nil
		case has("repolist") && has("-v"):
			st := "enabled"
			if has("--disablerepo=*") {
				st = "disabled"
			}
			return "Repo-id      : corp/7/x86_64\nRepo-name    : Corp CentOS 7\nRepo-status  : " + st + "\n" +
				"Repo-baseurl : " + corpURL + "\nRepo-filename: /etc/yum.repos.d/corp.repo\n\n", "", 0, nil
		case has("repolist"):
			return "repo id              repo name              status\ncorp/7/x86_64        Corp CentOS 7          enabled: 1,234\n", "", 0, nil
		}
		return "", "", 0, nil
	}}
	pm := NewDnfAt(run, true, root)
	parsed, err := repo.ParseYum(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	eff, src, err := SourcesForFix(context.Background(), pm, parsed, nil, false, false)
	if err != nil {
		t.Fatalf("SourcesForFix with yum 3 repolist fallback: %v", err)
	}
	if !src.InternalOnly || len(src.Repos) != 1 || src.Repos[0].URL != corpURL {
		t.Errorf("SourcesForFix = internalOnly=%v repos=%+v (effective=%+v), want internal corp", src.InternalOnly, src.Repos, eff)
	}
	// In internal-only mode, yum without config-manager still refuses because
	// repolist -v cannot prove effective gpgkey.
	if err := pm.Refresh(context.Background(), src); err == nil {
		t.Errorf("Refresh allowed yum internal-only without config-manager")
	}

	// Wrapped comma-delimited gpgkey continuation lines must still be split
	// and checked endpoint-by-endpoint.
	secs := effectiveSections([]byte("[corp]\nenabled = 1\nbaseurl = "+corpURL+"\ngpgkey = file:///etc/key,\n  https://keys.corp/k1,https://outside.example.com/k2\n"), true)
	if len(secs) != 1 || safeEndpoints(secs[0], nil) {
		t.Errorf("wrapped comma-delimited external gpgkey was not rejected: %+v", secs)
	}
}

// ------------------------------------------------- 74: End-to-end effective repos

func TestReview4Extra_74_EffectiveReposWorkEndToEnd(t *testing.T) {
	const (
		publicURL = "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/"
		corpURL   = "http://mirror.corp/rocky/9/BaseOS/x86_64/os/"
		curlNew   = "0:7.76.1-29.el9"
	)
	publicFile := "[public]\nname=Rocky Linux 9 - BaseOS\nbaseurl=" + publicURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n"

	cases := []struct {
		name     string
		five     bool
		version  string
		wantID   string
		files    map[string]string
		dumpText string
	}{
		{
			name:    "dnf4 custom reposdir replaces etc/yum.repos.d",
			five:    false,
			version: "4.14.0\n",
			wantID:  "corp",
			files: map[string]string{
				"etc/yum.repos.d/public.repo":  publicFile,
				"etc/dnf/dnf.conf":             "[main]\ngpgcheck=1\nreposdir=/etc/custom.repos.d\n",
				"etc/custom.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
			},
			dumpText: "[corp]\nbaseurl = " + corpURL + "\nenabled = 1\ngpgcheck = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n\n",
		},
		{
			name:    "dnf5 repo defined only in dnf.conf",
			five:    true,
			version: "dnf5 version 5.2.6.2\n",
			wantID:  "corp",
			files: map[string]string{
				"etc/yum.repos.d/public.repo": publicFile,
				"etc/dnf/dnf.conf":            "[main]\ngpgcheck=1\n\n[corp]\nname=Corp BaseOS\nbaseurl=" + corpURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
			},
			dumpText: "======== \"public\" repository configuration: ========\nbaseurl = " + publicURL + "\nenabled = 1\ngpgcheck = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n\n" +
				"======== \"corp\" repository configuration: ========\nbaseurl = " + corpURL + "\nenabled = 1\ngpgcheck = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n\n",
		},
		{
			name:    "dnf5 repos.override.d replaces baseurl with internal mirror",
			five:    true,
			version: "dnf5 version 5.2.6.2\n",
			wantID:  "public",
			files: map[string]string{
				"etc/yum.repos.d/public.repo":               publicFile,
				"etc/dnf/repos.override.d/50-internal.repo": "[public]\nbaseurl=" + corpURL + "\n",
			},
			dumpText: "======== \"public\" repository configuration: ========\nbaseurl = " + corpURL + "\nenabled = 1\ngpgcheck = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeExtraTree(t, root, tc.files)
			run := &extraRunner{handle: func(c extraCall) (string, string, int, error) {
				has := func(w string) bool { return slices.Contains(c.args, w) }
				switch c.name {
				case "rpm":
					if has("-qa") {
						return "curl\t0:7.76.1-26.el9\tx86_64\n", "", 0, nil
					}
				case "dnf", "dnf5":
					switch {
					case len(c.args) > 0 && c.args[0] == "--version":
						return tc.version, "", 0, nil
					case has("--dump-main-config"):
						return "cachedir = /var/cache/libdnf5\npersistdir = /var/lib/dnf\nlogdir = /var/log\n", "", 0, nil
					case slices.ContainsFunc(c.args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }) ||
						(has("config-manager") && has("--dump")):
						return tc.dumpText, "", 0, nil
					case has("repoquery"):
						return "curl\t" + curlNew + "\tx86_64\t" + tc.wantID + "\n", "", 0, nil
					case has("install") && has("--assumeno"):
						return "Upgrading:\n curl x86_64 7.76.1-29.el9 " + tc.wantID + " 300 k\n\nTransaction Summary:\nOperation aborted by the user.\n", "", 1, nil
					}
				}
				return "", "", 0, nil
			}}

			parsed, err := repo.ParseYum(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			pm := NewDnfAt(run, false, root)
			_, src, err := SourcesForFix(context.Background(), pm, parsed, nil, false, false)
			if err != nil {
				t.Fatalf("SourcesForFix: %v", err)
			}
			if !src.InternalOnly {
				t.Fatalf("SourcesForFix InternalOnly = false, want true")
			}

			offers, err := pm.(Lister).Available(context.Background(), src, []string{"curl"})
			if err != nil {
				t.Fatalf("Available with effective src: %v", err)
			}
			if len(offers) != 1 || offers[0].Repo != corpURL {
				t.Errorf("Available offers = %+v, want Repo %q", offers, corpURL)
			}
			if _, err := pm.Plan(context.Background(), src, []Pkg{{Name: "curl", Arch: "x86_64", Version: curlNew}}); err != nil {
				t.Fatalf("Plan with effective src: %v", err)
			}
			if err := pm.Install(context.Background(), src, []Pkg{{Name: "curl", Arch: "x86_64", Version: curlNew}}); err != nil {
				t.Fatalf("Install with effective src: %v", err)
			}
			wantFlag := "--enablerepo=" + tc.wantID
			if tc.five {
				wantFlag = "--repo=" + tc.wantID
			}
			sawInstall := false
			for _, c := range run.calls {
				if (c.name == "dnf" || c.name == "dnf5") && slices.Contains(c.args, "install") && slices.Contains(c.args, "-y") {
					sawInstall = true
					if !slices.Contains(c.args, wantFlag) {
						t.Errorf("install args %q missing %q", c.args, wantFlag)
					}
					if !tc.five && !slices.Contains(c.args, "--disablerepo=*") {
						t.Errorf("dnf4 install args %q missing --disablerepo=*", c.args)
					}
				}
			}
			if !sawInstall {
				t.Errorf("no install command ran")
			}
		})
	}
}

// ------------------------------------------------- 72: APT mirror schemes

func TestReview4Extra_72_AptMirrorMethodsAndMixedDeb822(t *testing.T) {
	for _, uri := range []string{
		"mirror://mirrors.corp/list",
		"mirror+http://mirrors.corp/list",
		"mirror+https://mirrors.corp/list",
		"mirror+ftp://mirrors.corp/list",
		"mirror+file:/etc/apt/mirrors.txt",
		"MIRROR+HTTPS://mirrors.corp/list",
	} {
		if !aptMirrorMethod(uri) {
			t.Errorf("aptMirrorMethod(%q) = false, want true", uri)
		}
	}
	for _, uri := range []string{
		"http://mirror.corp/debian",
		"https://mirror.corp/debian",
		"file:///srv/apt",
	} {
		if aptMirrorMethod(uri) {
			t.Errorf("aptMirrorMethod(%q) = true, want false", uri)
		}
	}

	// A deb822 stanza mixing a normal internal HTTP URI with a mirror+https URI
	// must be rejected as a whole in internal-only mode.
	root := t.TempDir()
	writeExtraTree(t, root, map[string]string{
		"etc/apt/sources.list.d/mixed.sources": "Types: deb\n" +
			"URIs: http://mirror.corp/debian mirror+https://mirrors.corp/debian/mirrors.txt\n" +
			"Suites: bookworm\nComponents: main\n",
	})
	a := &apt{run: &extraRunner{}, root: root}
	if _, cleanup, err := a.sourceOpts(Sources{InternalOnly: true}); err == nil {
		cleanup()
		t.Errorf("sourceOpts allowed mixed deb822 stanza containing mirror+https URI")
	}
}

// ------------------------------------------------- 71: Partial fetch & unhashed archives

type partialFetchPM struct {
	mu          sync.Mutex
	attempt     int
	lockedFirst bool
	onFirstSave func(file string)
}

func (p *partialFetchPM) Name() string                                           { return "apt" }
func (p *partialFetchPM) Installed(context.Context) ([]Pkg, error)               { return nil, nil }
func (p *partialFetchPM) Holds(context.Context) ([]string, error)                { return nil, nil }
func (p *partialFetchPM) Refresh(context.Context, Sources) error                 { return nil }
func (p *partialFetchPM) Plan(context.Context, Sources, []Pkg) ([]Change, error) { return nil, nil }
func (p *partialFetchPM) Install(context.Context, Sources, []Pkg) error          { return nil }
func (p *partialFetchPM) Restore(context.Context, []string, []Pkg) error         { return nil }

func (p *partialFetchPM) Fetch(ctx context.Context, dir string, pkgs []Pkg) ([]string, []Pkg, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.attempt++
	attempt := p.attempt
	p.mu.Unlock()

	fA := filepath.Join(dir, "pkgA_1.0-1_amd64.deb")
	if attempt == 1 {
		if err := os.WriteFile(fA, []byte("original pkgA"), 0o644); err != nil {
			return nil, nil, err
		}
		if p.lockedFirst {
			if p.onFirstSave != nil {
				p.onFirstSave(fA)
			}
			return []string{fA}, nil, ErrDBLocked
		}
		return []string{fA}, nil, errors.New("I/O error on pkgB")
	}
	// Attempt 2 reuses fA (which was tampered with during the lock wait).
	fB := filepath.Join(dir, "pkgB_1.0-1_amd64.deb")
	if err := os.WriteFile(fB, []byte("original pkgB"), 0o644); err != nil {
		return nil, nil, err
	}
	return []string{fA, fB}, nil, nil
}

func TestReview4Extra_71_UnhashedArchiveAndFetchLockRetryTamper(t *testing.T) {
	t.Run("oldFile rejects unhashed archive in digest-tracked tx", func(t *testing.T) {
		dir := t.TempDir()
		oldDir := filepath.Join(dir, "tx", "tx1", "old")
		if err := os.MkdirAll(oldDir, 0o755); err != nil {
			t.Fatal(err)
		}
		fGood := filepath.Join(oldDir, "libssl3_1.0_amd64.deb")
		fNoHash := filepath.Join(oldDir, "pkgA_1.0_amd64.deb")
		if err := os.WriteFile(fGood, []byte("good"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fNoHash, []byte("unhashed"), 0o644); err != nil {
			t.Fatal(err)
		}
		sum, err := digest(fGood)
		if err != nil {
			t.Fatal(err)
		}
		e := &Engine{PM: &partialFetchPM{}, StateDir: dir}
		tx := &Tx{
			ID:       "tx1",
			OldFiles: []string{fGood, fNoHash},
			Digests:  map[string]string{fGood: sum},
		}
		if got := e.oldFile(context.Background(), tx, Change{Name: "libssl3", Arch: "amd64", From: "1.0"}); got != fGood {
			t.Errorf("oldFile(libssl3) = %q, want %q", got, fGood)
		}
		if got := e.oldFile(context.Background(), tx, Change{Name: "pkgA", Arch: "amd64", From: "1.0"}); got != "" {
			t.Errorf("oldFile(pkgA without digest) = %q, want empty", got)
		}
	})

	t.Run("fetch pins partial file digest across lock retry", func(t *testing.T) {
		now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		var tamperedFile string
		pm := &partialFetchPM{
			lockedFirst: true,
			onFirstSave: func(file string) { tamperedFile = file },
		}
		e := &Engine{
			PM:       pm,
			StateDir: t.TempDir(),
			Now:      func() time.Time { return now },
			Sleep: func(ctx context.Context, d time.Duration) error {
				now = now.Add(d)
				if tamperedFile != "" {
					return os.WriteFile(tamperedFile, []byte("TAMPERED pkgA"), 0o644)
				}
				return nil
			},
		}
		tx := &Tx{ID: "tx2"}
		files, _, err := e.fetch(context.Background(), tx, []Pkg{
			{Name: "pkgA", Arch: "amd64", Version: "1.0-1"},
			{Name: "pkgB", Arch: "amd64", Version: "1.0-1"},
		})
		var d *diagnostic
		if !errors.As(err, &d) || d.key != "patch.archiveChanged" {
			t.Errorf("fetch after tampering partial archive during lock retry: files=%q err=%v, want patch.archiveChanged", files, err)
		}
		if len(files) != 0 {
			t.Errorf("fetch returned %q after archive tampering", files)
		}
	})
}

// ------------------------------------------------- 69 & 70: retryWrite precision

func TestReview4Extra_69_70_RetryWritePreExecAndHealthyRestore(t *testing.T) {
	t.Run("pure pre-exec APT lock retries and succeeds", func(t *testing.T) {
		now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		lockUntil := now.Add(2 * time.Second)
		installed := "foo:amd64\t1\tii \tamd64\n"
		attempts := 0
		run := &extraRunner{handle: func(c extraCall) (string, string, int, error) {
			switch c.name {
			case "dpkg-query":
				return installed, "", 0, nil
			case "apt-get":
				if slices.Contains(c.args, "install") && slices.Contains(c.args, "-y") {
					attempts++
					if now.Before(lockUntil) {
						return "", "E: Could not get lock /var/lib/dpkg/lock-frontend\n", 100, nil
					}
					installed = "foo:amd64\t2\tii \tamd64\n"
					return "", "", 0, nil
				}
			}
			return "", "", 0, nil
		}}
		dir := t.TempDir()
		e := &Engine{
			PM:       &apt{run: run, root: t.TempDir()},
			StateDir: dir,
			LockWait: time.Minute,
			Now:      func() time.Time { return now },
			Sleep: func(ctx context.Context, d time.Duration) error {
				now = now.Add(d)
				return nil
			},
		}
		tx := &Tx{
			ID:               "tx-apt-lock",
			State:            StateInstalling,
			PreparingInstall: true,
			Request:          Request{Targets: []Pkg{{Name: "foo", Arch: "amd64", Version: "2"}}},
			Snapshot:         []Pkg{{Name: "foo", Arch: "amd64", Version: "1"}},
		}
		if err := e.save(tx); err != nil {
			t.Fatal(err)
		}
		err := e.retryWrite(e.writerContext(context.Background(), tx, tx.Snapshot), func(ctx context.Context) error {
			return e.PM.Install(ctx, Sources{}, tx.Request.Targets)
		})
		if err != nil {
			t.Fatalf("retryWrite pure pre-exec APT lock: %v", err)
		}
		if attempts < 2 {
			t.Errorf("apt-get install attempts = %d, want >= 2", attempts)
		}
	})

	t.Run("healthy Restore stops retrying if attempt leaves package unpacked", func(t *testing.T) {
		now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
		dpkgOut := "nginx:amd64\t1.0\tii \tamd64\n"
		attempts := 0
		run := &extraRunner{handle: func(c extraCall) (string, string, int, error) {
			switch c.name {
			case "dpkg-query":
				return dpkgOut, "", 0, nil
			case "apt-get":
				if slices.Contains(c.args, "install") && slices.Contains(c.args, "-y") {
					attempts++
					// Simulate attempt 1 unpacking a package (iU) before a hook prints lock error.
					dpkgOut = "nginx:amd64\t1.0\tii \tamd64\nbar:amd64\t1.0\tiU \tamd64\n"
					return "", "E: Could not get lock /var/lib/dpkg/lock-frontend\n", 100, nil
				}
			}
			return "", "", 0, nil
		}}
		dir := t.TempDir()
		deb := filepath.Join(dir, "bar_1.0_amd64.deb")
		if err := os.WriteFile(deb, []byte("fake deb"), 0o644); err != nil {
			t.Fatal(err)
		}
		e := &Engine{
			PM:       &apt{run: run, root: t.TempDir()},
			StateDir: dir,
			LockWait: time.Minute,
			Now:      func() time.Time { return now },
			Sleep: func(ctx context.Context, d time.Duration) error {
				now = now.Add(d)
				return nil
			},
		}
		before := []Pkg{{Name: "nginx", Arch: "amd64", Version: "1.0"}}
		tx := &Tx{ID: "tx-restore-iu", State: StateRollingBack}
		err := e.retryWrite(e.writerContext(context.Background(), tx, before), func(ctx context.Context) error {
			return e.PM.Restore(ctx, []string{deb}, nil)
		})
		if err == nil {
			t.Fatalf("retryWrite returned nil after Restore left bar iU")
		}
		if attempts != 1 {
			t.Errorf("Restore attempts = %d, want 1 (must stop when healthy DB becomes iU)", attempts)
		}
	})
}
