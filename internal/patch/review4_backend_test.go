package patch_test

// Regression tests for the fourth cross review of M3a (backends and effective
// repository resolution), named after the finding numbers (72-74; 69-71 are in
// review4_engine_test.go). A fake Runner imitates the tools from their
// documented output; nothing runs apt, dpkg, rpm, dnf, yum or systemctl, and
// nothing uses the network.
//
// Expectations come from review-input/m3-patch.md ("Rules added after the
// second review" and "Rules added after the first review" override older text),
// from review-input/m3a-review4-findings.md, and from tool documentation:
//   - sources.list(5): APT mirror transport methods (mirror://, mirror+http://,
//     mirror+https://, mirror+ftp://) fetch a mirror list and connect directly
//     to mirrors listed in it.
//   - yum.conf(5): reposdir controls where .repo files are read; repositories
//     may also be defined in /etc/yum.conf; YUM0-YUM9 are expanded as $YUM0-$YUM9.
//   - DNF4 config-manager --dump / DNF5 --dump-repo-config: report the tool's
//     effective repositories including dnf.conf, reposdir, and repos.override.d.

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/repo"
)

// ------------------------------------------------- 72: APT mirror:// schemes

// Finding 72: in internal-only mode, apt.allowed only checked repo.Classify on
// the URI host, which ignores the scheme. Built-in APT mirror methods
// (mirror://, mirror+http://, mirror+https://, mirror+ftp://) pointing at an
// internal host were treated as internal and allowed, letting APT connect to
// external mirrors listed inside mirrors.txt (Acquire::http::AllowRedirect=false
// does not block mirror lists).
//
// Rule: "In internal-only mode, repositories using mirrorlist/metalink ... are
// not allowed." Expected (finding): InternalOnly rejects mirror and mirror+*
// schemes.
func TestReview4_72_AptInternalOnlyRejectsMirrorSchemes(t *testing.T) {
	schemes := []string{"mirror", "mirror+http", "mirror+https", "mirror+ftp"}
	targets := []patch.Pkg{pkg("libssl3", "amd64", verFix)}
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
		{"Available", func(pm patch.PackageManager, s patch.Sources) error {
			l, ok := pm.(patch.Lister)
			if !ok {
				return nil
			}
			_, err := l.Available(context.Background(), s, []string{"libssl3"})
			return err
		}},
	}

	for _, scheme := range schemes {
		uri := scheme + "://mirrors.corp/debian/mirrors.txt"
		mirrorRepo := repo.Repo{
			Kind: "apt", URL: uri, Suite: "bookworm", Components: []string{"main"},
			Enabled: true, Location: "internal", File: "etc/apt/sources.list",
		}
		for _, src := range []struct {
			name string
			s    patch.Sources
		}{
			{"internal-only/all", patch.Sources{InternalOnly: true}},
			{"internal-only/named", patch.Sources{InternalOnly: true, Repos: []repo.Repo{mirrorRepo}}},
		} {
			for _, op := range ops {
				t.Run(scheme+"/"+src.name+"/"+op.name, func(t *testing.T) {
					root := t.TempDir()
					writeTree(t, root, map[string]string{
						"etc/apt/sources.list": "deb " + uri + " bookworm main\n",
					})
					run := &reviewRunner{}
					err := op.do(patch.NewAptAt(run, root), src.s)
					if err == nil {
						t.Errorf("%s allowed %s in internal-only mode", op.name, uri)
					}
					for _, c := range run.callsOf("apt-get", "apt-cache") {
						if strings.Contains(c.AptSources, "mirrors.corp") || !c.AptLimited {
							t.Errorf("%s ran %s with mirror source (limited %v):\n%s", op.name, c.Name, c.AptLimited, c.AptSources)
						}
					}
				})
			}
		}
	}

	t.Run("deb822 mirror+https rejected and normal internal kept", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{
			"etc/apt/sources.list.d/corp.list": "deb http://mirror.corp/debian bookworm main\n",
			"etc/apt/sources.list.d/mirror.sources": "Types: deb\n" +
				"URIs: mirror+https://mirrors.corp/debian/mirrors.txt\n" +
				"Suites: bookworm\nComponents: main\n",
		})
		for _, op := range ops[:3] { // Refresh, Plan, Install
			t.Run(op.name, func(t *testing.T) {
				run := &reviewRunner{}
				if err := op.do(patch.NewAptAt(run, root), patch.Sources{InternalOnly: true}); err != nil {
					t.Fatalf("%s failed although a valid internal http repo exists: %v", op.name, err)
				}
				calls := run.callsOf("apt-get", "apt-cache")
				if len(calls) == 0 {
					t.Fatalf("%s ran no apt command", op.name)
				}
				for _, c := range calls {
					if !c.AptLimited {
						t.Errorf("%s ran without isolated source files", op.name)
					}
					if !strings.Contains(c.AptSources, "http://mirror.corp/debian") {
						t.Errorf("%s omitted the valid internal repo:\n%s", op.name, c.AptSources)
					}
					if strings.Contains(c.AptSources, "mirrors.corp") || strings.Contains(c.AptSources, "mirror+") {
						t.Errorf("%s included mirror+https source in internal-only mode:\n%s", op.name, c.AptSources)
					}
				}
			})
		}
	})
}

// ------------------------------------------------- 73: yum effective config & YUM0-YUM9

type r4RepoDef struct {
	id, name, baseurl, mirrorlist, gpgkey, file string
	enabled                                     bool
}

func r4DumpSection(r r4RepoDef, five bool) string {
	var b strings.Builder
	if five {
		fmt.Fprintf(&b, "======== %q repository configuration: ========\n", r.id)
	} else {
		fmt.Fprintf(&b, "[%s]\n", r.id)
	}
	if r.baseurl != "" {
		fmt.Fprintf(&b, "baseurl = %s\n", r.baseurl)
	}
	if r.mirrorlist != "" {
		fmt.Fprintf(&b, "mirrorlist = %s\n", r.mirrorlist)
	}
	if r.enabled {
		b.WriteString("enabled = 1\n")
	} else {
		b.WriteString("enabled = 0\n")
	}
	b.WriteString("gpgcheck = 1\n")
	if r.gpgkey != "" {
		fmt.Fprintf(&b, "gpgkey = %s\n", r.gpgkey)
	}
	b.WriteString("\n")
	return b.String()
}

func r4RepoInfoSection(r r4RepoDef, five bool) string {
	status := "disabled"
	if r.enabled {
		status = "enabled"
	}
	var b strings.Builder
	if five {
		fmt.Fprintf(&b, "Repo ID              : %s\nName                 : %s\nStatus               : %s\n", r.id, r.name, status)
		fmt.Fprintf(&b, "Base URL             : %s\nMirrorlist           : %s\nMetalink             : \n", r.baseurl, r.mirrorlist)
		fmt.Fprintf(&b, "GPG Keys             : %s\nConfig file          : %s\n\n", r.gpgkey, r.file)
		return b.String()
	}
	fmt.Fprintf(&b, "Repo-id            : %s\nRepo-name          : %s\nRepo-status        : %s\n", r.id, r.name, status)
	if r.baseurl != "" {
		fmt.Fprintf(&b, "Repo-baseurl       : %s\n", r.baseurl)
	}
	if r.mirrorlist != "" {
		fmt.Fprintf(&b, "Repo-mirrors       : %s\n", r.mirrorlist)
	}
	fmt.Fprintf(&b, "Repo-filename      : %s\n\n", r.file)
	return b.String()
}

func r4DumpPatterns(args []string) []string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--dump-repo-config="); ok {
			return strings.Split(v, ",")
		}
		if a == "--dump-repo-config" && i+1 < len(args) {
			return strings.Split(args[i+1], ",")
		}
	}
	var out []string
	skip := false
	for _, a := range args {
		if skip {
			skip = false
			continue
		}
		if a == "--setopt" || a == "--setvar" || a == "-c" || a == "--config" {
			skip = true
			continue
		}
		if a == "config-manager" || a == "--dump" || strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func r4MatchesAny(id string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if ok, _ := path.Match(p, id); ok {
			return true
		}
	}
	return false
}

// r4YumVars collects YUM0-YUM9 variables visible to a command (inherited from
// process env when inherit is true, overridden by explicit c.Env).
func r4YumVars(c r3Call, inherit bool) map[string]string {
	vars := map[string]string{}
	add := func(kv string) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			if len(k) == 4 && strings.HasPrefix(k, "YUM") && k[3] >= '0' && k[3] <= '9' {
				vars[k] = v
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
	return vars
}

func expectR3RepoNotUsed(t *testing.T, run *r3Runner, id string) {
	t.Helper()
	for _, c := range run.callsOf("dnf", "dnf5", "yum", "yumdownloader", "repoquery") {
		if c.Name != "yumdownloader" && c.Name != "repoquery" && !usesRepos(c) {
			continue
		}
		limited, enabled := dnfRepoArgs(c.Args)
		if slices.Contains(enabled, id) {
			t.Errorf("%s %q enables repository %s", c.Name, c.Args, id)
		}
		if !limited {
			t.Errorf("%s %q does not limit repositories in internal-only mode", c.Name, c.Args)
		}
	}
}

// Finding 73:
//  1. repoOpts skipped effectiveIDs whenever d.yum was true, so yum trusted
//     /etc/yum.repos.d/*.repo blindly even when /etc/yum.conf pointed reposdir
//     elsewhere with an external gpgkey, mirrorlist, or enabled=0.
//  2. dnfVariable only checked DNF_VAR_* and DNF0-DNF9, missing YUM0-YUM9
//     which yum.conf(5) expands in repository URLs and gpgkey.
//
// Expected (finding): yum validates effective repository configuration (and
// refuses in internal-only mode if effective config including gpgkey cannot be
// proven, like DNF4), and YUM0-YUM9 are rejected/filtered consistently with
// DNF_VAR_* and DNF0-DNF9.
func TestReview4_73_YumValidatesEffectiveReposAndBlocksYumVars(t *testing.T) {
	defaultCorp := "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"

	t.Run("effective config via custom reposdir", func(t *testing.T) {
		variants := []struct {
			name string
			file string
			def  r4RepoDef
		}{
			{
				name: "external gpgkey",
				file: "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=https://external.example.com/key\n",
				def: r4RepoDef{
					id: "corp", name: "Corp BaseOS", baseurl: corpBaseURL,
					gpgkey: "https://external.example.com/key", file: "/etc/custom.repos.d/corp.repo", enabled: true,
				},
			},
			{
				name: "mirrorlist",
				file: "[corp]\nname=Corp BaseOS\nmirrorlist=http://mirror.corp/mirrorlist\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
				def: r4RepoDef{
					id: "corp", name: "Corp BaseOS", mirrorlist: "http://mirror.corp/mirrorlist",
					gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp", file: "/etc/custom.repos.d/corp.repo", enabled: true,
				},
			},
			{
				name: "disabled",
				file: "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=0\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
				def: r4RepoDef{
					id: "corp", name: "Corp BaseOS", baseurl: corpBaseURL,
					gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp", file: "/etc/custom.repos.d/corp.repo", enabled: false,
				},
			},
		}

		for _, v := range variants {
			for _, op := range repoOps() {
				t.Run(v.name+"/"+op.name, func(t *testing.T) {
					root := t.TempDir()
					writeTree(t, root, map[string]string{
						"etc/yum.repos.d/corp.repo":    defaultCorp,
						"etc/yum.conf":                 "[main]\ngpgcheck=1\nreposdir=/etc/custom.repos.d\n",
						"etc/custom.repos.d/corp.repo": v.file,
					})
					run := &r3Runner{handle: func(c r3Call) r2Out {
						if c.Name != "yum" && c.Name != "dnf" {
							return r2Out{}
						}
						has := func(w string) bool { return slices.Contains(c.Args, w) }
						switch {
						case len(c.Args) > 0 && c.Args[0] == "--version":
							return r2Out{stdout: "4.14.0\n"}
						case has("config-manager") && has("--dump"):
							if r4MatchesAny("corp", r4DumpPatterns(c.Args)) {
								return r2Out{stdout: r4DumpSection(v.def, false)}
							}
							return r2Out{}
						case has("repolist") && has("-v"):
							d := v.def
							if has("--disablerepo=*") {
								d.enabled = false
							}
							return r2Out{stdout: r4RepoInfoSection(d, false)}
						case has("repolist"):
							st := "disabled"
							if v.def.enabled {
								st = "enabled"
							}
							return r2Out{stdout: "repo id   repo name   status\ncorp      Corp BaseOS " + st + "\n"}
						}
						return r2Out{}
					}}
					if err := op.do(patch.NewDnfAt(run, true, root), corpYumSource(corpBaseURL)); err != nil {
						t.Logf("%s refused: %v", op.name, err)
					}
					expectR3RepoNotUsed(t, run, "corp")
				})
			}
		}
	})

	t.Run("yum without config-manager refuses internal-only", func(t *testing.T) {
		for _, op := range repoOps() {
			t.Run(op.name, func(t *testing.T) {
				root := t.TempDir()
				writeTree(t, root, map[string]string{
					"etc/yum.repos.d/corp.repo":    defaultCorp,
					"etc/yum.conf":                 "[main]\ngpgcheck=1\nreposdir=/etc/custom.repos.d\n",
					"etc/custom.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=https://external.example.com/key\n",
				})
				run := &r3Runner{handle: func(c r3Call) r2Out {
					if c.Name != "yum" && c.Name != "dnf" {
						return r2Out{}
					}
					has := func(w string) bool { return slices.Contains(c.Args, w) }
					switch {
					case len(c.Args) > 0 && c.Args[0] == "--version":
						return r2Out{stdout: "3.4.3\n"}
					case has("config-manager"):
						return r2Out{stderr: "No such command: config-manager. Please use /usr/bin/yum --help\n", code: 1}
					case has("repolist") && has("-v"):
						st := "enabled"
						if has("--disablerepo=*") {
							st = "disabled"
						}
						return r2Out{stdout: "Repo-id            : corp\nRepo-name          : Corp BaseOS\nRepo-status        : " + st + "\n" +
							"Repo-baseurl       : " + corpBaseURL + "\nRepo-filename      : /etc/custom.repos.d/corp.repo\n\n"}
					case has("repolist"):
						return r2Out{stdout: "repo id   repo name   status\ncorp      Corp BaseOS enabled\n"}
					}
					return r2Out{}
				}}
				if err := op.do(patch.NewDnfAt(run, true, root), corpYumSource(corpBaseURL)); err != nil {
					t.Logf("%s refused: %v", op.name, err)
				}
				expectR3RepoNotUsed(t, run, "corp")
			})
		}
	})

	t.Run("YUM0-YUM9 environment variables", func(t *testing.T) {
		for _, tc := range []struct {
			envName string
			host    string
		}{
			{"YUM0", "keys.corp"},
			{"YUM9", "external.example.com"},
		} {
			t.Run(tc.envName, func(t *testing.T) {
				t.Setenv(tc.envName, tc.host)
				root := t.TempDir()
				writeTree(t, root, map[string]string{
					"etc/yum.repos.d/corp.repo": defaultCorp,
					"etc/yum.conf":              "[main]\ngpgcheck=1\nreposdir=/etc/custom.repos.d\n",
					"etc/custom.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\n" +
						"gpgkey=https://$" + tc.envName + "/RPM-GPG-KEY-corp\n",
				})
				handle := func(c r3Call) r2Out {
					if c.Name != "yum" && c.Name != "dnf" {
						return r2Out{}
					}
					has := func(w string) bool { return slices.Contains(c.Args, w) }
					switch {
					case len(c.Args) > 0 && c.Args[0] == "--version":
						return r2Out{stdout: "4.14.0\n"}
					case has("config-manager") && has("--dump"):
						host := "$" + tc.envName
						if v, ok := r4YumVars(c, !isWrite(c))[tc.envName]; ok {
							host = v
						}
						return r2Out{stdout: "[corp]\nbaseurl = " + corpBaseURL + "\nenabled = 1\ngpgcheck = 1\ngpgkey = https://" + host + "/RPM-GPG-KEY-corp\n\n"}
					}
					return r2Out{}
				}

				if _, err := patch.EffectiveRepositories(context.Background(), patch.NewDnfAt(&r3Runner{handle: handle}, true, root), nil); err == nil {
					t.Errorf("EffectiveRepositories allowed %s in caller environment", tc.envName)
				}

				run := &r3Runner{handle: handle}
				err := patch.NewDnfAt(run, true, root).Install(context.Background(), patch.Sources{InternalOnly: true}, []patch.Pkg{pkg("curl", "x86_64", curlNew)})
				var checks, writes []r3Call
				for _, c := range run.callsOf("yum", "dnf") {
					switch {
					case isWrite(c):
						writes = append(writes, c)
					case slices.Contains(c.Args, "config-manager") && slices.Contains(c.Args, "--dump"):
						checks = append(checks, c)
					}
				}
				if len(writes) == 0 {
					t.Logf("Install refused with %s set: %v", tc.envName, err)
					return
				}
				if tc.host == "external.example.com" {
					t.Errorf("Install ran %q with %s=%s (external host)", writes[0].Args, tc.envName, tc.host)
					return
				}
				if len(checks) == 0 {
					t.Fatalf("Install ran %q without inspecting effective repository configuration", writes[0].Args)
				}
				for _, w := range writes {
					got, ok := r4YumVars(w, false)[tc.envName]
					for _, c := range checks {
						want, wok := r4YumVars(c, true)[tc.envName]
						if got != want || ok != wok {
							t.Errorf("repository checked with %s=%q (set %v), but %s %q runs with %s=%q (set %v); env %q",
								tc.envName, want, wok, w.Name, w.Args, tc.envName, got, ok, w.Env)
						}
					}
				}
			})
		}
	})
}

// ------------------------------------------------- 74: EffectiveRepositories & default internal-only

// Finding 74: EffectiveRepositories returned the raw repos untouched on DNF4
// (!five) and, on DNF5, only updated enabled flags of /etc/yum.repos.d/*.repo
// sections without reflecting baseurl overrides or repositories defined in
// /etc/dnf/dnf.conf or a custom reposdir. SourcesForFix therefore saw no
// active internal repository and defaulted InternalOnly to false, choosing
// external repositories by default.
//
// Rule: "--internal-only (default when the host has any internal repository)
// uses only internal repositories"; "Repository trust: read the effective
// configuration the tool uses". Expected (finding): both DNF4 and DNF5 decide
// internal repository presence and default InternalOnly from the effective
// repository list (including dnf.conf, reposdir, repos.override.d enabled and
// effective baseurl).
func TestReview4_74_EffectiveRepositoriesDefaultsToInternalOnly(t *testing.T) {
	const publicBaseURL = "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/"
	publicRepoFile := "[public]\nname=Rocky Linux 9 - BaseOS\nbaseurl=" + publicBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n"

	cases := []struct {
		name      string
		five      bool
		version   string
		files     map[string]string
		effective []r4RepoDef
		reposdir  string
	}{
		{
			name:    "dnf4 custom reposdir enables internal corp",
			five:    false,
			version: "4.14.0\n",
			files: map[string]string{
				"etc/yum.repos.d/public.repo":  publicRepoFile,
				"etc/yum.repos.d/corp.repo":    "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=0\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
				"etc/dnf/dnf.conf":             "[main]\ngpgcheck=1\nreposdir=/etc/yum.repos.d,/etc/custom.repos.d\n",
				"etc/custom.repos.d/corp.repo": "[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
			},
			effective: []r4RepoDef{
				{id: "public", name: "Rocky Linux 9 - BaseOS", baseurl: publicBaseURL, gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9", file: "/etc/yum.repos.d/public.repo", enabled: true},
				{id: "corp", name: "Corp BaseOS", baseurl: corpBaseURL, gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp", file: "/etc/custom.repos.d/corp.repo", enabled: true},
			},
			reposdir: "/etc/yum.repos.d, /etc/custom.repos.d",
		},
		{
			name:    "dnf5 repo defined in dnf.conf",
			five:    true,
			version: dnf5Version,
			files: map[string]string{
				"etc/yum.repos.d/public.repo": publicRepoFile,
				"etc/dnf/dnf.conf": "[main]\ngpgcheck=1\n\n" +
					"[corp]\nname=Corp BaseOS\nbaseurl=" + corpBaseURL + "\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n",
			},
			effective: []r4RepoDef{
				{id: "public", name: "Rocky Linux 9 - BaseOS", baseurl: publicBaseURL, gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9", file: "/etc/yum.repos.d/public.repo", enabled: true},
				{id: "corp", name: "Corp BaseOS", baseurl: corpBaseURL, gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp", file: "/etc/dnf/dnf.conf", enabled: true},
			},
			reposdir: "/etc/yum.repos.d",
		},
		{
			name:    "dnf5 repos.override.d overrides baseurl to internal mirror",
			five:    true,
			version: dnf5Version,
			files: map[string]string{
				"etc/yum.repos.d/public.repo":               publicRepoFile,
				"etc/dnf/repos.override.d/50-internal.repo": "[public]\nbaseurl=" + corpBaseURL + "\n",
			},
			effective: []r4RepoDef{
				{id: "public", name: "Rocky Linux 9 - BaseOS", baseurl: corpBaseURL, gpgkey: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9", file: "/etc/yum.repos.d/public.repo", enabled: true},
			},
			reposdir: "/etc/yum.repos.d",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tc.files)
			run := &r3Runner{handle: func(c r3Call) r2Out {
				if c.Name != "dnf" && c.Name != "dnf5" {
					return r2Out{}
				}
				has := func(w string) bool { return slices.Contains(c.Args, w) }
				switch {
				case len(c.Args) > 0 && c.Args[0] == "--version":
					return r2Out{stdout: tc.version}
				case has("--dump-main-config"):
					return r2Out{stdout: "cachedir = /var/cache/libdnf5\npersistdir = /var/lib/dnf\nlogdir = /var/log\nreposdir = " + tc.reposdir + "\n"}
				case slices.ContainsFunc(c.Args, func(a string) bool { return strings.HasPrefix(a, "--dump-repo-config") }) ||
					(has("config-manager") && has("--dump")):
					pats := r4DumpPatterns(c.Args)
					var b strings.Builder
					if !tc.five && len(pats) == 0 {
						b.WriteString("[main]\ngpgcheck = 1\nreposdir = " + tc.reposdir + "\n\n")
					}
					for _, r := range tc.effective {
						if r4MatchesAny(r.id, pats) {
							b.WriteString(r4DumpSection(r, tc.five))
						}
					}
					return r2Out{stdout: b.String()}
				case (has("repo") && (has("info") || has("list"))) || (has("repolist") && has("-v")):
					var b strings.Builder
					for _, r := range tc.effective {
						d := r
						if has("--disablerepo=*") {
							d.enabled = false
						}
						b.WriteString(r4RepoInfoSection(d, tc.five))
					}
					return r2Out{stdout: b.String()}
				case has("repolist"):
					var b strings.Builder
					b.WriteString("repo id   repo name   status\n")
					for _, r := range tc.effective {
						st := "disabled"
						if r.enabled {
							st = "enabled"
						}
						fmt.Fprintf(&b, "%s   %s   %s\n", r.id, r.name, st)
					}
					return r2Out{stdout: b.String()}
				}
				return r2Out{}
			}}

			parsed, err := repo.ParseYum(root, nil)
			if err != nil {
				t.Fatalf("ParseYum: %v", err)
			}
			pm := patch.NewDnfAt(run, false, root)
			effective, src, err := patch.SourcesForFix(context.Background(), pm, parsed, nil, false, false)
			if err != nil {
				t.Fatalf("SourcesForFix: %v", err)
			}
			if !src.InternalOnly {
				t.Errorf("SourcesForFix InternalOnly = false, want true (effective repos: %+v)", effective)
			}
			var gotURLs []string
			for _, r := range src.Repos {
				gotURLs = append(gotURLs, r.URL)
				if r.Location != "internal" || strings.Contains(r.URL, "dl.rockylinux.org") {
					t.Errorf("SourcesForFix selected external repo %+v when an internal repo is effectively active", r)
				}
			}
			slices.Sort(gotURLs)
			if !slices.Contains(gotURLs, corpBaseURL) {
				t.Errorf("SourcesForFix repos = %q, want internal %q", gotURLs, corpBaseURL)
			}
		})
	}
}
