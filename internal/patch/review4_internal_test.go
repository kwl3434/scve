package patch

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/repo"
)

func TestReview4_71_OldFileRejectsMissingDigestWhenDigestsPresent(t *testing.T) {
	dir := t.TempDir()
	fA := filepath.Join(dir, "pkgA_1.0-1_amd64.deb")
	fB := filepath.Join(dir, "pkgB_1.0-1_amd64.deb")
	if err := os.WriteFile(fA, []byte("archive A\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fB, []byte("archive B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sumA, err := digest(fA)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	tx := &Tx{
		OldFiles: []string{fA, fB},
		Digests:  map[string]string{fA: sumA},
	}
	if got := e.oldFile(context.Background(), tx, Change{Name: "pkgA", Arch: "amd64", From: "1.0-1"}); got != fA {
		t.Fatalf("oldFile(pkgA) = %q, want %q", got, fA)
	}
	if got := e.oldFile(context.Background(), tx, Change{Name: "pkgB", Arch: "amd64", From: "1.0-1"}); got != "" {
		t.Fatalf("oldFile(pkgB) without digest = %q, want empty", got)
	}
}

func TestReview4_72_AptMirrorMethodSchemes(t *testing.T) {
	for _, tc := range []struct {
		uri  string
		want bool
	}{
		{"mirror://mirrors.corp/debian/mirrors.txt", true},
		{"mirror+http://mirrors.corp/debian/mirrors.txt", true},
		{"mirror+https://mirrors.corp/debian/mirrors.txt", true},
		{"mirror+ftp://mirrors.corp/debian/mirrors.txt", true},
		{"mirror+file:/etc/apt/mirrors.txt", true},
		{"MIRROR+HTTPS://mirrors.corp/debian/mirrors.txt", true},
		{"http://mirror.corp/debian", false},
		{"https://mirror.corp/debian", false},
		{"https://mirror-host.corp/debian", false},
	} {
		if got := aptMirrorMethod(tc.uri); got != tc.want {
			t.Errorf("aptMirrorMethod(%q) = %v, want %v", tc.uri, got, tc.want)
		}
	}
}

func TestReview4_73_ExecDNFStripsYumVariables(t *testing.T) {
	for _, tc := range []struct {
		entry string
		want  bool
	}{
		{"YUM0=external.example.com", true},
		{"YUM9=external.example.com", true},
		{"DNF0=external.example.com", true},
		{"DNF9=external.example.com", true},
		{"DNF_VAR_KEYHOST=external.example.com", true},
		{"YUM10=ignored", false},
		{"YUM=ignored", false},
		{"YUM_OTHER=ignored", false},
		{"https_proxy=http://proxy.corp:8080", false},
		{"LC_ALL=C", false},
	} {
		if got := dnfVariable(tc.entry); got != tc.want {
			t.Errorf("dnfVariable(%q) = %v, want %v", tc.entry, got, tc.want)
		}
	}

	env := []string{
		"PATH=/usr/bin",
		"LC_ALL=C",
		"https_proxy=http://proxy.corp:8080",
		"YUM0=external.example.com",
		"YUM5=other.example.com",
		"YUM9=last.example.com",
		"DNF0=dnf.example.com",
		"DNF_VAR_KEYHOST=keys.example.com",
	}
	for _, tool := range []string{"yum", "dnf"} {
		t.Run(tool, func(t *testing.T) {
			var gotPath string
			var gotArgs, gotEnv []string
			err := execDNF([]string{tool, "install", "-y", "curl-0:7.76.1-29.el9.x86_64"}, env, func(p string, a, e []string) error {
				gotPath, gotArgs, gotEnv = p, a, e
				return nil
			})
			if err != nil {
				t.Fatalf("execDNF(%s): %v", tool, err)
			}
			if gotPath != "/usr/bin/"+tool {
				t.Errorf("exec path = %q, want /usr/bin/%s", gotPath, tool)
			}
			if len(gotArgs) < 3 || gotArgs[0] != tool {
				t.Errorf("exec args = %q", gotArgs)
			}
			for _, kv := range gotEnv {
				if dnfVariable(kv) {
					t.Errorf("execDNF(%s) leaked variable %q", tool, kv)
				}
			}
			for _, keep := range []string{"LC_ALL=C", "https_proxy=http://proxy.corp:8080"} {
				if !slices.Contains(gotEnv, keep) {
					t.Errorf("execDNF(%s) dropped %q from env %q", tool, keep, gotEnv)
				}
			}
		})
	}

	args := writerArgs(writerInfo{unit: "scve-tx-1-installing.service", executable: "/usr/bin/scve"}, "/tmp/pkg.log", "yum", []string{"install", "-y", "curl"}, rpmEnv, "")
	if !slices.Contains(args, DNFWriterCommand) {
		t.Errorf("writerArgs for yum did not wrap through %s: %q", DNFWriterCommand, args)
	}
}

func TestReview4_74_EffectiveRepositoriesDnf4MainAndYumFallback(t *testing.T) {
	t.Run("dnf4 repo defined in dnf.conf with main section in dump", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc", "yum.repos.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		pub := "[public]\nname=Public\nbaseurl=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\nenabled=1\n"
		if err := os.WriteFile(filepath.Join(root, "etc", "yum.repos.d", "public.repo"), []byte(pub), 0o644); err != nil {
			t.Fatal(err)
		}
		dump := "[main]\ngpgcheck = 1\n\n" +
			"[public]\nbaseurl = https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\nenabled = 1\n\n" +
			"[corp]\nbaseurl = http://mirror.corp/rocky/9/BaseOS/x86_64/os/\nenabled = 1\ngpgkey = file:///etc/pki/rpm-gpg/RPM-GPG-KEY-corp\n"
		run := &stubRunner{out: map[string][]byte{
			"dnf --version":      []byte("4.14.0\n"),
			"dnf config-manager": []byte(dump),
		}}
		parsed, err := repo.ParseYum(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, src, err := SourcesForFix(context.Background(), NewDnfAt(run, false, root), parsed, nil, false, false)
		if err != nil {
			t.Fatalf("SourcesForFix: %v", err)
		}
		if !src.InternalOnly {
			t.Fatalf("InternalOnly = false, want true")
		}
		if len(src.Repos) != 1 || src.Repos[0].URL != "http://mirror.corp/rocky/9/BaseOS/x86_64/os/" {
			t.Fatalf("src.Repos = %+v, want only internal corp repo", src.Repos)
		}
	})

	t.Run("yum without config-manager falls back to repolist for EffectiveRepositories", func(t *testing.T) {
		root := t.TempDir()
		run := testRun(func(ctx context.Context, name string, args []string) ([]byte, []byte, int, error) {
			switch {
			case slices.Contains(args, "config-manager"):
				return nil, []byte("No such command: config-manager. Please use /usr/bin/yum --help\n"), 1, nil
			case slices.Contains(args, "repolist") && slices.Contains(args, "-v"):
				return []byte("Repo-id            : corp/7/x86_64\nRepo-name          : Corp\nRepo-status        : disabled\nRepo-baseurl       : http://mirror.corp/el7/os/\n\n"), nil, 0, nil
			case slices.Contains(args, "repolist"):
				return []byte("repo id             repo name    status\ncorp/7/x86_64       Corp         enabled: 123\n"), nil, 0, nil
			}
			return nil, nil, 0, nil
		})
		_, src, err := SourcesForFix(context.Background(), NewDnfAt(run, true, root), nil, nil, false, false)
		if err != nil {
			t.Fatalf("SourcesForFix: %v", err)
		}
		if !src.InternalOnly {
			t.Fatalf("InternalOnly = false, want true")
		}
		if len(src.Repos) != 1 || !strings.Contains(src.Repos[0].URL, "mirror.corp") {
			t.Fatalf("src.Repos = %+v, want internal corp repo", src.Repos)
		}
	})
}
