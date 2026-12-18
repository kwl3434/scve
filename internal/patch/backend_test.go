package patch_test

// Backend tests with a fake Runner and recorded output from testdata/.
//
// Only formats fixed by the spec itself are pinned here: the dpkg-query format
// string of "Backend facts" item 4 and its rule "only ii/hi rows count". The
// facts task could not confirm any backend output with an exact quote (no
// network), so apt-get -s Inst/Remv lines, rpm --qf output, needrestart,
// needs-restarting and systemctl are deliberately not pinned yet. Add them once
// those formats are checked against the tools' documentation or a real host.

import (
	"bytes"
	"context"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
)

type runCall struct {
	Name string
	Args []string
	Env  []string
	Dir  string
}

type fakeRunner struct {
	mu     sync.Mutex
	stdout map[string][]byte // command base name -> recorded stdout
	calls  []runCall
}

func (r *fakeRunner) Run(ctx context.Context, name string, args, env []string, dir string) ([]byte, []byte, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, runCall{Name: name, Args: slices.Clone(args), Env: slices.Clone(env), Dir: dir})
	if out, ok := r.stdout[path.Base(name)]; ok {
		return out, nil, 0, nil
	}
	return nil, nil, 0, nil
}

func TestBackendNames(t *testing.T) {
	run := &fakeRunner{}
	if got := patch.NewApt(run).Name(); got != "apt" {
		t.Errorf("NewApt Name = %q", got)
	}
	if got := patch.NewDnf(run, false).Name(); got != "dnf" {
		t.Errorf("NewDnf(yum=false) Name = %q", got)
	}
	if got := patch.NewDnf(run, true).Name(); got != "yum" {
		t.Errorf("NewDnf(yum=true) Name = %q", got)
	}
	if patch.NewSystemd(run) == nil {
		t.Error("NewSystemd returned nil")
	}
}

// dpkgFormat extracts the -f / --showformat value from a dpkg-query argv.
func dpkgFormat(args []string) (string, bool) {
	for i, a := range args {
		switch {
		case strings.HasPrefix(a, "--showformat="):
			return strings.TrimPrefix(a, "--showformat="), true
		case strings.HasPrefix(a, "-f="):
			return strings.TrimPrefix(a, "-f="), true
		case (a == "-f" || a == "--showformat") && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "-f") && len(a) > 2:
			return a[2:], true
		}
	}
	return "", false
}

// withTrailingSpace adds the space dpkg-query prints as the third
// Status-Abbrev character when there is no error flag, to every row.
func withTrailingSpace(data []byte) []byte {
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, l := range lines {
		if strings.HasSuffix(l, "ii") || strings.HasSuffix(l, "hi") || strings.HasSuffix(l, "rc") || strings.HasSuffix(l, "iU") || strings.HasSuffix(l, "un") {
			lines[i] = l + " "
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestAptInstalledParsesDpkgQuery(t *testing.T) {
	data, err := os.ReadFile("testdata/dpkg-query-installed.txt")
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	if !bytes.Contains(data, []byte("\t")) {
		t.Fatal("testdata lost its tab separators")
	}
	for name, input := range map[string][]byte{"two-letter status": data, "status with trailing space": withTrailingSpace(data)} {
		t.Run(name, func(t *testing.T) {
			run := &fakeRunner{stdout: map[string][]byte{"dpkg-query": input}}
			got, err := patch.NewApt(run).Installed(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			// Only ii and hi rows; the version is kept whole (epoch included).
			want := map[string]string{
				"libssl3": "3.0.2-0ubuntu1.10",
				"openssl": "3.0.2-0ubuntu1.10",
				"nginx":   "1.18.0-6ubuntu14.4",
				"libc6":   "2.35-0ubuntu3.8",
				"zlib1g":  "1:1.2.11.dfsg-2ubuntu9.2",
			}
			wantArch := map[string]string{"libssl3": "amd64", "libc6": "i386", "zlib1g": "amd64"}
			seen := map[string]string{}
			for _, p := range got {
				// ${binary:Package} may carry ":arch"; accept it either in Name or split into Arch.
				name, arch, _ := strings.Cut(p.Name, ":")
				if arch == "" {
					arch = p.Arch
				}
				if a, ok := wantArch[name]; ok && arch != a {
					t.Errorf("%s: arch %q, want %q", name, arch, a)
				}
				seen[name] = p.Version
			}
			if len(got) != len(want) {
				t.Errorf("parsed %d packages %v, want %d", len(got), got, len(want))
			}
			for n, v := range want {
				if seen[n] != v {
					t.Errorf("%s: version %q, want %q", n, seen[n], v)
				}
			}
			for _, n := range []string{"linux-image-5.15.0-91-generic", "halfconf", "ghost"} {
				if _, ok := seen[n]; ok {
					t.Errorf("%s is not ii/hi but was reported installed", n)
				}
			}

			// The command: dpkg-query -W with the spec's format, as an argument list.
			var q *runCall
			for i, c := range run.calls {
				switch path.Base(c.Name) {
				case "sh", "bash", "dash", "zsh":
					t.Errorf("command run through a shell: %s %q", c.Name, c.Args)
				case "dpkg-query":
					q = &run.calls[i]
				}
			}
			if q == nil {
				t.Fatalf("dpkg-query was not run; calls %+v", run.calls)
			}
			if !slices.Contains(q.Args, "-W") && !slices.Contains(q.Args, "--show") {
				t.Errorf("dpkg-query args %q lack -W", q.Args)
			}
			f, ok := dpkgFormat(q.Args)
			if !ok {
				t.Fatalf("dpkg-query args %q have no -f format", q.Args)
			}
			// dpkg-query expands \t and \n itself; real tab/newline characters are equivalent.
			f = strings.NewReplacer("\t", `\t`, "\n", `\n`).Replace(f)
			if want := `${binary:Package}\t${Version}\t${db:Status-Abbrev}\n`; f != want {
				t.Errorf("dpkg-query format %q, want %q", f, want)
			}
		})
	}
}
