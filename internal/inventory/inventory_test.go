package inventory_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
)

// hostsDir is the shared fixture hosts directory at the module root.
var hostsDir = filepath.Join("..", "..", "testdata", "hosts")

func findPkg(t *testing.T, pkgs []inventory.Package, name string) inventory.Package {
	t.Helper()
	var found []inventory.Package
	for _, p := range pkgs {
		if p.Name == name {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("package %q: found %d entries, want exactly 1 (all: %v)", name, len(found), names(pkgs))
	}
	return found[0]
}

func names(pkgs []inventory.Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

func wantPkg(t *testing.T, got, want inventory.Package) {
	t.Helper()
	if got != want {
		t.Errorf("package %q:\n got  %+v\n want %+v", want.Name, got, want)
	}
}

func TestParseOSReleaseQuotesAndComments(t *testing.T) {
	in := `# comment line
NAME="Rocky Linux"
VERSION="9.4 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"

VERSION_ID="9.4"
PRETTY_NAME='Rocky Linux 9.4 (Blue Onyx)'
`
	o, err := inventory.ParseOSRelease(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := inventory.OS{ID: "rocky", IDLike: "rhel centos fedora", VersionID: "9.4", PrettyName: "Rocky Linux 9.4 (Blue Onyx)"}
	if o != want {
		t.Errorf("got %+v, want %+v", o, want)
	}
}

func TestParseOSReleaseUnquoted(t *testing.T) {
	in := "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
	o, err := inventory.ParseOSRelease(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := inventory.OS{ID: "debian", VersionID: "12", VersionCodename: "bookworm", PrettyName: "Debian GNU/Linux 12 (bookworm)"}
	if o != want {
		t.Errorf("got %+v, want %+v", o, want)
	}
}

func TestEcosystem(t *testing.T) {
	cases := []struct {
		os     inventory.OS
		want   string
		wantOK bool
	}{
		{inventory.OS{ID: "debian", VersionID: "12"}, "Debian:12", true},
		{inventory.OS{ID: "debian", VersionID: "11"}, "Debian:11", true},
		// OSV schema: Ubuntu has a mandatory ":LTS" suffix for LTS releases.
		{inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "22.04"}, "Ubuntu:22.04:LTS", true},
		{inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "24.04"}, "Ubuntu:24.04:LTS", true},
		{inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "20.04"}, "Ubuntu:20.04:LTS", true},
		{inventory.OS{ID: "ubuntu", IDLike: "debian", VersionID: "23.10"}, "Ubuntu:23.10", true},
		// Rocky and Alma use the major release only.
		{inventory.OS{ID: "rocky", IDLike: "rhel centos fedora", VersionID: "9.4"}, "Rocky Linux:9", true},
		{inventory.OS{ID: "rocky", IDLike: "rhel centos fedora", VersionID: "8.10"}, "Rocky Linux:8", true},
		{inventory.OS{ID: "almalinux", IDLike: "rhel centos fedora", VersionID: "9.4"}, "AlmaLinux:9", true},
		// Unsupported distributions must not be mapped onto a parent distribution's release.
		{inventory.OS{ID: "linuxmint", IDLike: "ubuntu", VersionID: "21.3"}, "", false},
		{inventory.OS{ID: "fedora", VersionID: "41"}, "", false},
		{inventory.OS{}, "", false},
	}
	for _, c := range cases {
		got, ok := c.os.Ecosystem()
		if ok != c.wantOK || (c.wantOK && got != c.want) {
			t.Errorf("%+v.Ecosystem() = %q, %v; want %q, %v", c.os, got, ok, c.want, c.wantOK)
		}
	}
}

// RHEL splits into several OSV ecosystems (":baseos", ":appstream"); the spec leaves the
// exact string open, so only the supported flag and the product/release prefix are checked.
func TestEcosystemRHEL(t *testing.T) {
	got, ok := inventory.OS{ID: "rhel", IDLike: "fedora", VersionID: "9.4"}.Ecosystem()
	if !ok {
		t.Fatalf("RHEL 9.4 must be supported")
	}
	if !strings.HasPrefix(got, "Red Hat:enterprise_linux:9") {
		t.Errorf("RHEL 9.4 ecosystem = %q, want prefix %q", got, "Red Hat:enterprise_linux:9")
	}
}

const dpkgStatus = `Package: libfoo1
Status: install ok installed
Priority: optional
Architecture: amd64
Source: foo (1.2-3)
Version: 1.2-3+b1
Description: binNMU library
 continuation line
 .
 another paragraph

Package: libc6
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: glibc
Version: 2.36-9+deb12u7
Description: GNU C Library: Shared libraries

Package: zlib1g
Status: install ok installed
Architecture: amd64
Source: zlib
Version: 1:1.2.13.dfsg-1
Description: compression library - runtime

Package: tar
Status: install ok installed
Architecture: amd64
Version: 1.34+dfsg-1.2+deb12u1
Conffiles:
 /etc/x 0123
Description: GNU version of the tar archiving utility

Package: removed
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1
Conffiles:
 /etc/removed.conf 0123

Package: purged
Status: purge ok not-installed
Architecture: amd64
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs, err := inventory.ParseDpkgStatus(strings.NewReader(dpkgStatus))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(pkgs), []string{"libc6", "libfoo1", "tar", "zlib1g"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v (only \"install ok installed\" counts)", got, want)
	}
	// "Source: name (version)" sets both source fields; the binary version is kept in Version.
	wantPkg(t, findPkg(t, pkgs, "libfoo1"), inventory.Package{
		Name: "libfoo1", Version: "1.2-3+b1", Arch: "amd64",
		SourceName: "foo", SourceVersion: "1.2-3", Manager: "dpkg",
	})
	// "Source: name" without version: SourceVersion equals Version.
	wantPkg(t, findPkg(t, pkgs, "libc6"), inventory.Package{
		Name: "libc6", Version: "2.36-9+deb12u7", Arch: "amd64",
		SourceName: "glibc", SourceVersion: "2.36-9+deb12u7", Manager: "dpkg",
	})
	// The epoch is part of the full version.
	wantPkg(t, findPkg(t, pkgs, "zlib1g"), inventory.Package{
		Name: "zlib1g", Version: "1:1.2.13.dfsg-1", Arch: "amd64",
		SourceName: "zlib", SourceVersion: "1:1.2.13.dfsg-1", Manager: "dpkg",
	})
	// No Source field: source fields equal the binary ones.
	wantPkg(t, findPkg(t, pkgs, "tar"), inventory.Package{
		Name: "tar", Version: "1.34+dfsg-1.2+deb12u1", Arch: "amd64",
		SourceName: "tar", SourceVersion: "1.34+dfsg-1.2+deb12u1", Manager: "dpkg",
	})
}

func TestParseDpkgStatusEmpty(t *testing.T) {
	pkgs, err := inventory.ParseDpkgStatus(strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 0 {
		t.Errorf("got %d packages from empty input", len(pkgs))
	}
}

const rpmList = "openssl-libs\t1:3.2.2-6.el9_5\tx86_64\topenssl-3.2.2-6.el9_5.src.rpm\n" +
	"python3.9\t0:3.9.18-3.el9\tx86_64\tpython3.9-3.9.18-3.el9.src.rpm\n" +
	"gpg-pubkey\t0:350d275d-6279464b\t(none)\t(none)\n" +
	"sudo\t0:1.9.5p2-10.el9_3\tx86_64\tsudo-1.9.5p2-10.el9_3.src.rpm\n" +
	"\n"

func TestParseRPMList(t *testing.T) {
	pkgs, err := inventory.ParseRPMList(strings.NewReader(rpmList))
	if err != nil {
		t.Fatal(err)
	}
	if got := names(pkgs); strings.Join(got, ",") != "gpg-pubkey,openssl-libs,python3.9,sudo" {
		t.Fatalf("names = %v", got)
	}

	// SOURCERPM has no epoch; the binary epoch must carry over to SourceVersion,
	// otherwise "1:..." fixed versions look newer than the installed source (false positive).
	wantPkg(t, findPkg(t, pkgs, "openssl-libs"), inventory.Package{
		Name: "openssl-libs", Version: "1:3.2.2-6.el9_5", Arch: "x86_64",
		SourceName: "openssl", SourceVersion: "1:3.2.2-6.el9_5", Manager: "rpm",
	})

	// The source name contains a dot and a digit; the file name is split from the right.
	py := findPkg(t, pkgs, "python3.9")
	if py.SourceName != "python3.9" {
		t.Errorf("python3.9 SourceName = %q, want python3.9", py.SourceName)
	}
	if py.Version != "0:3.9.18-3.el9" {
		t.Errorf("python3.9 Version = %q, want 0:3.9.18-3.el9 (epoch 0 kept)", py.Version)
	}
	// Epoch 0 is equal with or without the "0:" prefix; both spellings are accepted here.
	if py.SourceVersion != "0:3.9.18-3.el9" && py.SourceVersion != "3.9.18-3.el9" {
		t.Errorf("python3.9 SourceVersion = %q, want 0:3.9.18-3.el9", py.SourceVersion)
	}
	if py.Arch != "x86_64" || py.Manager != "rpm" {
		t.Errorf("python3.9 arch/manager = %q/%q", py.Arch, py.Manager)
	}

	// "(none)" SOURCERPM: source fields equal the binary ones.
	wantPkg(t, findPkg(t, pkgs, "gpg-pubkey"), inventory.Package{
		Name: "gpg-pubkey", Version: "0:350d275d-6279464b", Arch: "(none)",
		SourceName: "gpg-pubkey", SourceVersion: "0:350d275d-6279464b", Manager: "rpm",
	})
}

func TestParseCycloneDXSyftDebian(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "syft-debian12.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	o, pkgs, err := inventory.ParseCycloneDX(f)
	if err != nil {
		t.Fatal(err)
	}
	if eco, ok := o.Ecosystem(); !ok || eco != "Debian:12" {
		t.Errorf("ecosystem = %q, %v; want Debian:12 (OS %+v)", eco, ok, o)
	}
	// deb and rpm purls only: the npm component is dropped.
	if got := names(pkgs); strings.Join(got, ",") != "libc6,libfoo1" {
		t.Fatalf("names = %v, want [libc6 libfoo1]", got)
	}
	libc := findPkg(t, pkgs, "libc6")
	if libc.Version != "2.36-9+deb12u7" || libc.Arch != "amd64" || libc.SourceName != "glibc" ||
		libc.SourceVersion != "2.36-9+deb12u7" || libc.Manager != "dpkg" {
		t.Errorf("libc6 = %+v", libc)
	}
	// Syft writes "upstream=<source>@<source version>" (percent-encoded "@").
	foo := findPkg(t, pkgs, "libfoo1")
	if foo.Version != "1.2-3+b1" || foo.SourceName != "foo" || foo.SourceVersion != "1.2-3" || foo.Manager != "dpkg" {
		t.Errorf("libfoo1 = %+v", foo)
	}
}

func TestParseCycloneDXTrivyRocky(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "trivy-rocky9.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	o, pkgs, err := inventory.ParseCycloneDX(f)
	if err != nil {
		t.Fatal(err)
	}
	if eco, ok := o.Ecosystem(); !ok || eco != "Rocky Linux:9" {
		t.Errorf("ecosystem = %q, %v; want Rocky Linux:9 (OS %+v)", eco, ok, o)
	}
	if got := names(pkgs); strings.Join(got, ",") != "glibc,openssl-libs" {
		t.Fatalf("names = %v, want [glibc openssl-libs]", got)
	}
	ssl := findPkg(t, pkgs, "openssl-libs")
	// The purl "epoch" qualifier is part of the full rpm version.
	if ssl.Version != "1:3.0.7-27.el9" || ssl.Arch != "x86_64" || ssl.Manager != "rpm" {
		t.Errorf("openssl-libs = %+v", ssl)
	}
	g := findPkg(t, pkgs, "glibc")
	if g.Version != "2.34-100.el9" && g.Version != "0:2.34-100.el9" {
		t.Errorf("glibc Version = %q", g.Version)
	}
	if g.Manager != "rpm" {
		t.Errorf("glibc Manager = %q", g.Manager)
	}
}

func TestParseCycloneDXInvalid(t *testing.T) {
	if _, _, err := inventory.ParseCycloneDX(strings.NewReader("{not json")); err == nil {
		t.Error("want error for invalid JSON")
	}
}

func TestCollectDebian12(t *testing.T) {
	o, pkgs, err := inventory.Collect(filepath.Join(hostsDir, "debian12"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.ID != "debian" || o.VersionID != "12" || o.VersionCodename != "bookworm" || o.PrettyName != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("OS = %+v", o)
	}
	want := "bash,curl,libc-bin,libc6,libcurl4,libfoo1,libssl3,openssl,tar,zlib1g"
	if got := strings.Join(names(pkgs), ","); got != want {
		t.Errorf("names = %s\n want %s (oldpkg is deinstall ok config-files)", got, want)
	}
	wantPkg(t, findPkg(t, pkgs, "bash"), inventory.Package{
		Name: "bash", Version: "5.2.15-2+b2", Arch: "amd64",
		SourceName: "bash", SourceVersion: "5.2.15-2", Manager: "dpkg",
	})
}

func TestCollectUbuntu2204(t *testing.T) {
	o, pkgs, err := inventory.Collect(filepath.Join(hostsDir, "ubuntu2204"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if eco, ok := o.Ecosystem(); !ok || eco != "Ubuntu:22.04:LTS" {
		t.Errorf("ecosystem = %q, %v", eco, ok)
	}
	if got := strings.Join(names(pkgs), ","); got != "base-files,libc6,libssl3,openssl,sudo" {
		t.Errorf("names = %s", got)
	}
	wantPkg(t, findPkg(t, pkgs, "libssl3"), inventory.Package{
		Name: "libssl3", Version: "3.0.2-0ubuntu1.15", Arch: "amd64",
		SourceName: "openssl", SourceVersion: "3.0.2-0ubuntu1.15", Manager: "dpkg",
	})
}

func TestCollectRocky9WithRPMList(t *testing.T) {
	root := filepath.Join(hostsDir, "rocky9")
	f, err := os.Open(filepath.Join(root, "rpm-qa.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	o, pkgs, err := inventory.Collect(root, f)
	if err != nil {
		t.Fatal(err)
	}
	if eco, ok := o.Ecosystem(); !ok || eco != "Rocky Linux:9" {
		t.Errorf("ecosystem = %q, %v (OS %+v)", eco, ok, o)
	}
	if o.PrettyName != "Rocky Linux 9.4 (Blue Onyx)" {
		t.Errorf("PrettyName = %q", o.PrettyName)
	}
	want := "glibc,glibc-common,gpg-pubkey,openssl,openssl-libs,python3.9,rocky-release,sudo"
	if got := strings.Join(names(pkgs), ","); got != want {
		t.Errorf("names = %s\n want %s", got, want)
	}
	wantPkg(t, findPkg(t, pkgs, "openssl-libs"), inventory.Package{
		Name: "openssl-libs", Version: "1:3.0.7-27.el9", Arch: "x86_64",
		SourceName: "openssl", SourceVersion: "1:3.0.7-27.el9", Manager: "rpm",
	})
	gc := findPkg(t, pkgs, "glibc-common")
	if gc.SourceName != "glibc" || gc.Version != "0:2.34-100.el9" {
		t.Errorf("glibc-common = %+v", gc)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const usrLibDebian = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"

func TestCollectFallsBackToUsrLibOSRelease(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "usr", "lib", "os-release"), usrLibDebian)
	writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "")
	o, _, err := inventory.Collect(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.ID != "debian" || o.VersionID != "12" {
		t.Errorf("OS = %+v, want debian 12 from usr/lib/os-release", o)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not available here: %v", err)
	}
}

// On real systems /etc/os-release is an absolute link to /usr/lib/os-release.
// It must resolve inside root, not on the machine running the test.
func TestCollectAbsoluteSymlinkResolvedInsideRoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "usr", "lib", "os-release"), "ID=scvefixture\nVERSION_ID=\"1\"\n")
	writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "")
	symlinkOrSkip(t, "/usr/lib/os-release", filepath.Join(root, "etc", "os-release"))
	o, _, err := inventory.Collect(root, nil)
	if err != nil {
		// An unsupported OS may be reported as an error; it must not come from the host's file.
		if strings.Contains(err.Error(), "scvefixture") {
			return
		}
		t.Logf("Collect error (accepted): %v", err)
		return
	}
	if o.ID != "scvefixture" {
		t.Errorf("OS ID = %q, want scvefixture from root/usr/lib/os-release", o.ID)
	}
}

func TestCollectDoesNotFollowLinkOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	writeFile(t, filepath.Join(base, "outside", "os-release"), "ID=evil\nVERSION_ID=\"666\"\n")
	writeFile(t, filepath.Join(root, "usr", "lib", "os-release"), usrLibDebian)
	writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "")

	links := map[string]string{
		"relative": filepath.Join("..", "..", "outside", "os-release"),
		"absolute": filepath.Join(base, "outside", "os-release"),
	}
	for name, target := range links {
		t.Run(name, func(t *testing.T) {
			link := filepath.Join(root, "etc", "os-release")
			_ = os.Remove(link)
			symlinkOrSkip(t, target, link)
			o, _, err := inventory.Collect(root, nil)
			if err != nil {
				return // refusing is acceptable
			}
			if o.ID == "evil" {
				t.Fatalf("followed a link outside root: OS = %+v", o)
			}
			if o.ID != "debian" {
				t.Errorf("OS ID = %q, want debian (fallback to usr/lib/os-release) or an error", o.ID)
			}
		})
	}
}

func TestCollectDpkgStatusLinkOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	writeFile(t, filepath.Join(base, "outside", "status"), "Package: evilpkg\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n")
	writeFile(t, filepath.Join(root, "etc", "os-release"), usrLibDebian)
	symlinkOrSkip(t, filepath.Join("..", "..", "..", "..", "outside", "status"), filepath.Join(root, "var", "lib", "dpkg", "status"))
	_, pkgs, err := inventory.Collect(root, nil)
	if err != nil {
		return
	}
	for _, p := range pkgs {
		if p.Name == "evilpkg" {
			t.Fatal("read a dpkg status file outside root through a symlink")
		}
	}
}

func TestWithoutKernel(t *testing.T) {
	kernel := []string{"linux-libc-dev", "linux-libc-dev-arm64-cross", "linux-headers-6.1.0-27-amd64", "linux-image-amd64", "linux-modules-6.8.0-50-generic",
		"kernel", "kernel-core", "kernel-headers", "kernel-devel", "kernel-modules-core"}
	other := []string{"libc6", "libc6-dev", "linux-perf", "util-linux", "libatm1", "linux-firmware", "linux-base", "kernel-tools", "perf", "bpftool", "libselinux1"}
	var pkgs []inventory.Package
	for _, name := range append(kernel, other...) {
		pkgs = append(pkgs, inventory.Package{Name: name})
	}
	left := inventory.WithoutKernel(pkgs)
	if len(left) != len(other) {
		t.Fatalf("%d packages left: %v", len(left), left)
	}
	for i, p := range left {
		if p.Name != other[i] {
			t.Errorf("%s left, want %s", p.Name, other[i])
		}
	}
}
