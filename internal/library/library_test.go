package library

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, root, name string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
}

func archive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, data := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func pom(group, artifact, version string) map[string][]byte {
	return map[string][]byte{"META-INF/maven/" + group + "/" + artifact + "/pom.properties": fmt.Appendf(nil, "#x\r\ngroupId=%s\r\nartifactId=%s\r\nversion=%s\r\n", group, artifact, version)}
}

func scan(t *testing.T, root string) (Result, []string) {
	t.Helper()
	res, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range res.Libraries {
		out = append(out, strings.Join([]string{l.Location, l.Ecosystem, l.Name, l.Version}, " "))
	}
	return res, out
}

func same(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n %s\nwant\n %s", strings.Join(got, "\n "), strings.Join(want, "\n "))
	}
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/info/python3-urllib3.list", []byte("/.\n/usr\n/usr/lib/python3/dist-packages/urllib3-1.26.5.egg-info\n"))
	// This list still names the path before /usr was merged.
	write(t, root, "var/lib/dpkg/info/other.list", []byte("/lib/python3/dist-packages/six-1.16.0.dist-info/METADATA\n/usr/share/java/guava.jar\n"))
	write(t, root, "usr/lib/python3/dist-packages/urllib3-1.26.5.egg-info", []byte("Name: urllib3\nVersion: 1.26.5\n"))
	write(t, root, "usr/lib/python3/dist-packages/six-1.16.0.dist-info/METADATA", []byte("Name: six\nVersion: 1.16.0\n"))
	write(t, root, "usr/share/java/guava.jar", archive(t, pom("com.google.guava", "guava", "31.1-jre")))

	write(t, root, "opt/app/venv/lib/python3.12/site-packages/Jinja2-3.0.3.dist-info/METADATA", []byte("Metadata-Version: 2.1\r\nName: Zope.Interface_x\r\nVersion: 3.0.3\r\n\r\nVersion: 9\r\n"))
	write(t, root, "opt/app/venv/lib/python3.12/site-packages/legacy.egg-info/PKG-INFO", []byte("Name: legacy\nVersion: 1.0\n"))
	write(t, root, "srv/web/package.json", []byte(`{"name":"my-app","version":"1.0.0"}`))
	write(t, root, "srv/web/node_modules/lodash/package.json", []byte(`{"name":"lodash","version":"4.17.15"}`))
	write(t, root, "srv/web/node_modules/lodash/dist/package.json", []byte(`{"name":"inside","version":"1.0.0"}`))
	write(t, root, "srv/web/node_modules/@angular/core/package.json", []byte(`{"name":"@angular/core","version":"11.0.0"}`))
	write(t, root, "srv/web/node_modules/a/node_modules/lodash/package.json", []byte(`{"name":"lodash","version":"4.17.15"}`))
	write(t, root, "srv/web/node_modules/broken/package.json", []byte(`{"name":`))
	inner := archive(t, pom("org.apache.logging.log4j", "log4j-core", "2.14.1"))
	app := pom("com.example", "app", "1.0")
	app["BOOT-INF/lib/log4j-core-2.14.1.jar"] = inner
	write(t, root, "srv/java/app.war", archive(t, map[string][]byte{"WEB-INF/lib/app.jar": archive(t, app)}))

	// Not searched: other systems and download caches.
	for _, p := range []string{"var/lib/docker/overlay2/x", "proc/1/root", "root/.m2/repository", "home/u/.npm/x"} {
		write(t, root, p+"/node_modules/hidden/package.json", []byte(`{"name":"hidden","version":"1.0.0"}`))
	}

	res, got := scan(t, root)
	same(t, got,
		"/opt/app/venv/lib/python3.12/site-packages PyPI legacy 1.0",
		"/opt/app/venv/lib/python3.12/site-packages PyPI zope-interface-x 3.0.3",
		"/srv/java/app.war Maven com.example:app 1.0",
		"/srv/java/app.war Maven org.apache.logging.log4j:log4j-core 2.14.1",
		"/srv/web npm @angular/core 11.0.0",
		"/srv/web npm lodash 4.17.15",
	)
	if res.Unreadable != 1 || res.OwnerUnknown {
		t.Errorf("unreadable %d, owner unknown %v", res.Unreadable, res.OwnerUnknown)
	}
}

func TestScanWithoutPackageDatabase(t *testing.T) {
	root := t.TempDir()
	if res, got := scan(t, root); len(got) != 0 || res.OwnerUnknown {
		t.Errorf("empty system: %v, %v", got, res.OwnerUnknown)
	}
	write(t, root, "app/node_modules/x/package.json", []byte(`{"name":"x","version":"1.0.0"}`))
	res, got := scan(t, root)
	same(t, got, "/app npm x 1.0.0")
	if res.OwnerUnknown {
		t.Error("without a package database there are no OS packages")
	}
	write(t, root, "var/lib/rpm/Packages", []byte("damaged"))
	if res, _ := scan(t, root); !res.OwnerUnknown {
		t.Error("the owner of the files is not known")
	}
}

func TestNestedArchiveLimits(t *testing.T) {
	data := archive(t, pom("g", "deepest", "1"))
	for range maxNestedDepth + 1 {
		data = archive(t, map[string][]byte{"lib/x.jar": data})
	}
	budget := int64(maxNestedTotal)
	libs, err := readArchive(bytes.NewReader(data), int64(len(data)), "x", 0, &budget)
	if err != nil || len(libs) != 0 {
		t.Errorf("too deep: %v, %v", libs, err)
	}
	budget = 10
	data = archive(t, map[string][]byte{"lib/x.jar": archive(t, pom("g", "a", "1"))})
	if _, err := readArchive(bytes.NewReader(data), int64(len(data)), "x", 0, &budget); err != errTooLarge {
		t.Errorf("over the limit: %v", err)
	}
}

// The test program itself is a Go program.
func TestGoProgram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads ELF programs only")
	}
	exe, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"tool": exe, "tool-1.2": exe, "tool.linux-amd64": exe} {
		root := t.TempDir()
		write(t, root, "usr/local/bin/"+name, data)
		if err := os.Chmod(filepath.Join(root, "usr/local/bin", name), 0755); err != nil {
			t.Fatal(err)
		}
		_, got := scan(t, root)
		if !slices.ContainsFunc(got, func(s string) bool {
			return strings.HasPrefix(s, "/usr/local/bin/"+name+" Go stdlib "+strings.TrimPrefix(runtime.Version(), "go"))
		}) {
			t.Errorf("%s, %s: got %v", name, runtime.Version(), got)
		}
	}
}

func TestMaybeGo(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads ELF programs only")
	}
	exe, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	// Without e_shoff, e_shnum and e_shstrndx the program has no section names.
	bare := slices.Clone(exe)
	clear(bare[0x28:0x30])
	clear(bare[0x3c:0x40])
	unnamed := bytes.ReplaceAll(exe, []byte("\x00.go.buildinfo\x00"), []byte("\x00.xx.buildinfo\x00"))
	for name, data := range map[string][]byte{"Go": exe, "no section names": bare, "no build section": unnamed} {
		if !maybeGo(bytes.NewReader(data)) {
			t.Errorf("%s: ruled out", name)
		}
	}
	other := bytes.ReplaceAll(bytes.ReplaceAll(exe, []byte("\x00.go"), []byte("\x00.xx")), []byte("\x00.note.go"), []byte("\x00.note.xx"))
	for name, data := range map[string][]byte{"another program": other, "a script": []byte("#!/bin/sh\n"), "empty": nil} {
		if maybeGo(bytes.NewReader(data)) {
			t.Errorf("%s: taken for Go", name)
		}
	}
}

func TestGoReleaseNames(t *testing.T) {
	for in, want := range map[string][]string{
		"go1.21rc2": {"1", "21", "", "rc", "2"}, "go1.20.1": {"1", "20", "1", "", ""}, "go1.27.5 X:jsonv2": {"1", "27", "5", "", ""},
	} {
		if m := goRelease.FindStringSubmatch(in); m == nil || !slices.Equal(m[1:], want) {
			t.Errorf("%s: %v", in, m)
		}
	}
	if goRelease.MatchString("devel go1.28-abc") {
		t.Error("a development version has no release")
	}
}
