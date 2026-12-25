package patch

// Exercise only existing entry points. The example event key in rebuild-spec.md
// is used below. The archive inspector covers the gzip option using pure Go.
import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	rebuildKey = "patch.event.rebuilt"
	rsyncOld   = "3.2.7-0ubuntu0.22.04.1"
	rsyncDeb   = "rsync_3.2.7-0ubuntu0.22.04.1_amd64.deb"
	repoBytes  = "fixture from the repository\n"
)

type rebuildHost struct {
	t *testing.T
	a *apt
	r *extraRunner
	e *Engine
	p Pkg

	info, binary, status, abbrev string
	verify, diversions           string
	target                       string
	download                     func(extraCall) (string, string, int, error)
}

func rebuildEngine(pm PackageManager, r Runner, root string) *Engine {
	now := time.Now()
	return &Engine{
		PM: pm, Svc: &systemd{run: r, root: root},
		StateDir: filepath.Join(root, "state"), ConfigPath: filepath.Join(root, "checks.json"),
		FreeSpace: func(string) (uint64, error) { return 1 << 30, nil },
		Now:       func() time.Time { return now },
		Sleep:     func(ctx context.Context, d time.Duration) error { now = now.Add(d); return ctx.Err() },
	}
}

func newRebuildHost(t *testing.T, p Pkg, multi bool) *rebuildHost {
	t.Helper()
	root := t.TempDir()
	r := &extraRunner{}
	a := &apt{run: r, root: root, cache: filepath.Join(root, "var", "cache", "apt", "archives")}
	h := &rebuildHost{t: t, a: a, r: r, e: rebuildEngine(a, r, root), p: p, abbrev: "ii ", target: p.Version + "+fix1"}
	r.handle = h.command
	h.info = "var/lib/dpkg/info/" + p.Name
	if multi {
		h.info += ":" + p.Arch
	}
	h.binary = filepath.Base(h.info)
	h.status = fmt.Sprintf("Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n", p.Name, p.Arch, p.Version)
	if multi {
		h.status += "Multi-Arch: same\n"
	}
	h.write("var/lib/dpkg/status", h.status)
	h.write(h.info+".list", "/.\n/usr\n/usr/bin\n/usr/bin/"+p.Name+"\n")
	body := "original " + p.Name + " " + p.Arch + "\n"
	h.write("usr/bin/"+p.Name, body)
	h.write(h.info+".md5sums", rebuildSum("usr/bin/"+p.Name, body))
	return h
}

func rsyncHost(t *testing.T) *rebuildHost {
	return newRebuildHost(t, Pkg{"rsync", "amd64", rsyncOld}, false)
}

func rebuildSum(path, body string) string {
	return fmt.Sprintf("%x  %s\n", md5.Sum([]byte(body)), path)
}

func (h *rebuildHost) path(rel string) string {
	return filepath.Join(h.a.root, filepath.FromSlash(rel))
}

func (h *rebuildHost) write(rel, body string) {
	h.t.Helper()
	writeExtraTree(h.t, h.a.root, map[string]string{rel: body})
}

func (h *rebuildHost) request() Request {
	return Request{Targets: []Pkg{{h.p.Name, h.p.Arch, h.target}}, Origin: "cli", Soak: time.Second}
}

func (h *rebuildHost) command(c extraCall) (string, string, int, error) {
	p := h.p
	has := func(s string) bool { return slices.Contains(c.args, s) }
	switch c.name {
	case "dpkg-query":
		binary := h.binary
		if has("other:amd64") || has("other") {
			return "", "package not installed", 1, nil
		}
		if p.Arch == "i386" && binary == "libssl3:i386" && has(p.Name) {
			return "", "ambiguous package name", 1, nil
		}
		if binary == "libssl3:i386" && has("libssl3:amd64") {
			p.Arch, binary = "amd64", "libssl3:amd64"
		}
		if has("-s") || has("--status") {
			return strings.ReplaceAll(h.status, h.p.Arch, p.Arch), "", 0, nil
		}
		for i, arg := range c.args {
			format, ok := strings.CutPrefix(arg, "--showformat=")
			if !ok {
				format, ok = strings.CutPrefix(arg, "-f")
			}
			if !ok {
				continue
			}
			if format == "" && i+1 < len(c.args) {
				format = c.args[i+1]
			}
			render := func(binary, arch string) string {
				return strings.NewReplacer("${binary:Package}", binary, "${Package}", p.Name,
					"${Version}", p.Version, "${Architecture}", arch, "${db:Status-Abbrev}", h.abbrev,
					"\\t", "\t", "\\n", "\n").Replace(strings.TrimPrefix(format, "="))
			}
			out := render(binary, p.Arch)
			if binary == "libssl3:i386" && !has(binary) {
				out = render("libssl3:amd64", "amd64") + out
			}
			return out, "", 0, nil
		}
	case "dpkg":
		if has("--verify") || has("-V") {
			return h.verify, "", 0, nil
		}
	case "dpkg-divert":
		if has("--list") {
			return h.diversions, "", 0, nil
		}
	case "dpkg-deb":
		if len(c.args) < 2 {
			break
		}
		switch c.args[0] {
		case "-f", "--fsys-tarfile":
			b, err := os.ReadFile(c.args[1])
			if err != nil {
				return "", err.Error(), 2, nil
			}
			if string(b) == "broken" {
				return "", "invalid archive", 2, nil
			}
			fields := "Package: rsync\nArchitecture: amd64\nVersion: " + rsyncOld + "\n"
			if string(b) != repoBytes {
				control, _ := inspectRebuiltDeb(h.t, b)
				fields = control["control"].body
			}
			if has("--fsys-tarfile") {
				return "", "", 0, nil
			}
			return fields, "", 0, nil
		}
	case "apt-mark", "needrestart":
		return "", "", 0, nil
	case "apt-cache":
		if has("madison") {
			return fmt.Sprintf("%s | %s | http://mirror.invalid jammy/main amd64 Packages\n", p.Name, h.target), "", 0, nil
		}
	case "apt-get":
		switch {
		case has("update"):
			return "", "", 0, nil
		case has("-s"):
			return fmt.Sprintf("Inst %s [%s] (%s jammy [%s])\n", p.Name, p.Version, h.target, p.Arch), "", 0, nil
		case has("--print-uris"):
			return "'file:/incoming.deb' incoming.deb 4096 SHA256:00\n", "", 0, nil
		case has("download"):
			if h.download != nil {
				return h.download(c)
			}
			return "", "E: Version not found", 100, nil
		case has("install") && has("-y"):
			h.p.Version = h.target
			for _, arg := range c.args {
				if filepath.Base(arg) == rsyncDeb {
					h.p.Version = rsyncOld
				}
			}
			h.status = strings.Replace(h.status, "Version: "+p.Version+"\n", "Version: "+h.p.Version+"\n", 1)
			h.write("var/lib/dpkg/status", h.status)
			return "", "", 0, nil
		}
	}
	h.t.Fatalf("unexpected command %s %q", c.name, c.args)
	return "", "", 1, nil
}

type rebuildEntry struct {
	*tar.Header
	body  string
	order int
}

// Parse both the staged and saved files. A canned dpkg-deb success would
// let an empty data tar or a control for the wrong architecture pass.
func inspectRebuiltDeb(t *testing.T, b []byte) (map[string]rebuildEntry, map[string]rebuildEntry) {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		t.Fatal("missing ar magic")
	}
	b = b[8:]
	member := func(want string) []byte {
		t.Helper()
		if len(b) < 60 || b[58] != 96 || b[59] != '\n' || strings.TrimSuffix(strings.TrimSpace(string(b[:16])), "/") != want {
			t.Fatalf("bad ar header, want %s", want)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b[48:58])))
		b = b[60:]
		if err != nil || n < 0 || n > len(b) {
			t.Fatalf("invalid size for %s", want)
		}
		part := b[:n]
		b = b[n:]
		if n%2 == 1 {
			if len(b) == 0 || b[0] != '\n' {
				t.Fatalf("bad padding after %s", want)
			}
			b = b[1:]
		}
		return part
	}
	if string(member("debian-binary")) != "2.0\n" {
		t.Fatal("wrong debian-binary")
	}
	unpack := func(data []byte) map[string]rebuildEntry {
		t.Helper()
		z, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(z)
		files := map[string]rebuildEntry{}
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			name := strings.TrimPrefix(h.Name, "./")
			if h.Typeflag == tar.TypeDir && (name == "" || name == ".") {
				continue
			}
			if _, dup := files[name]; dup || strings.HasPrefix(name, "/") || strings.Contains("/"+name+"/", "/../") {
				t.Fatalf("duplicate or unsafe member %q", name)
			}
			body, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[name] = rebuildEntry{h, string(body), len(files)}
		}
		if _, err := io.Copy(io.Discard, z); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return files
	}
	control, data := unpack(member("control.tar.gz")), unpack(member("data.tar.gz"))
	if len(b) != 0 || control["control"].body == "" || len(data) == 0 {
		t.Fatal("incomplete or unexpected deb members")
	}
	return control, data
}

// A file-only count would miss directories that dpkg must recreate and own.
func assertRebuildPaths(t *testing.T, data map[string]rebuildEntry, want ...string) {
	t.Helper()
	if len(data) != len(want) {
		t.Fatalf("got %d entries, want %q", len(data), want)
	}
	for _, name := range want {
		entry, ok := data[name]
		if !ok {
			t.Fatalf("missing data member %q", name)
		}
		if !strings.HasSuffix(name, "/") {
			continue
		}
		if entry.Typeflag != tar.TypeDir {
			t.Errorf("%q should be a directory", name)
		}
		for child, other := range data {
			if strings.HasPrefix(child, name) && other.order < entry.order {
				t.Errorf("%q precedes its parent %q", child, name)
			}
		}
	}
}

func assertRebuildDir(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s contains %q, want %q", dir, got, want)
	}
}

func (h *rebuildHost) missing(want Pkg) {
	h.t.Helper()
	dir := h.path("old")
	files, missing, err := h.a.Fetch(h.t.Context(), dir, []Pkg{want})
	if err != nil || len(files) != 0 || !slices.Equal(missing, []Pkg{want}) {
		h.t.Errorf("Fetch(%+v) = %q, %+v, %v, want only this package missing", want, files, missing, err)
	}
	assertRebuildDir(h.t, dir)
}

func (h *rebuildHost) rebuilt(want Pkg, name string) (map[string]rebuildEntry, map[string]rebuildEntry) {
	t := h.t
	t.Helper()
	dir := h.path("old")
	files, missing, err := h.a.Fetch(t.Context(), dir, []Pkg{want})
	f := filepath.Join(dir, name)
	if err != nil || len(missing) != 0 || !slices.Equal(files, []string{f}) {
		t.Fatalf("Fetch(%+v) = %q, %+v, %v, want %s", want, files, missing, err, f)
	}
	assertRebuildDir(t, dir, name)
	// Check calls before the independent matchesArchive check below. The
	// backend must validate both the staged file and its durable copy.
	var downloaded, staged, saved bool
	for _, c := range h.r.calls {
		if c.name == "apt-get" && slices.Contains(c.args, "download") {
			downloaded = true
		}
		if c.name != "dpkg-deb" || len(c.args) < 2 || c.args[0] != "--fsys-tarfile" {
			continue
		}
		check := c.args[1]
		stage := filepath.Dir(check)
		if downloaded && filepath.Dir(stage) == dir && strings.HasPrefix(filepath.Base(stage), ".fetch-") {
			staged = true
		}
		if staged && check == f {
			saved = true
		}
	}
	if !saved {
		t.Errorf("want failed download, validation in .fetch-* and validation of %s, in order", f)
	}
	if oldFileFor(files, want.Name, want.Arch, want.Version) != f || !matchesArchive(t.Context(), h.a, f, want) {
		t.Fatalf("%s unusable for rollback of %+v", f, want)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return inspectRebuiltDeb(t, b)
}

func TestRebuildRequiresOriginalFiles(t *testing.T) {
	for _, tc := range []struct {
		name, path, verify string
		absent             bool
	}{
		{"binary", "usr/bin/rsync", "??5??????   /usr/bin/rsync\n", false},
		{"documentation", "usr/share/doc/rsync/README", "??5??????   /usr/share/doc/rsync/README\n", false},
		{"missing", "usr/lib/python3.10/os.py", "missing     /usr/lib/python3.10/os.py\n", true},
		{"missing documentation", "usr/share/doc/rsync/README", "missing     /usr/share/doc/rsync/README\n", true},
		{"changed after clean verification", "usr/bin/rsync", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := rsyncHost(t)
			h.verify = tc.verify
			h.write(h.info+".list", "/usr/bin/other\n/"+tc.path+"\n")
			h.write("usr/bin/other", "unchanged")
			h.write(h.info+".md5sums", rebuildSum("usr/bin/other", "unchanged")+rebuildSum(tc.path, "before"))
			if !tc.absent {
				h.write(tc.path, "after!")
			}
			h.missing(h.p)
		})
	}
	for _, kind := range []string{"absent", "empty"} {
		t.Run("checksums "+kind, func(t *testing.T) {
			h := rsyncHost(t)
			if kind == "absent" {
				if err := os.Remove(h.path(h.info + ".md5sums")); err != nil {
					t.Fatal(err)
				}
			} else {
				h.write(h.info+".md5sums", "")
			}
			h.missing(h.p) // Even with no diagnostics from dpkg --verify.
		})
	}
}

func TestRebuildSymlinks(t *testing.T) {
	link := func(t *testing.T, target, dst string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, dst); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}
	t.Run("leaf", func(t *testing.T) {
		h := rsyncHost(t)
		const rel = "usr/share/foo/cert.pem"
		h.write(h.info+".list", "/usr/bin/rsync\n/"+rel+"\n")
		h.write("etc/ssl/certs/ca-certificates.crt", "not package data")
		target := filepath.FromSlash("../../../etc/ssl/certs/ca-certificates.crt")
		link(t, target, h.path(rel))
		_, data := h.rebuilt(h.p, rsyncDeb)
		entry := data[rel]
		if len(data) != 2 || entry.Header == nil || entry.Typeflag != tar.TypeSymlink || entry.Linkname != target || entry.body != "" {
			t.Errorf("want symlink to %q and no target contents, got %+v", target, data)
		}
	})
	t.Run("parent points outside package", func(t *testing.T) {
		h := rsyncHost(t)
		h.write("root/private/file", "outside")
		link(t, h.path("root/private"), h.path("usr/share/foo"))
		h.write(h.info+".list", "/usr/share/foo\n/usr/share/foo/file\n")
		// A matching digest alone must not permit traversal.
		h.write(h.info+".md5sums", rebuildSum("usr/share/foo/file", "outside"))
		h.missing(h.p)
	})
	t.Run("usrmerge", func(t *testing.T) {
		h := rsyncHost(t)
		link(t, filepath.FromSlash("usr/bin"), h.path("bin"))
		h.write(h.info+".list", "/bin\n/bin/rsync\n")
		h.write(h.info+".md5sums", rebuildSum("bin/rsync", "original rsync amd64\n"))
		// Many packages still ship /bin and /lib paths. Read them through the
		// merged-/usr link, but never replace the host's /bin in the deb.
		files, missing, err := h.a.Fetch(t.Context(), h.path("old"), []Pkg{h.p})
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 1 || len(missing) != 0 {
			t.Fatal(files, missing)
		}
		b, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		_, data := inspectRebuiltDeb(t, b)
		// Like the distribution's own packages: a plain directory entry, for
		// which dpkg keeps the existing link, and never a link of our own.
		assertRebuildPaths(t, data, "bin/", "bin/rsync")
		if data["bin/rsync"].body != "original rsync amd64\n" {
			t.Errorf("wrong usrmerge data: %+v", data)
		}
	})
}

func TestRebuildRequiresExactInstallation(t *testing.T) {
	old := Pkg{"perl", "amd64", "5.34.0-3ubuntu1.2"}
	for _, tc := range []struct{ name, version, arch, abbrev, status string }{
		{"already upgraded", "5.34.0-3ubuntu1.3", "amd64", "ii ", "install ok installed"},
		{"unpacked", old.Version, "amd64", "iU ", "install ok unpacked"},
		{"held", old.Version, "amd64", "hi ", "hold ok installed"},
		{"wrong architecture", old.Version, "i386", "ii ", "install ok installed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRebuildHost(t, Pkg{old.Name, old.Arch, tc.version}, false)
			h.abbrev = tc.abbrev
			h.status = strings.Replace(h.status, "install ok installed", tc.status, 1)
			h.write("var/lib/dpkg/status", h.status)
			want := old
			want.Arch = tc.arch
			h.missing(want)
			if tc.version != old.Version {
				change := Change{old.Name, old.Arch, old.Version, tc.version}
				tx := Tx{ID: h.e.newID(), State: StateInstalling, Diff: []Change{change}}
				got := h.e.fetchUnplanned(t.Context(), &tx, nil)
				if !slices.Equal(got, []Change{change}) || len(tx.OldFiles) != 0 {
					t.Errorf("unplanned change %+v, got %+v with %q", change, got, tx.OldFiles)
				}
				assertRebuildDir(t, h.e.oldDir(tx.ID))
				assertNoRebuild(t, tx)
			}
		})
	}
}

func assertFetchEvent(t *testing.T, tx Tx, key, status, param string) Event {
	t.Helper()
	var found []Event
	for _, ev := range tx.Events {
		if ev.DetailKey == key {
			found = append(found, ev)
		}
	}
	if len(found) != 1 || found[0].Step != StateFetching || found[0].Status != status || !slices.Equal(found[0].Params, []string{param}) {
		t.Fatalf("want fetching %s %s %q, got %+v", status, key, param, found)
	}
	return found[0]
}

// Look at journal data independently of Events, without depending on
// the choice of a new Go field name for the rebuilt file list.
func rebuildMarker(t *testing.T, tx Tx) string {
	t.Helper()
	b, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	for k, v := range fields {
		if !strings.Contains(strings.ToLower(k), "rebuil") {
			continue
		}
		switch string(v) {
		case "null", "[]", "{}", "false", "\"\"":
		default:
			return string(v)
		}
	}
	for _, f := range tx.OldFiles {
		if strings.Contains(filepath.Base(f), ".rebuilt.") {
			return f
		}
	}
	return ""
}

func assertNoRebuild(t *testing.T, tx Tx) {
	t.Helper()
	if marker := rebuildMarker(t, tx); marker != "" {
		t.Errorf("unexpected rebuilt marker %s", marker)
	}
	for _, ev := range tx.Events {
		if ev.DetailKey == rebuildKey {
			t.Errorf("unexpected rebuild event %+v", ev)
		}
	}
}

func TestRebuildPlanAndRecheck(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed-before-plan=%t", changed), func(t *testing.T) {
			h := newRebuildHost(t, Pkg{"perl", "amd64", "5.34.0-3ubuntu1.2"}, false)
			req := h.request()
			change := func() { h.write("usr/bin/perl", "modified"); h.verify = "??5??????   /usr/bin/perl\n" }
			if changed {
				change()
			}
			tx, err := h.e.Plan(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			assertNoRebuild(t, tx)
			assertRebuildDir(t, h.e.StateDir)
			for _, c := range h.r.calls {
				if c.name == "dpkg-deb" || c.name == "tar" || c.name == "ar" || slices.Contains(c.args, "download") {
					t.Errorf("Plan built or fetched an archive: %s %q", c.name, c.args)
				}
			}
			if !changed {
				if tx.State != StatePlanned || tx.Reason != "" || len(tx.OldFiles) != 0 {
					t.Errorf("clean perl should be planned: %s %s %q", tx.State, tx.Reason, tx.OldFiles)
				}
				for _, ev := range tx.Events {
					if ev.DetailKey == ReasonNoRollback {
						t.Errorf("false warning: %+v", ev)
					}
				}
				change()
				tx, err = h.e.Apply(t.Context(), req)
			}
			if err != nil || tx.State != StateRefused || tx.Reason != ReasonNoRollback {
				t.Fatalf("modified perl: %s %s %v", tx.State, tx.Reason, err)
			}
			assertFetchEvent(t, tx, ReasonNoRollback, "failed", "perl:amd64 5.34.0-3ubuntu1.2")
			assertNoRebuild(t, tx)
		})
	}
}

func TestRebuildApplyChanged(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow=%t", allow), func(t *testing.T) {
			h := rsyncHost(t)
			h.write("usr/bin/rsync", "modified")
			h.verify = "??5??????   /usr/bin/rsync\n"
			req := h.request()
			req.AllowNoRollback = allow
			tx, err := h.e.Apply(t.Context(), req)
			if err != nil || len(tx.OldFiles) != 0 {
				t.Fatal(tx.OldFiles, err)
			}
			if allow {
				if tx.State != StateDone {
					t.Fatalf("allow: %s %s", tx.State, tx.Reason)
				}
				assertFetchEvent(t, tx, ReasonNoRollback, "skipped", "rsync:amd64 "+rsyncOld)
			} else {
				if tx.State != StateRefused || tx.Reason != ReasonNoRollback || h.p.Version != rsyncOld {
					t.Fatalf("want refusal before install, got %s %s version %s", tx.State, tx.Reason, h.p.Version)
				}
				assertFetchEvent(t, tx, ReasonNoRollback, "failed", "rsync:amd64 "+rsyncOld)
			}
			assertNoRebuild(t, tx)
			assertRebuildDir(t, h.e.oldDir(tx.ID))
		})
	}
}

func TestRebuildApplyAndRestore(t *testing.T) {
	h := rsyncHost(t)
	tx, err := h.e.Apply(t.Context(), h.request())
	if err != nil || tx.State != StateDone {
		t.Fatalf("Apply: %s %s %v", tx.State, tx.Reason, err)
	}
	saved, err := h.e.Get(tx.ID)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(h.e.oldDir(tx.ID), rsyncDeb)
	assertRebuildDir(t, h.e.oldDir(tx.ID), rsyncDeb)
	sum, err := digest(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []Tx{tx, saved} {
		if !slices.Equal(record.OldFiles, []string{f}) || record.Digests[f] != sum || !strings.Contains(rebuildMarker(t, record), "rsync") {
			t.Errorf("missing rebuilt file, digest or marker for %s", f)
		}
		ev := assertFetchEvent(t, record, rebuildKey, "passed", "rsync:amd64 "+rsyncOld)
		seen := map[string]bool{}
		for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
			text := ev.Text(lang)
			if seen[text] || !strings.Contains(text, "rsync") || strings.Contains(text, rebuildKey) || strings.Contains(text, "%!") {
				t.Errorf("invalid %s event: %q", lang, text)
			}
			seen[text] = true
		}
	}
	if len(saved.Diff) != 1 || h.e.oldFile(t.Context(), &saved, saved.Diff[0]) != f {
		t.Fatal("oldFile rejected rebuilt archive")
	}
	undo, err := h.e.Rollback(t.Context(), saved.ID)
	if err != nil || undo.State != StateRolledBack || h.p.Version != rsyncOld {
		t.Fatalf("rollback of %s: %s %s %v", f, undo.State, undo.Reason, err)
	}
	if !slices.ContainsFunc(h.r.calls, func(c extraCall) bool {
		return c.name == "apt-get" && slices.Contains(c.args, "install") && slices.Contains(c.args, f)
	}) {
		t.Errorf("Restore did not use %q", f)
	}
}

func TestRebuildFallbackOrder(t *testing.T) {
	for _, source := range []string{"cache", "download", "locked", "cancelled"} {
		t.Run(source, func(t *testing.T) {
			h := rsyncHost(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if source == "cache" {
				writeExtraTree(t, h.a.cache, map[string]string{rsyncDeb: repoBytes})
			}
			downloads := 0
			h.download = func(c extraCall) (string, string, int, error) {
				downloads++
				switch source {
				case "locked":
					return "", "E: Could not get lock /var/lib/dpkg/lock-frontend", 100, nil
				case "cancelled":
					cancel()
					return "", "", -1, context.Canceled
				case "download":
					writeExtraTree(t, c.dir, map[string]string{rsyncDeb: repoBytes})
					return "", "", 0, nil
				}
				t.Fatal("download despite working cache")
				return "", "", 1, nil
			}
			if source == "locked" || source == "cancelled" {
				want := ErrDBLocked
				if source == "cancelled" {
					want = context.Canceled
				}
				files, missing, err := h.a.Fetch(ctx, h.path("old"), []Pkg{h.p})
				if !errors.Is(err, want) || len(files)+len(missing) != 0 {
					t.Errorf("got %q %+v %v, want %v", files, missing, err, want)
				}
				assertRebuildDir(t, h.path("old"))
			} else {
				tx, err := h.e.Apply(ctx, h.request())
				if err != nil || tx.State != StateDone || len(tx.OldFiles) != 1 {
					t.Fatalf("%s: %s %s %v", source, tx.State, tx.Reason, err)
				}
				b, err := os.ReadFile(tx.OldFiles[0])
				if err != nil || string(b) != repoBytes {
					t.Fatalf("did not save original %s bytes: %v", source, err)
				}
				assertFetchEvent(t, tx, "patch.event.files", "passed", "1")
				assertNoRebuild(t, tx)
			}
			if source != "cache" && downloads != 1 {
				t.Errorf("download attempts %d, want 1", downloads)
			}
			for _, c := range h.r.calls {
				if c.name == "dpkg" || c.name == "dpkg-divert" || (c.name == "dpkg-query" && (slices.Contains(c.args, "-s") || slices.Contains(c.args, "--status"))) {
					t.Errorf("unexpected rebuild probe: %s %q", c.name, c.args)
				}
			}
		})
	}
}

func TestRebuildRetryKeepsFirstArchive(t *testing.T) {
	h := rsyncHost(t)
	tx := Tx{ID: h.e.newID()}
	first := filepath.Join(h.e.oldDir(tx.ID), rsyncDeb)
	next := Pkg{"other", "amd64", "1"}
	var sum string
	attempts := 0
	h.download = func(c extraCall) (string, string, int, error) {
		if slices.Contains(c.args, "other:amd64=1") {
			attempts++
			if attempts == 1 {
				var err error
				sum, err = digest(first)
				if err != nil {
					t.Fatal("first package should already be saved:", err)
				}
				h.write("usr/bin/rsync", "changed before retry")
				return "", "Could not get lock /var/lib/dpkg/lock", 100, nil
			}
			return "", "version unavailable", 100, nil
		}
		if attempts != 0 {
			t.Error("retried download of already saved package")
		}
		return "", "version unavailable", 100, nil
	}
	files, missing, err := h.e.fetch(t.Context(), &tx, []Pkg{h.p, next})
	if err != nil || attempts != 2 || !slices.Equal(files, []string{first}) || !slices.Equal(missing, []Pkg{next}) || tx.Digests[first] != sum {
		t.Fatalf("retry got %q, %+v, %v, attempts %d, want original archive and only other missing", files, missing, err, attempts)
	}
	if got, err := digest(first); err != nil || got != sum {
		t.Error("first archive changed on retry", err)
	}
	assertRebuildDir(t, h.e.oldDir(tx.ID), rsyncDeb)
}

func TestRebuildRejectsStaleArchive(t *testing.T) {
	h := rsyncHost(t)
	h.write("old/"+rsyncDeb, "broken")
	files, missing, err := h.a.Fetch(t.Context(), h.path("old"), []Pkg{h.p})
	if err != nil || len(files) != 0 || !slices.Equal(missing, []Pkg{h.p}) {
		t.Fatalf("invalid existing archive: %q %+v %v", files, missing, err)
	}
	b, err := os.ReadFile(h.path("old/" + rsyncDeb))
	if err != nil || string(b) != "broken" {
		t.Error("overwrote existing archive", err)
	}
	assertRebuildDir(t, h.path("old"), rsyncDeb)
}

func TestRebuildSpace(t *testing.T) {
	for _, apply := range []bool{false, true} {
		t.Run(fmt.Sprintf("apply=%t", apply), func(t *testing.T) {
			h := rsyncHost(t)
			// Two 4 KiB installed files plus the 4 KiB incoming download.
			// Allow the old download-only budget and one byte less than
			// the sum of both installed files, even before staging overhead.
			body := strings.Repeat("x", 4096)
			h.write("usr/bin/rsync", body)
			h.write("usr/bin/helper", body)
			h.write(h.info+".list", "/usr/bin/rsync\n/usr/bin/helper\n")
			h.write(h.info+".md5sums", rebuildSum("usr/bin/rsync", body)+rebuildSum("usr/bin/helper", body))
			h.e.FreeSpace = func(string) (uint64, error) { return spaceReserve + 2*4096 + 8192 - 1, nil }
			op := h.e.Plan
			if apply {
				op = h.e.Apply
			}
			tx, err := op(t.Context(), h.request())
			if err != nil || tx.State != StateRefused || tx.Reason != ReasonSpace {
				t.Errorf("insufficient space: got %s %s %v, want %s", tx.State, tx.Reason, err, ReasonSpace)
			}
			assertNoRebuild(t, tx)
		})
	}
}

func TestRebuildNotUsedForRPM(t *testing.T) {
	const old = "1:3.0.7-24.el9"
	const next = "1:3.0.7-25.el9"
	for _, tool := range []string{"dnf", "yum"} {
		t.Run(tool, func(t *testing.T) {
			r := &extraRunner{handle: func(c extraCall) (string, string, int, error) {
				has := func(s string) bool { return slices.Contains(c.args, s) }
				switch {
				case c.name == "rpmdb" && has("--verifydb"), has("versionlock"), has("makecache"):
					return "", "", 0, nil
				case c.name == "rpm" && has("-qa"):
					return "openssl-libs\t" + old + "\tx86_64\n", "", 0, nil
				case c.name == tool && has("--version"):
					return "4.14.0\n", "", 0, nil
				case c.name == tool && has("--assumeno"):
					return "Upgrading:\n openssl-libs x86_64 " + next + " baseos 2 M\nTransaction Summary\n", "Operation aborted.", 1, nil
				case c.name == "repoquery" || has("repoquery"):
					if has("%{downloadsize}") || has("%{packagesize}") {
						return "4096\n", "", 0, nil
					}
					return "openssl-libs\t" + next + "\tx86_64\tbaseos\n", "", 0, nil
				case c.name == "yumdownloader" || (c.name == "dnf" && has("download")):
					return "", "package not found", 1, nil
				}
				t.Fatalf("unexpected command on %s: %s %q", tool, c.name, c.args)
				return "", "", 1, nil
			}}
			root := t.TempDir()
			e := rebuildEngine(&dnf{run: r, root: root, yum: tool == "yum"}, r, root)
			req := Request{Targets: []Pkg{{"openssl-libs", "x86_64", next}}}
			for _, op := range []func(context.Context, Request) (Tx, error){e.Plan, e.Apply} {
				tx, err := op(t.Context(), req)
				if err != nil || tx.State != StateRefused || tx.Reason != ReasonNoRollback {
					t.Fatalf("got %s %s %v", tx.State, tx.Reason, err)
				}
				assertFetchEvent(t, tx, ReasonNoRollback, "failed", "openssl-libs:x86_64 "+old)
				assertNoRebuild(t, tx)
			}
		})
	}
}

func TestRebuildConffileAndControl(t *testing.T) {
	const conf = "etc/default/rsync"
	keep := []string{
		"Source: python3.10 (3.10.12-1~22.04.1)",
		"Installed-Size: 763",
		"Depends: libc6 (>= 2.34),\n libpopt0",
		"Pre-Depends: init-system-helpers",
		"Conflicts: old-sync",
		"Breaks: sync (<< 1.2)",
		"Replaces: old-sync",
		"Provides: sync-tool",
		"Multi-Arch: foreign",
		"Description: fast copy\n first line\n .\n last line",
	}
	for _, absent := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing=%t", absent), func(t *testing.T) {
			h := rsyncHost(t)
			h.status = strings.TrimSuffix(h.status, "Description: fixture\n") +
				"Config-Version: 3.2.3-1\nConffiles:\n" +
				fmt.Sprintf(" /%s %x\n", conf, md5.Sum([]byte("old\n"))) +
				" /etc/rsync.old 0123456789abcdef0123456789abcdef obsolete\n" +
				"Triggers-Pending: man-db\nTriggers-Awaited: other\n" +
				strings.Join(keep, "\n") + "\n"
			h.write("var/lib/dpkg/status", h.status)
			h.write(h.info+".list", "/.\n/usr\n/usr/bin\n/usr/bin/rsync\n/etc\n/etc/default\n/"+conf+"\n")
			h.write(h.info+".conffiles", "/"+conf+"\n")
			if absent {
				// Policy assumption for the unspecified missing-conffile case:
				// do not save a deb declaring a conffile absent from its data.
				h.verify = "missing   c /" + conf + "\n"
				h.missing(h.p)
				return
			}
			h.verify = "??5?????? c /" + conf + "\n"
			h.write(conf, "local edits\n")
			want := map[string]string{"conffiles": "/" + conf + "\n", "md5sums": rebuildSum("usr/bin/rsync", "original rsync amd64\n")}
			for _, ext := range []string{"preinst", "postinst", "prerm", "postrm", "config", "templates", "triggers", "shlibs", "symbols"} {
				want[ext] = "# " + ext + "\n"
				h.write(h.info+"."+ext, want[ext])
			}
			for _, rel := range []string{"usr/bin/rsync", h.info + ".postinst"} {
				if err := os.Chmod(h.path(rel), 0751); err != nil {
					t.Fatal(err)
				}
			}
			stamp := time.Unix(1672531200, 0)
			if err := os.Chtimes(h.path("usr/bin/rsync"), stamp, stamp); err != nil {
				t.Fatal(err)
			}
			control, data := h.rebuilt(h.p, rsyncDeb)
			got := control["control"].body
			for _, s := range []string{"Status:", "Config-Version:", "Conffiles:", " /etc/", "Triggers-Pending:", "Triggers-Awaited:"} {
				if strings.Contains(got, s) {
					t.Errorf("installed-only %q leaked into control:\n%s", s, got)
				}
			}
			for _, field := range keep {
				if !strings.Contains("\n"+got+"\n", "\n"+field+"\n") {
					t.Errorf("lost %q from control:\n%s", field, got)
				}
			}
			if len(control) != len(want)+1 {
				t.Errorf("got %d control entries, want %d", len(control), len(want)+1)
			}
			for ext, body := range want {
				src, err := os.Stat(h.path(h.info + "." + ext))
				if err != nil {
					t.Fatal(err)
				}
				entry := control[ext]
				if entry.Header == nil || entry.body != body || entry.FileInfo().Mode().Perm() != src.Mode().Perm() {
					t.Errorf("incorrect control file %s, want %q mode %o", ext, body, src.Mode().Perm())
				}
			}
			bin := data["usr/bin/rsync"]
			assertRebuildPaths(t, data, "usr/", "usr/bin/", "usr/bin/rsync", "etc/", "etc/default/", conf)
			// The extra newline keeps dpkg treating the file as locally edited.
			if data[conf].body != "local edits\n\n" || bin.body != "original rsync amd64\n" {
				t.Fatalf("wrong data: %+v", data)
			}
			src, err := os.Stat(h.path("usr/bin/rsync"))
			if err != nil {
				t.Fatal(err)
			}
			ref, err := tar.FileInfoHeader(src, "")
			if err != nil {
				t.Fatal(err)
			}
			if bin.Typeflag != tar.TypeReg || bin.Mode != ref.Mode || !bin.ModTime.Equal(stamp) || bin.Uid != ref.Uid || bin.Gid != ref.Gid || (runtime.GOOS != "windows" && (bin.Uname != ref.Uname || bin.Gname != ref.Gname)) {
				t.Errorf("data metadata %+v, want ownership, mode and time from %+v", bin.Header, ref)
			}
		})
	}
}

func TestRebuildPackageIdentity(t *testing.T) {
	for _, tc := range []struct {
		p                Pkg
		multi, qualified bool
		filename         string
	}{
		{Pkg{"libssl3", "amd64", "3.0.2-0ubuntu1.10"}, true, true, "libssl3_3.0.2-0ubuntu1.10_amd64.deb"},
		{Pkg{"libssl3", "amd64", "3.0.2-0ubuntu1.10"}, true, false, "libssl3_3.0.2-0ubuntu1.10_amd64.deb"},
		{Pkg{"libssl3", "i386", "3.0.2-0ubuntu1.10"}, true, false, "libssl3_3.0.2-0ubuntu1.10_i386.deb"},
		{Pkg{"perl", "amd64", "5.34.0-3ubuntu1.2"}, false, false, "perl_5.34.0-3ubuntu1.2_amd64.deb"},
		{Pkg{"python3-jwt", "all", "2.3.0-1"}, false, false, "python3-jwt_2.3.0-1_all.deb"},
		{Pkg{"foo", "amd64", "1:2.3-1"}, false, false, "foo_1%3a2.3-1_amd64.deb"},
	} {
		t.Run(fmt.Sprintf("%s/qualified=%t", tc.filename, tc.qualified), func(t *testing.T) {
			h := newRebuildHost(t, tc.p, tc.multi)
			want := tc.p
			if tc.qualified {
				want.Name += ":" + want.Arch
				want.Arch = ""
			}
			if tc.multi {
				h.write(h.info+".postinst", "script for "+tc.p.Arch)
				if tc.p.Arch == "i386" {
					base := "var/lib/dpkg/info/libssl3:amd64"
					h.write(base+".list", "/usr/lib/amd64/libssl.so.3\n")
					h.write("usr/lib/amd64/libssl.so.3", "amd64")
					h.write(base+".md5sums", rebuildSum("usr/lib/amd64/libssl.so.3", "amd64"))
					h.write(base+".postinst", "wrong script")
					h.write("var/lib/dpkg/status", strings.ReplaceAll(h.status, "i386", "amd64")+"\n"+h.status)
				}
			}
			control, data := h.rebuilt(want, tc.filename)
			if tc.multi && control["postinst"].body != "script for "+tc.p.Arch {
				t.Error("wrong multi-arch postinst")
			}
			assertRebuildPaths(t, data, "usr/", "usr/bin/", "usr/bin/"+tc.p.Name)
			if data["usr/bin/"+tc.p.Name].body != "original "+tc.p.Name+" "+tc.p.Arch+"\n" {
				t.Errorf("wrong data for %+v", tc.p)
			}
		})
	}
}

func TestRebuildForeignArchitectureInfo(t *testing.T) {
	for _, multi := range []string{"", "foreign", "allowed"} {
		t.Run("multi-arch="+multi, func(t *testing.T) {
			h := newRebuildHost(t, Pkg{"foo", "i386", "1"}, false)
			h.binary = "foo:i386"
			if multi != "" {
				h.status += "Multi-Arch: " + multi + "\n"
				h.write("var/lib/dpkg/status", h.status)
			}
			h.write(h.info+".postinst", "unqualified script")
			control, data := h.rebuilt(h.p, "foo_1_i386.deb")
			if control["postinst"].body != "unqualified script" || data["usr/bin/foo"].body != "original foo i386\n" {
				t.Error("expected the manifest and script from foo.*")
			}
		})
	}
}

func TestRebuildListedDirectories(t *testing.T) {
	h := rsyncHost(t)
	// An upgrade may have removed this whole subtree before rollback.
	h.write(h.info+".list", "/opt/rsync/lib/tool\n/opt/rsync/lib\n/opt/rsync\n/opt/rsync/empty\n/opt\n")
	h.write("opt/rsync/lib/tool", "original")
	h.write("opt/rsync/lib/unlisted", "unrelated")
	h.write(h.info+".md5sums", rebuildSum("opt/rsync/lib/tool", "original"))
	if err := os.Mkdir(h.path("opt/rsync/empty"), 0755); err != nil {
		t.Fatal(err)
	}
	dir := h.path("opt/rsync/lib")
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(1672531200, 0)
	if err := os.Chtimes(dir, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := tar.FileInfoHeader(st, "")
	if err != nil {
		t.Fatal(err)
	}
	_, data := h.rebuilt(h.p, rsyncDeb)
	assertRebuildPaths(t, data, "opt/", "opt/rsync/", "opt/rsync/lib/", "opt/rsync/empty/", "opt/rsync/lib/tool")
	got := data["opt/rsync/lib/"]
	if got.Mode != ref.Mode || got.Uid != ref.Uid || got.Gid != ref.Gid || !got.ModTime.Equal(stamp) {
		t.Errorf("directory metadata %+v, want ownership, mode and time from %+v", got.Header, ref)
	}
}

func TestRebuildDiversions(t *testing.T) {
	for _, tc := range []struct {
		line  string
		moved bool
	}{
		{"diversion of /usr/bin/foo to /usr/bin/foo.distrib by bar", true},
		{"diversion of /usr/bin/foo to /usr/bin/foo.distrib by foo", false},
		{"local diversion of /usr/bin/foo to /usr/bin/foo.distrib", true},
	} {
		t.Run(tc.line, func(t *testing.T) {
			h := newRebuildHost(t, Pkg{"foo", "amd64", "1"}, false)
			h.diversions = tc.line + "\n"
			own, other := "usr/bin/foo", "usr/bin/foo.distrib"
			if tc.moved {
				own, other = other, own
			}
			h.write(own, "original foo amd64\n")
			h.write(other, "replacement")
			_, data := h.rebuilt(h.p, "foo_1_amd64.deb")
			assertRebuildPaths(t, data, "usr/", "usr/bin/", "usr/bin/foo")
			if data["usr/bin/foo"].body != "original foo amd64\n" {
				t.Errorf("wrong diverted data: %+v", data)
			}
		})
	}
}

// dpkg decides on the next upgrade by comparing the file on disk with the
// digest it recorded from the archive, so edits must stay recognizable.
func TestRebuildConffileDigests(t *testing.T) {
	const conf, old = "etc/default/rsync", "etc/rsync.old"
	for _, tc := range []struct{ name, disk, want string }{
		{"as shipped", "shipped\n", "shipped\n"},
		{"edited", "edited\n", "edited\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := rsyncHost(t)
			h.status = strings.TrimSuffix(h.status, "Description: fixture\n") + "Conffiles:\n" +
				fmt.Sprintf(" /%s %x\n", conf, md5.Sum([]byte("shipped\n"))) +
				" /" + old + " 0123456789abcdef0123456789abcdef obsolete\nDescription: fixture\n"
			h.write("var/lib/dpkg/status", h.status)
			h.write(h.info+".list", "/usr/bin/rsync\n/"+conf+"\n/"+old+"\n")
			h.write(h.info+".conffiles", "/"+conf+"\n")
			h.write(conf, tc.disk)
			h.write(old, "left over from an earlier version\n")
			_, data := h.rebuilt(h.p, rsyncDeb)
			assertRebuildPaths(t, data, "usr/bin/rsync", conf) // The obsolete conffile is not shipped.
			if data[conf].body != tc.want {
				t.Errorf("conffile = %q, want %q", data[conf].body, tc.want)
			}
		})
	}
}
