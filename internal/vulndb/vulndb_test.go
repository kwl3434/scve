package vulndb_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/kwl3434/scve/internal/vulndb"
)

var rootTestdata = filepath.Join("..", "..", "testdata")

// osvRecord builds a minimal OSV record in the real schema.
func osvRecord(id string, withdrawn bool, aliases []string, affected ...map[string]any) string {
	rec := map[string]any{
		"schema_version": "1.6.0",
		"id":             id,
		"modified":       "2026-12-10T00:00:00Z",
		"published":      "2026-12-09T00:00:00Z",
		"aliases":        aliases,
		"affected":       affected,
	}
	if withdrawn {
		rec["withdrawn"] = "2026-12-11T00:00:00Z"
	}
	b, err := json.Marshal(rec)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func affected(eco, name string, events ...map[string]string) map[string]any {
	return map[string]any{
		"package": map[string]string{"ecosystem": eco, "name": name},
		"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": events}},
	}
}

func ev(k, v string) map[string]string { return map[string]string{k: v} }

func ids(vs []vulndb.Vuln) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.ID)
	}
	sort.Strings(out)
	return out
}

func mustAdd(t *testing.T, db *vulndb.DB, rec string) {
	t.Helper()
	if err := db.AddOSV(strings.NewReader(rec)); err != nil {
		t.Fatalf("AddOSV: %v", err)
	}
}

func TestLookupExactEcosystemRelease(t *testing.T) {
	db := vulndb.New()
	mustAdd(t, db, osvRecord("DSA-1-1", false, []string{"CVE-2026-0001"},
		affected("Debian:12", "glibc", ev("introduced", "0"), ev("fixed", "2.36-9+deb12u8"))))
	mustAdd(t, db, osvRecord("DSA-2-1", false, nil,
		affected("Debian:11", "glibc", ev("introduced", "0"), ev("fixed", "2.31-13+deb11u9"))))
	mustAdd(t, db, osvRecord("DEBIAN-CVE-2026-0003", false, nil,
		affected("Debian", "glibc", ev("introduced", "0"), ev("fixed", "2.40-1"))))
	// One record with entries for two releases is returned for the matching one.
	mustAdd(t, db, osvRecord("DSA-4-1", false, nil,
		affected("Debian:11", "glibc", ev("introduced", "0"), ev("fixed", "2.31-13+deb11u10")),
		affected("Debian:12", "glibc", ev("introduced", "0"), ev("fixed", "2.36-9+deb12u9"))))
	mustAdd(t, db, osvRecord("USN-5-1", false, nil,
		affected("Ubuntu:22.04:LTS", "glibc", ev("introduced", "0"), ev("fixed", "2.35-0ubuntu3.10"))))

	cases := []struct {
		eco, name string
		want      string
	}{
		{"Debian:12", "glibc", "DSA-1-1,DSA-4-1"},
		{"Debian:11", "glibc", "DSA-2-1,DSA-4-1"},
		{"Debian:13", "glibc", ""},
		{"Debian:12", "libc6", ""},
		{"Debian:12", "GLIBC", ""},
		{"Ubuntu:22.04:LTS", "glibc", "USN-5-1"},
		{"Ubuntu:22.04", "glibc", ""},
		{"Ubuntu:20.04:LTS", "glibc", ""},
	}
	for _, c := range cases {
		got := strings.Join(ids(db.Lookup(c.eco, c.name)), ",")
		if got != c.want {
			t.Errorf("Lookup(%q, %q) = [%s], want [%s]", c.eco, c.name, got, c.want)
		}
	}
}

func TestLookupReturnsAliases(t *testing.T) {
	db := vulndb.New()
	mustAdd(t, db, osvRecord("DSA-1-1", false, []string{"CVE-2026-0002", "CVE-2026-0001"},
		affected("Debian:12", "glibc", ev("introduced", "0"), ev("fixed", "2.36-9+deb12u8"))))
	vs := db.Lookup("Debian:12", "glibc")
	if len(vs) != 1 {
		t.Fatalf("got %d records", len(vs))
	}
	al := append([]string(nil), vs[0].Aliases...)
	sort.Strings(al)
	if strings.Join(al, ",") != "CVE-2026-0001,CVE-2026-0002" {
		t.Errorf("Aliases = %v", vs[0].Aliases)
	}
}

func TestAddOSVWithdrawnIgnored(t *testing.T) {
	db := vulndb.New()
	mustAdd(t, db, osvRecord("DEBIAN-CVE-2026-0009", true, nil,
		affected("Debian:12", "zlib", ev("introduced", "0"), ev("fixed", "1:1.3-1"))))
	if got := db.Lookup("Debian:12", "zlib"); len(got) != 0 {
		t.Errorf("withdrawn record returned: %v", ids(got))
	}
}

func TestAddOSVInvalidJSON(t *testing.T) {
	db := vulndb.New()
	if err := db.AddOSV(strings.NewReader(`{"id": "X", "affected": [`)); err == nil {
		t.Error("want error for truncated JSON")
	}
}

func TestAddOSVFixtureRecords(t *testing.T) {
	db := vulndb.New()
	for _, bucket := range []string{"Debian", "Ubuntu", "Rocky Linux"} {
		files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", bucket, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no fixtures for %s: %v", bucket, err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AddOSV(bytes.NewReader(b)); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
		}
	}
	cases := []struct{ eco, name, want string }{
		{"Debian:12", "glibc", "DSA-9101-1"},
		{"Debian:12", "zlib", "DSA-9103-1"}, // DEBIAN-CVE-2026-90040 is withdrawn
		{"Debian:12", "bash", ""},           // DSA-9102-1 is Debian:11
		{"Debian:11", "bash", "DSA-9102-1"},
		{"Ubuntu:22.04:LTS", "sudo", "USN-9204-1"},
		{"Ubuntu:22.04:LTS", "openssl", "USN-9202-1"},
		{"Rocky Linux:9", "openssl", "RLSA-2026:9101"},
		{"Rocky Linux:9", "sudo", ""},
		{"AlmaLinux:9", "sudo", "ALSA-2026:9104"},
	}
	for _, c := range cases {
		if got := strings.Join(ids(db.Lookup(c.eco, c.name)), ","); got != c.want {
			t.Errorf("Lookup(%q, %q) = [%s], want [%s]", c.eco, c.name, got, c.want)
		}
	}
}

type zipEntry struct {
	name    string
	body    string
	symlink bool
}

func writeZip(t testing.TB, path string, entries []zipEntry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.symlink {
			h.SetMode(os.ModeSymlink | 0o777)
		} else {
			h.SetMode(0o644)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

var glibcRec = osvRecord("DSA-1-1", false, []string{"CVE-2026-0001"},
	affected("Debian:12", "glibc", ev("introduced", "0"), ev("fixed", "2.36-9+deb12u8")))
var opensslRec = osvRecord("DSA-2-1", false, []string{"CVE-2026-0002"},
	affected("Debian:12", "openssl", ev("introduced", "0"), ev("fixed", "3.0.13-1~deb12u1")))

func TestImportZip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "all.zip")
	writeZip(t, p, []zipEntry{
		{name: "DSA-1-1.json", body: glibcRec},
		{name: "DSA-2-1.json", body: opensslRec},
		{name: "README.txt", body: "not a record"},
	})
	db := vulndb.New()
	if err := db.ImportZip(p); err != nil {
		t.Fatal(err)
	}
	if got := ids(db.Lookup("Debian:12", "glibc")); strings.Join(got, ",") != "DSA-1-1" {
		t.Errorf("glibc: %v", got)
	}
	if got := ids(db.Lookup("Debian:12", "openssl")); strings.Join(got, ",") != "DSA-2-1" {
		t.Errorf("openssl: %v", got)
	}
}

func TestImportZipMissingFile(t *testing.T) {
	if err := vulndb.New().ImportZip(filepath.Join(t.TempDir(), "nope.zip")); err == nil {
		t.Error("want error for a missing file")
	}
}

func TestImportZipRejectsUnsafeEntries(t *testing.T) {
	cases := []zipEntry{
		{name: "../../etc/x.json", body: glibcRec},
		{name: "/abs.json", body: glibcRec},
		{name: `C:\x.json`, body: glibcRec},
		{name: `a/..\..\x.json`, body: glibcRec},
		{name: "link.json", body: "/etc/passwd", symlink: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "all.zip")
			writeZip(t, p, []zipEntry{{name: "DSA-2-1.json", body: opensslRec}, c})
			if err := vulndb.New().ImportZip(p); err == nil {
				t.Errorf("ImportZip accepted unsafe entry %q", c.name)
			}
		})
	}
}

func TestLoadKEV(t *testing.T) {
	f, err := os.Open(filepath.Join(rootTestdata, "feeds", "kev.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	kev, err := vulndb.LoadKEV(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(kev) != 4 {
		t.Errorf("len = %d, want 4", len(kev))
	}
	want := map[string]vulndb.KEV{
		"CVE-2021-44228": {DateAdded: "2021-12-10", DueDate: "2021-12-24", Ransomware: "Known"},
		"CVE-2026-90002": {DateAdded: "2026-12-15", DueDate: "2027-01-05", Ransomware: "Unknown"},
		"CVE-2026-91002": {DateAdded: "2026-12-16", DueDate: "2027-01-06", Ransomware: "Known"},
		"CVE-2026-92002": {DateAdded: "2026-12-17", DueDate: "2027-01-07", Ransomware: "Unknown"},
	}
	for id, w := range want {
		if got, ok := kev[id]; !ok || got != w {
			t.Errorf("kev[%s] = %+v, %v; want %+v", id, got, ok, w)
		}
	}
}

func TestLoadKEVInvalid(t *testing.T) {
	if _, err := vulndb.LoadKEV(strings.NewReader(`{"vulnerabilities": [`)); err == nil {
		t.Error("want error")
	}
}

func TestLoadEPSSWithCommentLine(t *testing.T) {
	f, err := os.Open(filepath.Join(rootTestdata, "feeds", "epss.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := vulndb.LoadEPSS(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 12 {
		t.Errorf("len = %d, want 12", len(m))
	}
	want := map[string]float64{
		"CVE-2021-44228": 0.944,
		"CVE-2026-90002": 0.5,
		"CVE-2026-90010": 0.15,
		"CVE-2026-92002": 0.001,
	}
	for id, w := range want {
		if got := m[id]; got != w {
			t.Errorf("epss[%s] = %v, want %v", id, got, w)
		}
	}
}

func TestLoadEPSSWithoutCommentLine(t *testing.T) {
	m, err := vulndb.LoadEPSS(strings.NewReader("cve,epss,percentile\nCVE-2026-0001,0.10000,0.90000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m["CVE-2026-0001"] != 0.1 || len(m) != 1 {
		t.Errorf("got %v", m)
	}
}

// --- Store ---

func copyFile(t testing.TB, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// bucketZip zips testdata/osv/<bucket>/*.json the way OSV's all.zip is laid out (flat).
func bucketZip(t *testing.T, bucket string) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", bucket, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures for %s", bucket)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		w, err := zw.Create(filepath.Base(f))
		if err != nil {
			t.Fatal(err)
		}
		w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// importLayout builds the documented Store layout: osv/<bucket>.zip, kev.json, epss.csv.
// The file name uses the OSV bucket name ("Debian"), since ':' cannot appear in Windows file names.
func importLayout(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osv", "Debian.zip"), bucketZip(t, "Debian"), 0o644); err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(rootTestdata, "feeds", "kev.json"), filepath.Join(dir, "kev.json"))
	copyFile(t, filepath.Join(rootTestdata, "feeds", "epss.csv"), filepath.Join(dir, "epss.csv"))
	return dir
}

func checkLoaded(t *testing.T, s vulndb.Store) {
	t.Helper()
	db, kev, epss, err := s.Load([]string{"Debian:12"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := strings.Join(ids(db.Lookup("Debian:12", "glibc")), ","); got != "DSA-9101-1" {
		t.Errorf("Lookup glibc = [%s]", got)
	}
	if _, ok := kev["CVE-2026-90002"]; !ok {
		t.Errorf("KEV missing CVE-2026-90002")
	}
	if epss["CVE-2026-90010"] != 0.15 {
		t.Errorf("EPSS CVE-2026-90010 = %v", epss["CVE-2026-90010"])
	}
	if _, err := s.Status(); err != nil {
		t.Errorf("Status: %v", err)
	}
}

func TestStoreImportDirectory(t *testing.T) {
	src := importLayout(t)
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(src, []string{"Debian:12"}); err != nil {
		t.Fatal(err)
	}
	checkLoaded(t, s)
}

func zipDir(t *testing.T, dir, out string, extra ...zipEntry) {
	t.Helper()
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	err = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		w, err := zw.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range extra {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, e.body)
	}
	zw.Close()
	f.Close()
}

func TestStoreImportZip(t *testing.T) {
	src := importLayout(t)
	z := filepath.Join(t.TempDir(), "scve-data.zip")
	zipDir(t, src, z)
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(z, []string{"Debian:12"}); err != nil {
		t.Fatal(err)
	}
	checkLoaded(t, s)
}

func TestStoreImportZipRejectsSlip(t *testing.T) {
	src := importLayout(t)
	z := filepath.Join(t.TempDir(), "scve-data.zip")
	zipDir(t, src, z, zipEntry{name: "../escape.json", body: "{}"})
	s := vulndb.Store{Dir: filepath.Join(t.TempDir(), "data")}
	if err := s.Import(z, []string{"Debian:12"}); err == nil {
		t.Error("Import accepted a zip with a ../ entry")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.Dir), "escape.json")); err == nil {
		t.Error("escape.json was written outside the data dir")
	}
}

// fakeTransport answers the real feed URLs from fixtures, so Update runs without network access.
type fakeTransport struct {
	t      *testing.T
	osvZip []byte
	kev    []byte
	epssGz []byte
	fail   bool

	mu   sync.Mutex
	urls []string
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.urls = append(f.urls, req.URL.String())
	f.mu.Unlock()
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		f.t.Errorf("non-HTTPS request: %s", req.URL)
		return nil, fmt.Errorf("refusing %s", req.URL)
	}
	resp := func(code int, body []byte) (*http.Response, error) {
		return &http.Response{
			StatusCode:    code,
			Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
			Header:        http.Header{},
			Body:          io.NopCloser(bytes.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
			Proto:         "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		}, nil
	}
	if f.fail {
		return resp(http.StatusInternalServerError, []byte("boom"))
	}
	p := req.URL.Path
	switch {
	case strings.Contains(req.URL.Host, "storage.googleapis.com") && strings.HasSuffix(p, "/Debian/all.zip"):
		return resp(http.StatusOK, f.osvZip)
	case req.URL.Host == "www.cisa.gov" && strings.HasSuffix(p, "/known_exploited_vulnerabilities.json"):
		return resp(http.StatusOK, f.kev)
	case strings.Contains(p, "epss") && strings.HasSuffix(p, ".csv.gz"):
		return resp(http.StatusOK, f.epssGz)
	}
	return resp(http.StatusNotFound, nil)
}

func newFake(t *testing.T) *fakeTransport {
	kev, err := os.ReadFile(filepath.Join(rootTestdata, "feeds", "kev.json"))
	if err != nil {
		t.Fatal(err)
	}
	csv, err := os.ReadFile(filepath.Join(rootTestdata, "feeds", "epss.csv"))
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(csv)
	zw.Close()
	return &fakeTransport{t: t, osvZip: bucketZip(t, "Debian"), kev: kev, epssGz: gz.Bytes()}
}

func TestStoreUpdate(t *testing.T) {
	ft := newFake(t)
	s := vulndb.Store{Dir: t.TempDir()}
	client := &http.Client{Transport: ft}
	if err := s.Update(context.Background(), client, []string{"Debian:12"}); err != nil {
		t.Fatalf("Update: %v (requests: %v)", err, ft.urls)
	}
	checkLoaded(t, s)
	var sawOSV, sawKEV, sawEPSS bool
	for _, u := range ft.urls {
		switch {
		case strings.HasSuffix(u, "/Debian/all.zip"):
			sawOSV = true
		case strings.HasSuffix(u, "known_exploited_vulnerabilities.json"):
			sawKEV = true
		case strings.HasSuffix(u, ".csv.gz"):
			sawEPSS = true
		}
	}
	if !sawOSV || !sawKEV || !sawEPSS {
		t.Errorf("requests %v: osv=%v kev=%v epss=%v", ft.urls, sawOSV, sawKEV, sawEPSS)
	}
}

// A failed update must leave the previous data usable (temp file, then rename).
func TestStoreUpdateFailureKeepsOldData(t *testing.T) {
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(importLayout(t), []string{"Debian:12"}); err != nil {
		t.Fatal(err)
	}
	ft := newFake(t)
	ft.fail = true
	if err := s.Update(context.Background(), &http.Client{Transport: ft}, []string{"Debian:12"}); err == nil {
		t.Fatal("Update succeeded although every request returned 500")
	}
	checkLoaded(t, s)
}

func TestStoreUpdateCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Update(ctx, &http.Client{Transport: newFake(t)}, []string{"Debian:12"}); err == nil {
		t.Error("Update with a canceled context returned nil")
	}
}

func TestReleaseStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "all.zip")
	old := affected("Debian:11", "glibc")
	writeZip(t, path, []zipEntry{
		{name: "mixed.json", body: osvRecord("mixed", false, nil, old, affected("Debian:12", "glibc"))},
		{name: "old.json", body: osvRecord("old", false, nil, old)},
	})
	ft := newFake(t)
	var err error
	ft.osvZip, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	releases := []string{"Debian:12"}
	for _, mode := range []string{"update", "raw", "layout"} {
		t.Run(mode, func(t *testing.T) {
			s := vulndb.Store{Dir: t.TempDir()}
			switch mode {
			case "update":
				err = s.Update(context.Background(), &http.Client{Transport: ft}, releases)
			case "raw":
				if err := s.Import(importLayout(t), releases); err != nil {
					t.Fatal(err)
				}
				err = s.Import(path, releases)
			case "layout":
				src := vulndb.Store{Dir: t.TempDir()}
				if err := src.Update(context.Background(), &http.Client{Transport: ft}, []string{"Debian:11", "Debian:12"}); err != nil {
					t.Fatal(err)
				}
				err = s.Import(src.Dir, releases)
			}
			if err != nil {
				t.Fatal(err)
			}
			z, err := zip.OpenReader(filepath.Join(s.Dir, "osv", "Debian.zip"))
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			if len(z.File) != 2 || z.File[0].Name != "mixed.json" || z.File[1].Name != "index.scve" {
				t.Fatal("expected only mixed.json and the index")
			}
			db, _, _, err := s.Load(releases)
			if err != nil {
				t.Fatal(err)
			}
			vs := db.Lookup("Debian:12", "glibc")
			if len(vs) != 1 || len(vs[0].Affected) != 1 || len(db.Lookup("Debian:11", "glibc")) != 0 {
				t.Fatalf("unexpected affected packages: %+v", vs)
			}
			if _, _, _, err := s.Load([]string{"Debian:11"}); err == nil || !strings.Contains(err.Error(), "scve db update") {
				t.Fatalf("missing release hint: %v", err)
			}
		})
	}
}

func TestImportRedHatStreams(t *testing.T) {
	const base = "Red Hat:enterprise_linux:9"
	path := filepath.Join(t.TempDir(), "all.zip")
	writeZip(t, path, []zipEntry{{name: "rh.json", body: osvRecord("rh", false, nil,
		affected(base+"::baseos", "pkg"), affected(base+":variant", "pkg"), affected(base+"0::baseos", "pkg"))}})
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(path, []string{base}); err != nil {
		t.Fatal(err)
	}
	db := vulndb.New()
	if err := db.ImportZip(filepath.Join(s.Dir, "osv", "Red Hat.zip")); err != nil {
		t.Fatal(err)
	}
	if vs := db.Lookup(base+"::baseos", "pkg"); len(vs) != 1 || len(vs[0].Affected) != 1 {
		t.Fatalf("unexpected stream filter: %+v", vs)
	}
}

func TestOversizedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "all.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("large.json")
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for range 65 {
		if _, err := w.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(path, []string{"Debian:12"}); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Fatalf("missing entry limit error: %v", err)
	}
}
