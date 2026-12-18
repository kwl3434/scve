package vulndb_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

const ubuntuRelease = "Ubuntu:22.04:LTS"

func syntheticBucket(t testing.TB, count int) (vulndb.Store, vulndb.Store) {
	t.Helper()
	old := vulndb.Store{Dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(old.Dir, "osv"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kev.json", "epss.csv"} {
		copyFile(t, filepath.Join(rootTestdata, "feeds", name), filepath.Join(old.Dir, name))
	}
	if err := os.WriteFile(filepath.Join(old.Dir, "meta.json"), []byte(`{"files":{"osv/Ubuntu.zip":{"releases":["Ubuntu:22.04:LTS"]}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	padding := strings.Repeat("unused", 1<<15)
	entries := make([]zipEntry, count)
	for i := range entries {
		entries[i] = zipEntry{name: fmt.Sprintf("%d.json", i), body: fmt.Sprintf(`{
 "id":"USN-%[1]d","modified":"2026-01-01T00:00:00Z",
 "aliases":["CVE-2026-1001"],"upstream":["CVE-2026-1002"],
 "details":"%[2]s","references":[{"url":"unused"}],"related":["unused"],
 "database_specific":{"cvss":5,"cvss_score":"6","cvss_base_score":7,"CVSS":10,"vendor":"%[2]s"},
 "severity":[{"type":"CVSS_V3","score":"6.5"}],
 "affected":[{"package":{"name":"glibc","ecosystem":"Ubuntu:22.04:LTS","purl":"unused"},
 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}],
 "versions":["3.0"],"severity":[{"type":"CVSS_V3","score":"5.5"}],
 "database_specific":{"cvss_v3":"8","cvss3_score":8.1,"cvss_v3_score":9.2,"vendor":"%[2]s"},
 "ecosystem_specific":{"vendor":"%[2]s"}}]}`, i, padding)}
	}
	writeZip(t, filepath.Join(old.Dir, "osv", "Ubuntu.zip"), entries)
	slim := vulndb.Store{Dir: t.TempDir()}
	if err := slim.Import(old.Dir, []string{ubuntuRelease}); err != nil {
		t.Fatal(err)
	}
	return old, slim
}

func TestCompactBucket(t *testing.T) {
	const count = 12
	old, slim := syntheticBucket(t, count)
	z, err := zip.OpenReader(filepath.Join(slim.Dir, "osv", "Ubuntu.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if len(z.File) != count {
		t.Fatalf("stored %d entries", len(z.File))
	}
	var total uint64
	for _, f := range z.File {
		total += f.UncompressedSize64
		data, err := fs.ReadFile(z, f.Name)
		if err != nil || len(data) > 1024 || bytes.Contains(data, []byte("unused")) {
			t.Fatalf("%s: size %d, error %v", f.Name, len(data), err)
		}
	}
	t.Logf("%d compact records, %d uncompressed bytes", count, total)
	load := func(s vulndb.Store) ([]vulndb.Vuln, []match.Finding) {
		db, _, _, err := s.Load([]string{ubuntuRelease})
		if err != nil {
			t.Fatal(err)
		}
		records := db.Lookup(ubuntuRelease, "glibc")
		if len(records) != count || len(records[0].DatabaseSpecific) != 3 || records[0].DatabaseSpecific["cvss"] != "5" || len(records[0].Affected[0].DatabaseSpecific) != 3 {
			t.Fatal("missing records or CVSS keys")
		}
		findings, err := match.Match(inventory.OS{ID: "ubuntu", VersionID: "22.04"}, []inventory.Package{{Name: "glibc", Version: "1.0"}}, db, nil, nil)
		if err != nil || len(findings) != 2 {
			t.Fatalf("findings %v, error %v", findings, err)
		}
		for i, f := range findings {
			if f.ID != fmt.Sprintf("CVE-2026-100%d", i+1) || f.FixedVersion != "2.0" || f.Priority != "high" || len(f.Advisories) != count {
				t.Fatalf("unexpected finding %+v", f)
			}
			findings[i].Due = time.Time{} // Match uses the current clock.
		}
		return records, findings
	}
	before, want := load(old)
	after, got := load(slim)
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(want, got) {
		t.Fatal("compaction changed matching inputs or findings")
	}
}

func BenchmarkCompactLoad(b *testing.B) {
	_, s := syntheticBucket(b, 32)
	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := s.Load([]string{ubuntuRelease}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUpdateSlimsPreviouslyStoredBucket(t *testing.T) {
	old, _ := syntheticBucket(t, 4)
	origZip, err := os.ReadFile(filepath.Join(old.Dir, "osv", "Ubuntu.zip"))
	if err != nil {
		t.Fatal(err)
	}
	// Fake transport serving the uncompacted Ubuntu bucket over HTTPS.
	ft := newFake(t)
	ft.osvZip = origZip
	ubuntuFT := &ubuntuFakeTransport{fakeTransport: ft}
	// Load works on the old, uncompacted bucket first.
	beforeDB, _, _, err := old.Load([]string{ubuntuRelease})
	if err != nil {
		t.Fatalf("Load old bucket: %v", err)
	}
	if err := old.Update(context.Background(), &http.Client{Transport: ubuntuFT}, []string{ubuntuRelease}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	info, err := os.Stat(filepath.Join(old.Dir, "osv", "Ubuntu.zip"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= int64(len(origZip)) {
		t.Fatalf("updated bucket did not shrink: got %d bytes, was %d", info.Size(), len(origZip))
	}
	afterDB, _, _, err := old.Load([]string{ubuntuRelease})
	if err != nil {
		t.Fatalf("Load slimmed bucket: %v", err)
	}
	if !reflect.DeepEqual(beforeDB.Lookup(ubuntuRelease, "glibc"), afterDB.Lookup(ubuntuRelease, "glibc")) {
		t.Fatal("Update compaction changed loaded records")
	}
}

type ubuntuFakeTransport struct {
	*fakeTransport
}

func (u *ubuntuFakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/Ubuntu/all.zip") {
		cloned := req.Clone(req.Context())
		cloned.URL.Path = strings.TrimSuffix(req.URL.Path, "/Ubuntu/all.zip") + "/Debian/all.zip"
		return u.fakeTransport.RoundTrip(cloned)
	}
	return u.fakeTransport.RoundTrip(req)
}

func TestDatabaseScoresEdgeCases(t *testing.T) {
	db := vulndb.New()
	padding := strings.Repeat("unused", 1<<14)
	// Large nested metadata with no CVSS keys (fast-path skip), plus non-scalar CVSS values and escaped key.
	recs := []string{
		fmt.Sprintf(`{"id":"OSV-FAST","database_specific":{"binaries":{"a":"%s"}},"affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"pkg1"},"database_specific":{"binaries":{"b":"%s"},"note":"mentions cvss in prose"}}]}`, padding, padding),
		`{"id":"OSV-EDGE","database_specific":{"cvss":{"score":9.8},"cvss_score":null,"cvss_base_score":true,"cvss_v3":[9.8],"\u0063vss3_score":"8.4","cvss_v3_score":9.1},"affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"pkg2"}}]}`,
	}
	for _, r := range recs {
		if err := db.AddOSV(strings.NewReader(r)); err != nil {
			t.Fatalf("AddOSV: %v", err)
		}
	}
	if vs := db.Lookup(ubuntuRelease, "pkg1"); len(vs) != 1 || len(vs[0].DatabaseSpecific) != 0 || len(vs[0].Affected[0].DatabaseSpecific) != 0 {
		t.Fatalf("unexpected scores for pkg1: %+v", vs)
	}
	vs := db.Lookup(ubuntuRelease, "pkg2")
	want := vulndb.DatabaseScores{"cvss3_score": "8.4", "cvss_v3_score": "9.1"}
	if len(vs) != 1 || !reflect.DeepEqual(vs[0].DatabaseSpecific, want) {
		t.Fatalf("pkg2 DatabaseSpecific = %+v, want %+v", vs, want)
	}
}
