package vulndb_test

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/vulndb"
)

const debian12 = "Debian:12"

func importEntries(t *testing.T, dir string, entries []zipEntry) vulndb.Store {
	t.Helper()
	src := importLayout(t)
	writeZip(t, filepath.Join(src, "osv", "Debian.zip"), entries)
	s := vulndb.Store{Dir: dir}
	if err := s.Import(src, []string{debian12}); err != nil {
		t.Fatal(err)
	}
	return s
}

// rewriteBucket copies the stored bucket without its index, as older versions
// stored it. change may replace the content of an entry.
func rewriteBucket(t *testing.T, s vulndb.Store, change func(name string, data []byte) (string, []byte)) {
	t.Helper()
	path := filepath.Join(s.Dir, "osv", "Debian.zip")
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		name, data := change(f.Name, data)
		if name == "" {
			continue
		}
		e, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	z.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func withoutIndex(name string, data []byte) (string, []byte) {
	if name == "index.scve" {
		return "", nil
	}
	return name, data
}

// Random revisions, withdrawals and package changes: every way to load must
// see the same records as reading the whole bucket.
func TestIndexSeesTheSameRecords(t *testing.T) {
	names := []string{"a", "b", "c", "d"}
	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 40 {
		var entries []zipEntry
		for i := range 25 {
			var hits []map[string]any
			for _, n := range names {
				if rng.IntN(3) == 0 {
					hits = append(hits, affected(debian12, n))
				}
			}
			if len(hits) == 0 {
				hits = []map[string]any{affected(debian12, "other")}
			}
			body := osvRecord(fmt.Sprintf("ID-%d", rng.IntN(15)), rng.IntN(6) == 0, nil, hits...)
			body = strings.Replace(body, "2026-12-10", fmt.Sprintf("2026-12-%02d", 1+rng.IntN(9)), 1)
			entries = append(entries, zipEntry{name: fmt.Sprintf("%d.json", i), body: body})
		}
		s := importEntries(t, t.TempDir(), entries)
		full, _, _, err := s.Load([]string{debian12})
		if err != nil {
			t.Fatal(err)
		}
		check := func(how string) {
			t.Helper()
			for _, set := range []map[string]bool{{"a": true}, {"b": true, "d": true}, {"missing": true}} {
				db, _, _, err := s.LoadFor([]string{debian12}, set)
				if err != nil {
					t.Fatal(err)
				}
				for name := range set {
					if got, want := db.Lookup(debian12, name), full.Lookup(debian12, name); !reflect.DeepEqual(got, want) {
						t.Fatalf("round %d, %s, %s: got %v, want %v", round, how, name, ids(got), ids(want))
					}
				}
			}
		}
		check("index")
		rewriteBucket(t, s, withoutIndex)
		check("bucket of an older version")
	}
}

// Only the records of the requested packages are decoded.
func TestIndexSkipsOtherRecords(t *testing.T) {
	s := importEntries(t, t.TempDir(), []zipEntry{
		{name: "1.json", body: osvRecord("A", false, nil, affected(debian12, "glibc"))},
		{name: "2.json", body: osvRecord("B", false, nil, affected(debian12, "other"))},
	})
	rewriteBucket(t, s, func(name string, data []byte) (string, []byte) {
		if name == "2.json" {
			return name, []byte("not JSON")
		}
		return name, data
	})
	load := func(names ...string) error {
		set := map[string]bool{}
		for _, n := range names {
			set[n] = true
		}
		_, _, _, err := s.LoadFor([]string{debian12}, set)
		return err
	}
	if err := load("glibc"); err != nil {
		t.Errorf("glibc: %v", err)
	}
	if load("other") == nil {
		t.Error("a damaged record of a requested package was accepted")
	}
	if load() == nil {
		t.Error("an empty set must still validate every record")
	}
}

func TestIndexFollowsNewData(t *testing.T) {
	dir := t.TempDir()
	for i, id := range []string{"A", "B", "C"} {
		s := importEntries(t, dir, []zipEntry{
			{name: "0.json", body: osvRecord("OTHER", false, nil, affected(debian12, "other"))},
			{name: "1.json", body: osvRecord(id, false, nil, affected(debian12, "glibc"))},
		}[1-min(i, 1):])
		db, _, _, err := s.LoadFor([]string{debian12}, map[string]bool{"glibc": true})
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(db.Lookup(debian12, "glibc")); !reflect.DeepEqual(got, []string{id}) {
			t.Errorf("after import %d: got %v, want %s", i+1, got, id)
		}
	}
}

// An index that does not fit its bucket is ignored.
func TestIndexThatDoesNotFit(t *testing.T) {
	for what, index := range map[string]string{
		"not JSON":      `{`,
		"other count":   `{"records":1,"names":{}}`,
		"outside":       `{"records":2,"names":{"glibc":[7]}}`,
		"negative":      `{"records":2,"repeated":[-1],"names":{}}`,
		"without names": `{"records":2}`,
	} {
		s := importEntries(t, t.TempDir(), []zipEntry{
			{name: "1.json", body: osvRecord("A", false, nil, affected(debian12, "other"))},
			{name: "2.json", body: osvRecord("B", false, nil, affected(debian12, "glibc"))},
		})
		rewriteBucket(t, s, func(name string, data []byte) (string, []byte) {
			if name == "index.scve" {
				return name, []byte(index)
			}
			return name, data
		})
		db, _, _, err := s.LoadFor([]string{debian12}, map[string]bool{"glibc": true})
		if err != nil {
			t.Errorf("%s: %v", what, err)
		} else if got := ids(db.Lookup(debian12, "glibc")); !reflect.DeepEqual(got, []string{"B"}) {
			t.Errorf("%s: got %v", what, got)
		}
	}
}

// Set SCVE_REAL_VULNDB and SCVE_REAL_ROOT to compare real data of a host.
func TestIndexWithRealData(t *testing.T) {
	dir, root := os.Getenv("SCVE_REAL_VULNDB"), os.Getenv("SCVE_REAL_ROOT")
	if dir == "" || root == "" {
		t.Skip("no real data")
	}
	var list io.Reader
	if f, err := os.Open(filepath.Join(root, "rpm-qa.txt")); err == nil {
		defer f.Close()
		list = f
	}
	info, pkgs, err := inventory.Collect(root, list)
	if err != nil {
		t.Fatal(err)
	}
	eco, _ := info.Ecosystem()
	bucket, _, _ := strings.Cut(eco, ":")
	src := importLayout(t)
	copyFile(t, filepath.Join(dir, "osv", bucket+".zip"), filepath.Join(src, "osv", bucket+".zip"))
	s := vulndb.Store{Dir: t.TempDir()}
	if err := s.Import(src, []string{eco}); err != nil {
		t.Fatal(err)
	}
	full, _, _, err := s.Load([]string{eco})
	if err != nil {
		t.Fatal(err)
	}
	some, _, _, err := s.LoadFor([]string{eco}, inventory.PackageNames(pkgs))
	if err != nil {
		t.Fatal(err)
	}
	want, err := match.Match(info, pkgs, full, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := match.Match(info, pkgs, some, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]match.Finding{got, want} {
		for i := range list {
			list[i].Due = list[0].Due
		}
	}
	if len(want) == 0 || len(got) != len(want) {
		t.Fatalf("%d findings, want %d", len(got), len(want))
	}
	for i := range got {
		got[i].Due = want[i].Due
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Fatalf("got %+v, want %+v", got[i], want[i])
		}
	}
	t.Logf("%s: %d findings are the same", info.PrettyName, len(got))
}
