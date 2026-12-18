package match_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/inventory"
	"github.com/kwl3434/scve/internal/vulndb"
)

var rootTestdata = filepath.Join("..", "..", "testdata")

func loadFeeds(t *testing.T) (map[string]vulndb.KEV, map[string]float64) {
	t.Helper()
	kf, err := os.Open(filepath.Join(rootTestdata, "feeds", "kev.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer kf.Close()
	kev, err := vulndb.LoadKEV(kf)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := os.Open(filepath.Join(rootTestdata, "feeds", "epss.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()
	epss, err := vulndb.LoadEPSS(ef)
	if err != nil {
		t.Fatal(err)
	}
	return kev, epss
}

func loadBucket(t *testing.T, bucket string) *vulndb.DB {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(rootTestdata, "osv", bucket, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no OSV fixtures for %s", bucket)
	}
	db := vulndb.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddOSV(bytes.NewReader(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	return db
}

func collectHost(t *testing.T, host string) (inventory.OS, []inventory.Package) {
	t.Helper()
	root := filepath.Join(rootTestdata, "hosts", host)
	var o inventory.OS
	var pkgs []inventory.Package
	var err error
	if list := filepath.Join(root, "rpm-qa.txt"); fileExists(list) {
		f, ferr := os.Open(list)
		if ferr != nil {
			t.Fatal(ferr)
		}
		defer f.Close()
		o, pkgs, err = inventory.Collect(root, f)
	} else {
		o, pkgs, err = inventory.Collect(root, nil)
	}
	if err != nil {
		t.Fatalf("Collect(%s): %v", host, err)
	}
	return o, pkgs
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
