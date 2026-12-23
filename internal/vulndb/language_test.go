package vulndb_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/vulndb"
)

func TestLanguageData(t *testing.T) {
	src := importLayout(t)
	writeZip(t, filepath.Join(src, "osv", "npm.zip"), []zipEntry{{name: "1.json", body: osvRecord("GHSA-1", false, nil, affected("npm", "@scope/x"), affected("PyPI", "x"))}})
	s := vulndb.Store{Dir: t.TempDir()}
	for _, bad := range []string{"npm:1", "npm:", "Debian", "NuGet"} {
		if s.Import(src, []string{bad}) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := s.Import(src, []string{debian12, "npm"}); err != nil {
		t.Fatal(err)
	}
	db, _, _, err := s.LoadFor([]string{"npm"}, map[string]bool{"@scope/x": true})
	if err != nil || len(db.Lookup("npm", "@scope/x")) != 1 || len(db.Lookup("PyPI", "x")) != 0 {
		t.Errorf("npm data: %v", err)
	}
	if _, _, _, err := s.LoadFor([]string{"PyPI"}, map[string]bool{"x": true}); err == nil {
		t.Error("missing data was not reported")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "osv", "Debian.zip")); err != nil {
		t.Error(err)
	}
}
