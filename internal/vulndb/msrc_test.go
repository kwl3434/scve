package vulndb

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

const monthNov = `{"ProductTree":{"FullProductName":[
 {"ProductID":"1","Value":"Windows Server 2022"},{"ProductID":"2","Value":"Windows Server 2022 (Server Core installation)"},
 {"ProductID":"3","Value":"Windows Server 2025"},{"ProductID":"4","Value":"Windows 11 Version 24H2 for x64-based Systems"},
 {"ProductID":"5","Value":"Microsoft .NET Framework 4.8 on Windows Server 2022"}]},
 "Vulnerability":[
 {"CVE":"CVE-2026-0001","Title":{"Value":"Kernel"},"CVSSScoreSets":[{"BaseScore":7.8,"Vector":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H","ProductID":["1"]},{"BaseScore":9.9,"Vector":"other","ProductID":["4"]}],
  "Remediations":[
   {"Type":2,"SubType":"Security Update","FixedBuild":"10.0.20348.100","Description":{"Value":"5000100"},"ProductID":["1","2"]},
   {"Type":2,"SubType":"Security Update","FixedBuild":"10.0.26100.200","Description":{"Value":"5000200"},"ProductID":["3","4"]},
   {"Type":2,"SubType":"Security Hotpatch Update","FixedBuild":"10.0.26100.150","Description":{"Value":"5000150"},"ProductID":["3"]},
   {"Type":3,"FixedBuild":"","Description":{"Value":"x"},"ProductID":["1"]}]},
 {"CVE":"CVE-2026-0002","Remediations":[{"Type":2,"SubType":"Security Update","FixedBuild":"10.0.26100.200","Description":{"Value":"5000200"},"ProductID":["4"]}]},
 {"CVE":"CVE-2026-0003","Remediations":[{"Type":2,"SubType":"Security Update","FixedBuild":"4.8.4813.0","Description":{"Value":"5000300"},"ProductID":["5"]}]},
 {"CVE":"CVE-2026-0004","Remediations":[{"Type":2,"SubType":"Servicing Stack Update","FixedBuild":"10.0.20348.99","Description":{"Value":"5000400"},"ProductID":["1"]}]},
 {"CVE":"ADV990001","Remediations":[{"Type":2,"SubType":"Security Update","FixedBuild":"10.0.20348.100","Description":{"Value":"5000100"},"ProductID":["1"]}]}]}`

// December completes the fix of CVE-2026-0001 for Windows Server 2022.
const monthDec = `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server 2022"}]},
 "Vulnerability":[{"CVE":"CVE-2026-0001","Remediations":[{"Type":2,"SubType":"Security Update","FixedBuild":"10.0.20348.300","Description":{"Value":"KB5000500"},"ProductID":["1"]}]}]}`

// The months are downloaded in parallel.
func fakeMSRC(t *testing.T, decRevision int, asked *[]string) func(context.Context, string, any) error {
	var mu sync.Mutex
	return func(_ context.Context, path string, v any) error {
		if path != "updates" {
			mu.Lock()
			*asked = append(*asked, path)
			mu.Unlock()
		}
		return json.Unmarshal([]byte(map[string]string{
			"updates": fmt.Sprintf(`{"value":[{"ID":"2010-Jan","InitialReleaseDate":"2010-01-12T08:00:00Z","CurrentReleaseDate":"2010-01-12T08:00:00Z"},
 {"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T08:00:00Z","CurrentReleaseDate":"2026-12-%02dT08:00:00Z"},
 {"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CurrentReleaseDate":"2026-11-10T08:00:00Z"}]}`, decRevision),
			"cvrf/2026-Nov": monthNov, "cvrf/2026-Dec": monthDec,
		}[path]), v)
	}
}

func windowsZip(t *testing.T, old *zip.Reader, revision int) (*zip.Reader, []string) {
	t.Helper()
	var asked []string
	var b bytes.Buffer
	if err := windowsData(t.Context(), fakeMSRC(t, revision, &asked), old, &b); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	// Store it like an update does.
	var stored bytes.Buffer
	if _, err := filterZip(z, &stored, windowsEcosystems()); err != nil {
		t.Fatal(err)
	}
	if z, err = zip.NewReader(bytes.NewReader(stored.Bytes()), int64(stored.Len())); err != nil {
		t.Fatal(err)
	}
	slices.Sort(asked)
	return z, asked
}

func loadZip(t *testing.T, z *zip.Reader) *DB {
	t.Helper()
	db := New()
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddOSV(r); err != nil {
			t.Fatal(f.Name, err)
		}
		r.Close()
	}
	return db
}

func fixes(db *DB, release, name string) []string {
	out := []string{}
	for _, v := range db.Lookup("Windows:"+release, name) {
		for _, a := range v.Affected {
			if a.Package.Ecosystem == "Windows:"+release && a.Package.Name == name {
				out = append(out, v.Aliases[0]+" "+a.Ranges[0].Events[1].Fixed+" "+a.Update)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestWindowsData(t *testing.T) {
	z, asked := windowsZip(t, nil, 8)
	if !slices.Equal(asked, []string{"cvrf/2026-Dec", "cvrf/2026-Nov"}) {
		t.Errorf("first update asked for %v", asked)
	}
	check := func(z *zip.Reader) {
		t.Helper()
		db := loadZip(t, z)
		for _, c := range []struct {
			release, name string
			want          []string
		}{
			{"Server 2022", WindowsPackage, []string{"CVE-2026-0001 10.0.20348.300 KB5000500"}},
			{"Server 2025", WindowsPackage, []string{"CVE-2026-0001 10.0.26100.200 KB5000200"}},
			{"Server 2025", WindowsHotpatch, []string{"CVE-2026-0001 10.0.26100.150 KB5000150"}},
		} {
			if got := fixes(db, c.release, c.name); !slices.Equal(got, c.want) {
				t.Errorf("%s %s: %v, want %v", c.release, c.name, got, c.want)
			}
		}
		if !db.IsHotpatch("Windows:Server 2025", "10.0.26100.150") || db.IsHotpatch("Windows:Server 2025", "10.0.26100.200") {
			t.Error("hotpatch builds")
		}
		if got := db.UpdateBuilds("Windows:Server 2025"); !reflect.DeepEqual(got, map[string]string{"KB5000200": "10.0.26100.200", "KB5000150": "10.0.26100.150"}) {
			t.Errorf("builds of updates: %v", got)
		}
		v := db.Lookup("Windows:Server 2025", WindowsPackage)[0]
		if v.Severity[0].Score != "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" || v.DatabaseSpecific["cvss_score"] != "7.8" {
			t.Errorf("severity of another product was used: %v %v", v.Severity, v.DatabaseSpecific)
		}
	}
	check(z)
	// Unchanged months are not downloaded again.
	z, asked = windowsZip(t, z, 8)
	if len(asked) != 0 {
		t.Errorf("nothing changed, asked for %v", asked)
	}
	check(z)
	z, asked = windowsZip(t, z, 15)
	if !slices.Equal(asked, []string{"cvrf/2026-Dec"}) {
		t.Errorf("December changed, asked for %v", asked)
	}
	check(z)
}

func TestWindowsDataFailure(t *testing.T) {
	var b bytes.Buffer
	var asked []string
	ok := fakeMSRC(t, 8, &asked)
	err := windowsData(t.Context(), func(ctx context.Context, path string, v any) error {
		if path == "cvrf/2026-Nov" {
			return fmt.Errorf("HTTP 503")
		}
		return ok(ctx, path, v)
	}, nil, &b)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("a missing month was accepted: %v", err)
	}
}
