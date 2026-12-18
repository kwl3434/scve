package vulndb

import (
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

// OSV subset from https://ossf.github.io/osv-schema/.
type Event struct {
	Introduced, Fixed, Limit string
	LastAffected             string `json:"last_affected"`
}
type Range struct {
	Type   string
	Events []Event
}
type Severity struct{ Type, Score string }
type Package struct{ Ecosystem, Name string }
type Affected struct {
	Package          Package
	Ranges           []Range
	Versions         []string
	Severity         []Severity
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}
type Vuln struct {
	ID                  string
	Aliases, Upstream   []string
	Modified, Withdrawn time.Time
	Affected            []Affected
	Severity            []Severity
	DatabaseSpecific    json.RawMessage `json:"database_specific"`
}

type DB struct {
	byID  map[string]*Vuln
	index map[Package][]*Vuln
}

func New() *DB { return &DB{make(map[string]*Vuln), make(map[Package][]*Vuln)} }

func decode(r io.Reader, v any) error {
	d := json.NewDecoder(r)
	if err := d.Decode(v); err != nil {
		return err
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		return fs.ErrInvalid
	}
	return nil
}

func (db *DB) AddOSV(r io.Reader) error {
	var v Vuln
	if err := decode(r, &v); err != nil {
		return err
	}
	if v.ID == "" {
		return fs.ErrInvalid
	}
	if old := db.byID[v.ID]; old != nil {
		if old.Modified.After(v.Modified) || old.Modified.Equal(v.Modified) && !old.Withdrawn.IsZero() {
			return nil
		}
		for _, a := range old.Affected {
			db.index[a.Package] = slices.DeleteFunc(db.index[a.Package], func(x *Vuln) bool { return x == old })
		}
	}
	db.byID[v.ID] = &v
	if !v.Withdrawn.IsZero() {
		v.Affected = nil
		return nil
	}
	for _, a := range v.Affected {
		list := db.index[a.Package]
		if len(list) == 0 || list[len(list)-1] != &v {
			db.index[a.Package] = append(list, &v)
		}
	}
	return nil
}

// RHELStreams lists repository suffixes for one exact RHEL release.
// The double colon excludes other releases and separate product variants.
func (db *DB) RHELStreams(release string) []string {
	streams := make(map[string]bool)
	for pkg, records := range db.index {
		if len(records) > 0 && strings.HasPrefix(pkg.Ecosystem, release+"::") {
			streams[pkg.Ecosystem] = true
		}
	}
	return slices.Sorted(maps.Keys(streams))
}

func (db *DB) Lookup(ecosystem, name string) []Vuln {
	list := db.index[Package{ecosystem, name}]
	out := make([]Vuln, 0, len(list))
	for _, v := range list {
		out = append(out, *v)
	}
	return out
}

func (db *DB) ImportZip(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return db.readZip(f)
}
