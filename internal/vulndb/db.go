package vulndb

import (
	"bytes"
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
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	Limit        string `json:"limit,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events,omitempty"`
}
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}
type Affected struct {
	Package          Package        `json:"package"`
	Ranges           []Range        `json:"ranges,omitempty"`
	Versions         []string       `json:"versions,omitempty"`
	Severity         []Severity     `json:"severity,omitempty"`
	DatabaseSpecific DatabaseScores `json:"database_specific,omitempty"`
	// Update names what installs the fix on Windows, such as KB5133464.
	Update string `json:"update,omitempty"`
}
type Vuln struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary,omitempty"` // names RHEL-family module streams ("nodejs:26 security update")
	Aliases          []string       `json:"aliases,omitempty"`
	Upstream         []string       `json:"upstream,omitempty"`
	Modified         time.Time      `json:"modified,omitzero"`
	Withdrawn        time.Time      `json:"withdrawn,omitzero"`
	Affected         []Affected     `json:"affected,omitempty"`
	Severity         []Severity     `json:"severity,omitempty"`
	DatabaseSpecific DatabaseScores `json:"database_specific,omitempty"`
}

// DatabaseScores keeps only the CVSS inputs used by match.
type DatabaseScores map[string]string

// OSV vendors supply both JSON numbers and strings. Ignore nested
// objects and other non-score values, even under a known key.
type scoreValue string

func (v *scoreValue) UnmarshalJSON(data []byte) error {
	*v = ""
	data = bytes.TrimSpace(data)
	if len(data) == 0 || len(data) > 1024 {
		return nil
	}
	switch data[0] {
	case '"':
		return json.Unmarshal(data, (*string)(v))
	case '{', '[', 'n', 't', 'f':
		return nil
	default:
		*v = scoreValue(data)
		return nil
	}
}

func (scores *DatabaseScores) UnmarshalJSON(data []byte) error {
	*scores = nil
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return nil
	}
	// Skip large vendor metadata without parsing when none of the CVSS keys can appear.
	if !bytes.Contains(data, []byte(`"cvss`)) && !bytes.Contains(data, []byte(`\u`)) {
		return nil
	}
	// Vendor keys are case-sensitive. A struct would also match "CVSS".
	var fields map[string]scoreValue
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, key := range []string{"cvss", "cvss_score", "cvss_base_score", "cvss_v3", "cvss3_score", "cvss_v3_score"} {
		score := fields[key]
		if score == "" {
			continue
		}
		if *scores == nil {
			*scores = make(DatabaseScores)
		}
		(*scores)[key] = string(score)
	}
	return nil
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
	if _, err := d.Token(); err != io.EOF {
		return fs.ErrInvalid
	}
	return nil
}

func (db *DB) AddOSV(r io.Reader) error {
	var v Vuln
	if err := decode(r, &v); err != nil {
		return err
	}
	return db.add(v)
}

func (db *DB) add(v Vuln) error {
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
		v.Aliases = nil
		v.Upstream = nil
		v.Affected = nil
		v.Severity = nil
		v.DatabaseSpecific = nil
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
	return db.readZip(f, nil, "")
}
