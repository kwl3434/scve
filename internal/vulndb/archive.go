package vulndb

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
)

const (
	maxBytes    int64 = 32 << 30
	maxEntry          = 64 << 20
	maxFiles          = 2_000_000
	maxReuseBuf       = 64 << 10
)

// Never extract archive paths. Validate even entries the caller will skip.
// Colons within OSV IDs (RLSA-2024:6783) are valid, drive prefixes are not.
type zipBudget struct {
	bytes   int64
	entries int
}

func (b *zipBudget) open(f *os.File) (*zip.Reader, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, err
	}
	b.entries += len(z.File)
	if b.entries > maxFiles {
		return nil, fmt.Errorf("ZIP exceeds %d entries", maxFiles)
	}
	for _, entry := range z.File {
		n := strings.TrimSuffix(entry.Name, "/")
		if !fs.ValidPath(n) || n == "." || strings.ContainsAny(n, "\\\x00") || len(n) > 1 && n[1] == ':' || entry.Mode().Type()&^fs.ModeDir != 0 {
			return nil, fs.ErrInvalid
		}
		if entry.UncompressedSize64 > maxEntry {
			return nil, fmt.Errorf("ZIP entry %q exceeds 64 MiB", entry.Name)
		}
		b.bytes += int64(entry.UncompressedSize64)
		if b.bytes > maxBytes {
			return nil, fmt.Errorf("ZIP exceeds 32 GiB uncompressed")
		}
	}
	return z, nil
}

func walkZip(files []*zip.File, visit func(string, io.Reader) error) error {
	for _, entry := range files {
		if entry.Mode().IsDir() {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		err = visit(entry.Name, io.LimitReader(r, int64(entry.UncompressedSize64)+1))
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func readJSON(r io.Reader, buf *bytes.Buffer, v any) error {
	buf.Reset()
	if _, err := buf.ReadFrom(r); err != nil {
		return err
	}
	if buf.Len() > maxEntry {
		return fmt.Errorf("ZIP entry exceeds 64 MiB")
	}
	err := json.Unmarshal(buf.Bytes(), v)
	if buf.Cap() > maxReuseBuf {
		*buf = bytes.Buffer{}
	}
	return err
}

type packageFilter struct {
	names   map[string]bool
	skipped map[string]time.Time
}

// A newer revision can drop a package. Remember only its timestamp so an
// older revision encountered later (even in another bucket) cannot revive it.
func (p *packageFilter) keep(v *Vuln) bool {
	if modified, ok := p.skipped[v.ID]; ok && modified.After(v.Modified) {
		return false
	}
	for i := range v.Affected {
		if p.names[v.Affected[i].Package.Name] {
			return true
		}
	}
	p.skipped[v.ID] = v.Modified
	return false
}

// readZip reads the records that filter wants, or all with a nil filter. path
// allows reading through the index of a stored bucket; "" reads every record.
func (db *DB) readZip(f *os.File, filter *packageFilter, path string) error {
	z, err := new(zipBudget).open(f)
	if err != nil {
		return err
	}
	files := z.File
	if filter != nil && path != "" {
		index, err := indexOf(path, f, z)
		if err != nil {
			return err
		}
		files = index.pick(z, filter.names)
	}
	if filter == nil && len(db.byID) == 0 && len(z.File) > 0 {
		db.byID = make(map[string]*Vuln, min(len(z.File), 65536))
	}
	var buf bytes.Buffer
	intern := make(map[string]string)
	share := func(s string) string {
		if s == "" {
			return ""
		}
		if cached, ok := intern[s]; ok {
			return cached
		}
		intern[s] = s
		return s
	}
	return walkZip(files, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		var v Vuln
		if err := readJSON(r, &buf, &v); err != nil {
			return err
		}
		if v.Withdrawn.IsZero() {
			if filter != nil && !filter.keep(&v) {
				// Let add retire any previously indexed revision.
				if v.ID == "" || db.byID[v.ID] != nil {
					return db.add(Vuln{ID: v.ID, Modified: v.Modified})
				}
				return nil
			}
			for i := range v.Severity {
				v.Severity[i].Type = share(v.Severity[i].Type)
				v.Severity[i].Score = share(v.Severity[i].Score)
			}
			for k, val := range v.DatabaseSpecific {
				v.DatabaseSpecific[k] = share(val)
			}
			for i := range v.Affected {
				a := &v.Affected[i]
				a.Package.Ecosystem = share(a.Package.Ecosystem)
				a.Package.Name = share(a.Package.Name)
				for j := range a.Ranges {
					rg := &a.Ranges[j]
					rg.Type = share(rg.Type)
					for k := range rg.Events {
						if rg.Events[k].Introduced == "0" {
							rg.Events[k].Introduced = "0"
						}
					}
				}
				for j := range a.Severity {
					a.Severity[j].Type = share(a.Severity[j].Type)
					a.Severity[j].Score = share(a.Severity[j].Score)
				}
				for k, val := range a.DatabaseSpecific {
					a.DatabaseSpecific[k] = share(val)
				}
			}
		}
		return db.add(v)
	})
}

// Use the same typed projection for storage and loading older, full records.
func filterRecord(r io.Reader, buf *bytes.Buffer, releases []string, found map[string]bool) (*Vuln, []byte, error) {
	var record Vuln
	if err := readJSON(r, buf, &record); err != nil {
		return nil, nil, err
	}
	if record.ID == "" {
		return nil, nil, fs.ErrInvalid
	}
	kept := record.Affected[:0]
	for _, entry := range record.Affected {
		match := false
		for _, release := range releases {
			if covers(release, entry.Package.Ecosystem) {
				found[release] = true
				match = true
			}
		}
		if match {
			kept = append(kept, entry)
		}
	}
	if len(kept) == 0 {
		return nil, nil, nil
	}
	record.Affected = kept
	out, err := json.Marshal(record)
	if err != nil {
		return nil, nil, err
	}
	if len(out) > maxEntry {
		return nil, nil, fmt.Errorf("filtered record exceeds 64 MiB")
	}
	return &record, out, nil
}

func filterZip(z *zip.Reader, w io.Writer, releases []string) error {
	zw := zip.NewWriter(w)
	found := make(map[string]bool)
	index := newIndex()
	var buf bytes.Buffer
	err := walkZip(z.File, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		record, data, err := filterRecord(r, &buf, releases, found)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if data == nil {
			return nil
		}
		dst, err := zw.Create(name)
		if err != nil {
			return err
		}
		index.add(record)
		_, err = dst.Write(data)
		return err
	})
	if err != nil {
		return err
	}
	for _, release := range releases {
		if !found[release] {
			return fmt.Errorf("no OSV records for %s", release)
		}
	}
	if err := index.write(zw); err != nil {
		return err
	}
	return zw.Close()
}

func covers(release, eco string) bool {
	return eco == release || strings.HasPrefix(release, "Red Hat:") && strings.HasPrefix(eco, release+"::")
}
