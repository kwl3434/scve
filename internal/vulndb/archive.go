package vulndb

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

const (
	maxBytes int64 = 32 << 30
	maxEntry       = 64 << 20
	maxFiles       = 2_000_000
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

func walkZip(z *zip.Reader, visit func(string, io.Reader) error) error {
	for _, entry := range z.File {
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

func (db *DB) readZip(f *os.File) error {
	z, err := new(zipBudget).open(f)
	if err != nil {
		return err
	}
	return walkZip(z, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		return db.AddOSV(r)
	})
}

// Keep OSV fields outside the scanner's schema, including package metadata.
func filterRecord(r io.Reader, releases []string, found map[string]bool) ([]byte, error) {
	var record map[string]json.RawMessage
	if err := decode(r, &record); err != nil {
		return nil, err
	}
	var id string
	if json.Unmarshal(record["id"], &id) != nil || id == "" {
		return nil, fs.ErrInvalid
	}
	raw, ok := record["affected"]
	if !ok {
		return nil, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	kept := entries[:0]
	for _, entry := range entries {
		var a struct{ Package Package }
		if err := json.Unmarshal(entry, &a); err != nil {
			return nil, err
		}
		match := false
		for _, release := range releases {
			if covers(release, a.Package.Ecosystem) {
				found[release] = true
				match = true
			}
		}
		if match {
			kept = append(kept, entry)
		}
	}
	if len(kept) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	record["affected"] = data
	out, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if len(out) > maxEntry {
		return nil, fmt.Errorf("filtered record exceeds 64 MiB")
	}
	// Validate the retained fields before replacing a working database.
	return out, json.Unmarshal(out, new(Vuln))
}

func filterZip(z *zip.Reader, w io.Writer, releases []string) error {
	zw := zip.NewWriter(w)
	found := make(map[string]bool)
	err := walkZip(z, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		data, err := filterRecord(r, releases, found)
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
	return zw.Close()
}

func covers(release, eco string) bool {
	return eco == release || strings.HasPrefix(release, "Red Hat:") && strings.HasPrefix(eco, release+"::")
}
