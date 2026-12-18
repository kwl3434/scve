package vulndb

import (
	"archive/zip"
	"io"
	"io/fs"
	"os"
	"strings"
)

const (
	maxBytes = 4 << 30
	maxFiles = 500000
)

// Never extract archive paths. Validate even entries the caller will skip.
// Colons within OSV IDs (RLSA-2024:6783) are valid, drive prefixes are not.
func walkZip(f *os.File, visit func(string, io.Reader) error) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return err
	}
	if len(z.File) > maxFiles {
		return fs.ErrInvalid
	}
	left := uint64(maxBytes)
	for _, entry := range z.File {
		n := strings.TrimSuffix(entry.Name, "/")
		if !fs.ValidPath(n) || n == "." || strings.ContainsAny(n, "\\\x00") || len(n) > 1 && n[1] == ':' || entry.Mode().Type()&^fs.ModeDir != 0 || entry.UncompressedSize64 > left {
			return fs.ErrInvalid
		}
		left -= entry.UncompressedSize64
	}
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
	return walkZip(f, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			return nil
		}
		return db.AddOSV(r)
	})
}
