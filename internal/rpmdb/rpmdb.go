// Package rpmdb reads the installed packages of an rpm based system from its
// database file, for systems whose own rpm program must not be run, such as
// containers. It reads the SQLite database of rpm 4.16 and later (RHEL 9, 10)
// and the Berkeley DB of older releases (RHEL 8).
package rpmdb

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

// Package is one installed package. Version is "epoch:version-release" with
// epoch 0 written out, like rpm's %{EPOCHNUM}:%{VERSION}-%{RELEASE}.
type Package struct {
	Name, Version, Arch, SourceRPM string
	Files                          []string // absolute paths
}

var errFormat = errors.New("unreadable rpm database")

const (
	maxDatabase = 1 << 30
	maxHeader   = 256 << 20 // rpm's own limit
)

// Read finds the database below a system root. The error is fs.ErrNotExist
// when there is none.
func Read(root *os.Root) ([]Package, error) {
	for _, dir := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"} {
		for name, read := range map[string]func(*os.File) ([][]byte, error){"rpmdb.sqlite": readSQLite, "Packages": readBerkeley} {
			f, err := root.Open(path.Join(dir, name))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			headers, err := read(f)
			f.Close()
			if err != nil {
				return nil, err
			}
			return parse(headers)
		}
	}
	return nil, fs.ErrNotExist
}

func parse(headers [][]byte) ([]Package, error) {
	out := make([]Package, 0, len(headers))
	for _, h := range headers {
		p, err := parseHeader(h)
		if err != nil {
			return nil, err
		}
		if p.Name != "gpg-pubkey" { // imported signing keys
			out = append(out, p)
		}
	}
	return out, nil
}

// readSQLite works on a copy: SQLite opens files by name, and a name inside a
// container could be a link that leads out of it.
func readSQLite(f *os.File) ([][]byte, error) {
	dir, err := os.MkdirTemp("", "scve-rpm-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "rpmdb.sqlite")
	tmp, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(tmp, io.LimitReader(f, maxDatabase+1))
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return nil, err
	}
	if n > maxDatabase {
		return nil, errFormat
	}
	uri := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(name), "/"), RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT blob FROM Packages ORDER BY hnum")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Berkeley DB hash file: the layout of db_page.h, in the byte order of the
// machine that wrote it.
func readBerkeley(f *os.File) ([][]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	meta := make([]byte, 512)
	if _, err := f.ReadAt(meta, 0); err != nil {
		return nil, errFormat
	}
	const magic = 0x061561
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint32(meta[12:]) != magic {
		if order = binary.BigEndian; order.Uint32(meta[12:]) != magic {
			return nil, errFormat
		}
	}
	size := int64(order.Uint32(meta[20:]))
	if size < 512 || size > 64<<10 || size&(size-1) != 0 || meta[24] != 0 { // encrypted
		return nil, errFormat
	}
	pages := st.Size() / size
	page := make([]byte, size)
	read := func(n int64) error {
		if n <= 0 || n >= pages {
			return errFormat
		}
		_, err := f.ReadAt(page, n*size)
		return err
	}
	const (
		header       = 26
		unsortedHash = 2
		overflow     = 7
		sortedHash   = 13
		offPage      = 3
	)
	var out [][]byte
	total := int64(0)
	for n := int64(1); n < pages; n++ {
		if err := read(n); err != nil {
			return nil, err
		}
		if t := page[25]; t != unsortedHash && t != sortedHash {
			continue
		}
		type item struct {
			first int64
			size  int64
		}
		var items []item
		// Entries are pairs of a key and its value.
		count := int64(order.Uint16(page[20:]))
		if header+2*count > size {
			return nil, errFormat
		}
		for i := int64(1); i < count; i += 2 {
			at := int64(order.Uint16(page[header+2*i:]))
			if at+12 > size || at < header {
				// Too short to point to a header.
				if at < header || at >= size {
					return nil, errFormat
				}
				continue
			}
			if page[at] == offPage {
				items = append(items, item{int64(order.Uint32(page[at+4:])), int64(order.Uint32(page[at+8:]))})
			}
		}
		for _, it := range items {
			total += it.size
			if it.size > maxHeader || total > maxDatabase {
				return nil, errFormat
			}
			data := make([]byte, 0, min(it.size, st.Size()))
			for next := it.first; next != 0; next = int64(order.Uint32(page[16:])) {
				if err := read(next); err != nil {
					return nil, err
				}
				used := int64(order.Uint16(page[22:]))
				if page[25] != overflow || header+used > size || used == 0 || int64(len(data))+used > it.size {
					return nil, errFormat
				}
				data = append(data, page[header:header+used]...)
			}
			if int64(len(data)) != it.size {
				return nil, errFormat
			}
			out = append(out, data)
		}
	}
	return out, nil
}

const (
	tagName       = 1000
	tagVersion    = 1001
	tagRelease    = 1002
	tagEpoch      = 1003
	tagArch       = 1022
	tagSourceRPM  = 1044
	tagDirIndexes = 1116
	tagBaseNames  = 1117
	tagDirNames   = 1118
)

// parseHeader reads an rpm header without its magic: two counts, an index of
// 16 byte entries (tag, type, offset, count) and the data, all big endian.
func parseHeader(h []byte) (Package, error) {
	var p Package
	if len(h) < 8 {
		return p, errFormat
	}
	n, size := int64(binary.BigEndian.Uint32(h)), int64(binary.BigEndian.Uint32(h[4:]))
	if n > 1<<16 || size > maxHeader || 8+16*n+size > int64(len(h)) {
		return p, errFormat
	}
	data := h[8+16*n : 8+16*n+size]
	entry := map[uint32][2]uint32{}
	for i := range n {
		e := h[8+16*i:]
		entry[binary.BigEndian.Uint32(e)] = [2]uint32{binary.BigEndian.Uint32(e[8:]), binary.BigEndian.Uint32(e[12:])}
	}
	bad := false
	texts := func(tag uint32) []string {
		e, ok := entry[tag]
		if !ok {
			return nil
		}
		if int64(e[0]) > int64(len(data)) || int64(e[1]) > int64(len(data)) {
			bad = true
			return nil
		}
		out := make([]string, 0, min(e[1], 1<<16))
		rest := data[e[0]:]
		for range e[1] {
			end := bytes.IndexByte(rest, 0)
			if end < 0 {
				bad = true
				return nil
			}
			out = append(out, string(rest[:end]))
			rest = rest[end+1:]
		}
		return out
	}
	text := func(tag uint32) string {
		if s := texts(tag); len(s) > 0 {
			return s[0]
		}
		return ""
	}
	numbers := func(tag uint32) []uint32 {
		e, ok := entry[tag]
		if !ok {
			return nil
		}
		if int64(e[0])+4*int64(e[1]) > int64(len(data)) {
			bad = true
			return nil
		}
		out := make([]uint32, e[1])
		for i := range out {
			out[i] = binary.BigEndian.Uint32(data[int64(e[0])+4*int64(i):])
		}
		return out
	}
	epoch := "0"
	if e := numbers(tagEpoch); len(e) > 0 {
		epoch = strconv.FormatUint(uint64(e[0]), 10)
	}
	p.Name, p.Arch, p.SourceRPM = text(tagName), text(tagArch), text(tagSourceRPM)
	p.Version = epoch + ":" + text(tagVersion) + "-" + text(tagRelease)
	dirs, bases, at := texts(tagDirNames), texts(tagBaseNames), numbers(tagDirIndexes)
	if bad || p.Name == "" || len(at) != len(bases) {
		return p, errFormat
	}
	for i, base := range bases {
		if int(at[i]) >= len(dirs) {
			return p, errFormat
		}
		p.Files = append(p.Files, dirs[at[i]]+base)
	}
	return p, nil
}
