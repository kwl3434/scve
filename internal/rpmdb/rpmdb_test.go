package rpmdb

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// SCVE_REAL_RPMDB names a folder with the database of a real system, and
// rpm-qa.txt and files.txt with what its own rpm program says.
func TestRealDatabase(t *testing.T) {
	src := os.Getenv("SCVE_REAL_RPMDB")
	if src == "" {
		t.Skip("no real database")
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "var", "lib", "rpm")
	if err := os.MkdirAll(lib, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rpmdb.sqlite", "Packages"} {
		if b, err := os.ReadFile(filepath.Join(src, name)); err == nil {
			if err := os.WriteFile(filepath.Join(lib, name), b, 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	pkgs, err := Read(root)
	if err != nil {
		t.Fatal(err)
	}
	var list, files []string
	for _, p := range pkgs {
		list = append(list, strings.Join([]string{p.Name, p.Version, p.Arch, p.SourceRPM}, "\t"))
		files = append(files, p.Files...)
	}
	for name, got := range map[string][]string{"rpm-qa.txt": list, "files.txt": files} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for line := range strings.Lines(string(b)) {
			if line = strings.TrimRight(line, "\r\n"); line != "" && !strings.HasPrefix(line, "gpg-pubkey\t") {
				want = append(want, line)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %d lines, want %d", name, len(got), len(want))
			for _, w := range want {
				if !slices.Contains(got, w) {
					t.Fatalf("missing %q", w)
				}
			}
			for _, g := range got {
				if !slices.Contains(want, g) {
					t.Fatalf("unexpected %q", g)
				}
			}
		}
		t.Logf("%s: %d lines are the same", name, len(got))
	}
}

type field struct {
	tag, kind, count uint32
	data             []byte
}

func header(fields ...field) []byte {
	var index, data []byte
	for _, f := range fields {
		if f.kind == 4 {
			for len(data)%4 != 0 {
				data = append(data, 0)
			}
		}
		for _, n := range []uint32{f.tag, f.kind, uint32(len(data)), f.count} {
			index = binary.BigEndian.AppendUint32(index, n)
		}
		data = append(data, f.data...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(fields)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(append(out, index...), data...)
}

func text(tag uint32, values ...string) field {
	return field{tag, 6, uint32(len(values)), []byte(strings.Join(values, "\x00") + "\x00")}
}

func numbers(tag uint32, values ...uint32) field {
	f := field{tag: tag, kind: 4, count: uint32(len(values))}
	for _, v := range values {
		f.data = binary.BigEndian.AppendUint32(f.data, v)
	}
	return f
}

func sample() []byte {
	return header(text(tagName, "openssl"), text(tagVersion, "3.0.7"), text(tagRelease, "27.el9"), numbers(tagEpoch, 1), text(tagArch, "x86_64"),
		text(tagSourceRPM, "openssl-3.0.7-27.el9.src.rpm"), numbers(tagDirIndexes, 0, 1, 0), text(tagBaseNames, "openssl", "README", "x"), text(tagDirNames, "/usr/bin/", "/usr/share/doc/"))
}

func TestHeader(t *testing.T) {
	p, err := parseHeader(sample())
	if err != nil || p.Name != "openssl" || p.Version != "1:3.0.7-27.el9" || p.Arch != "x86_64" || p.SourceRPM != "openssl-3.0.7-27.el9.src.rpm" ||
		!slices.Equal(p.Files, []string{"/usr/bin/openssl", "/usr/share/doc/README", "/usr/bin/x"}) {
		t.Errorf("%+v, %v", p, err)
	}
	p, err = parseHeader(header(text(tagName, "x"), text(tagVersion, "1"), text(tagRelease, "2")))
	if err != nil || p.Version != "0:1-2" || p.Files != nil {
		t.Errorf("without epoch and files: %+v, %v", p, err)
	}
}

// A container can hold any bytes. They may be refused, never crash scve.
func FuzzHeader(f *testing.F) {
	f.Add(sample())
	f.Fuzz(func(t *testing.T, b []byte) { parseHeader(b) })
}

func FuzzBerkeley(f *testing.F) {
	page := func(n int) []byte { return make([]byte, n) }
	db := page(512 * 3)
	binary.LittleEndian.PutUint32(db[12:], 0x061561)
	binary.LittleEndian.PutUint32(db[20:], 512)
	hash := db[512:]
	binary.LittleEndian.PutUint16(hash[20:], 2)
	hash[25] = 13
	binary.LittleEndian.PutUint16(hash[26:], 500)
	binary.LittleEndian.PutUint16(hash[28:], 400)
	hash[400] = 3
	binary.LittleEndian.PutUint32(hash[404:], 2)
	h := sample()
	binary.LittleEndian.PutUint32(hash[408:], uint32(len(h)))
	over := db[1024:]
	binary.LittleEndian.PutUint16(over[22:], uint16(len(h)))
	over[25] = 7
	copy(over[26:], h)
	f.Add(db)
	f.Fuzz(func(t *testing.T, b []byte) {
		file, err := os.Create(filepath.Join(t.TempDir(), "Packages"))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		file.Write(b)
		headers, err := readBerkeley(file)
		if string(b) == string(db) && (err != nil || len(headers) != 1 || string(headers[0]) != string(h)) {
			t.Fatalf("sample: %d headers, %v", len(headers), err)
		}
	})
}
