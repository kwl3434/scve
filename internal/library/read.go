package library

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/kwl3434/scve/internal/match"
)

// pythonHome is the site-packages folder that holds the package.
func pythonHome(p string) string {
	if strings.HasSuffix(path.Dir(p), "-info") {
		p = path.Dir(p)
	}
	return path.Dir(p)
}

// nodeHome is the application: the folder with the outermost node_modules.
func nodeHome(p string) string {
	before, _, _ := strings.Cut("/"+p, "/node_modules/")
	return strings.TrimPrefix(before, "/")
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

func readPython(r io.Reader, location string) ([]match.Library, error) {
	l := match.Library{Ecosystem: "PyPI", Location: location}
	s := bufio.NewScanner(io.LimitReader(r, 1<<20))
	s.Buffer(nil, 1<<20)
	for s.Scan() && s.Text() != "" && (l.Name == "" || l.Version == "") {
		k, v, _ := strings.Cut(s.Text(), ":")
		switch strings.ToLower(k) {
		case "name":
			// https://packaging.python.org/en/latest/specifications/name-normalization/
			l.Name = strings.ToLower(pythonSeparators.ReplaceAllString(strings.TrimSpace(v), "-"))
		case "version":
			l.Version = strings.TrimSpace(v)
		}
	}
	return []match.Library{l}, s.Err()
}

func readNode(r io.Reader, location string) ([]match.Library, error) {
	var p struct{ Name, Version string }
	err := json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(&p)
	return []match.Library{{Ecosystem: "npm", Name: p.Name, Version: p.Version, Location: location}}, err
}

var goRelease = regexp.MustCompile(`^go([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:(rc|beta)([0-9]+))?`)

// maybeGo rules out other programs by their section names, without reading
// their data. It keeps every program with any sign of Go or no names at all:
// looking only for .go.buildinfo missed two Go programs in a test.
func maybeGo(f io.ReaderAt) bool {
	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "\x7fELF" {
		return false
	}
	exe, err := elf.NewFile(f)
	if err != nil || len(exe.Sections) == 0 {
		return true
	}
	for _, s := range exe.Sections {
		if strings.HasPrefix(s.Name, ".go") || strings.HasPrefix(s.Name, ".note.go") || strings.HasPrefix(s.Name, ".data.rel.ro.go") {
			return true
		}
	}
	return false
}

func readGo(f *os.File, location string) ([]match.Library, error) {
	if !maybeGo(f) {
		return nil, nil
	}
	info, err := buildinfo.Read(f)
	if err != nil {
		return nil, nil // not written in Go
	}
	var out []match.Library
	add := func(name, version string) {
		if strings.HasPrefix(version, "v") {
			out = append(out, match.Library{Ecosystem: "Go", Name: name, Version: strings.TrimPrefix(version, "v"), Location: location})
		}
	}
	// OSV writes go1.21rc2 as 1.21.0-rc.2.
	if m := goRelease.FindStringSubmatch(info.GoVersion); m != nil {
		v := "v" + m[1] + "." + m[2] + "." + m[3]
		if m[3] == "" {
			v += "0"
		}
		if m[4] != "" {
			v += "-" + m[4] + "." + m[5]
		}
		add("stdlib", v)
	}
	for _, m := range append([]*debug.Module{&info.Main}, info.Deps...) {
		if m.Replace != nil {
			m = m.Replace
		}
		add(m.Path, m.Version)
	}
	return out, nil
}

const (
	maxNested      = 256 << 20 // one archive inside another
	maxNestedTotal = 1 << 30   // all of one file
	maxNestedDepth = 3
)

func readJava(f *os.File, location string) ([]match.Library, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	budget := int64(maxNestedTotal)
	return readArchive(f, st.Size(), location, 0, &budget)
}

var errTooLarge = errors.New("archive too large")

func readArchive(r io.ReaderAt, size int64, location string, depth int, budget *int64) ([]match.Library, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	var out []match.Library
	var firstErr error
	keep := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, e := range z.File {
		inner := false
		switch strings.ToLower(path.Ext(e.Name)) {
		case ".jar", ".war", ".ear":
			inner = depth < maxNestedDepth && !e.Mode().IsDir()
		}
		pom := strings.HasPrefix(e.Name, "META-INF/maven/") && path.Base(e.Name) == "pom.properties"
		if !inner && !pom {
			continue
		}
		limit := int64(1 << 20)
		if inner {
			limit = min(maxNested, *budget)
		}
		data, err := readEntry(e, limit)
		if err != nil {
			keep(err)
			continue
		}
		if inner {
			*budget -= int64(len(data))
			libs, err := readArchive(bytes.NewReader(data), int64(len(data)), location, depth+1, budget)
			if err != nil {
				keep(err)
			}
			out = append(out, libs...)
			continue
		}
		p := map[string]string{}
		for line := range strings.Lines(string(data)) {
			if k, v, ok := strings.Cut(line, "="); ok {
				p[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		if p["groupId"] != "" && p["artifactId"] != "" {
			out = append(out, match.Library{Ecosystem: "Maven", Name: p["groupId"] + ":" + p["artifactId"], Version: p["version"], Location: location})
		}
	}
	return out, firstErr
}

func readEntry(e *zip.File, limit int64) ([]byte, error) {
	if e.UncompressedSize64 > uint64(max(limit, 0)) {
		return nil, errTooLarge
	}
	r, err := e.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errTooLarge
	}
	return data, err
}
