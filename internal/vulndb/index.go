package vulndb

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// indexEntry is the last entry of a stored bucket. Readers that do not know it
// skip it because it is not a .json record.
const indexEntry = "index.scve"

// zipIndex tells which records of a bucket name a package, so that matching
// one host does not decode every record of its distribution.
type zipIndex struct {
	// Records is the number of entries before the index. A bucket changed by
	// another tool no longer fits its index.
	Records int `json:"records"`
	// Repeated lists every revision of an ID that occurs more than once. They
	// are always read: a newer revision can drop a package or be withdrawn.
	Repeated []int            `json:"repeated,omitempty"`
	Names    map[string][]int `json:"names"`

	first map[string]int // position of each ID while building
}

func newIndex() *zipIndex {
	return &zipIndex{Names: make(map[string][]int), first: make(map[string]int)}
}

// add must be called for every entry in archive order.
func (x *zipIndex) add(v *Vuln) {
	at := x.Records
	x.Records++
	if v == nil {
		return
	}
	if first, ok := x.first[v.ID]; !ok {
		x.first[v.ID] = at
	} else {
		if first >= 0 {
			x.Repeated = append(x.Repeated, first)
			x.first[v.ID] = -1
		}
		x.Repeated = append(x.Repeated, at)
	}
	for i := range v.Affected {
		list := x.Names[v.Affected[i].Package.Name]
		if len(list) == 0 || list[len(list)-1] != at {
			x.Names[v.Affected[i].Package.Name] = append(list, at)
		}
	}
}

// pick returns the entries that packages need, in archive order.
func (x *zipIndex) pick(z *zip.Reader, packages map[string]bool) []*zip.File {
	want := make([]bool, x.Records)
	for _, at := range x.Repeated {
		want[at] = true
	}
	for name := range packages {
		for _, at := range x.Names[name] {
			want[at] = true
		}
	}
	var out []*zip.File
	for at, ok := range want {
		if ok {
			out = append(out, z.File[at])
		}
	}
	return out
}

func (x *zipIndex) valid(z *zip.Reader) bool {
	inside := func(list []int) bool {
		for _, at := range list {
			if at < 0 || at >= x.Records {
				return false
			}
		}
		return true
	}
	if x.Names == nil || x.Records > len(z.File) || !inside(x.Repeated) {
		return false
	}
	for _, list := range x.Names {
		if !inside(list) {
			return false
		}
	}
	return true
}

// storedIndex reads the index of a bucket, nil when it has none that fits.
func storedIndex(z *zip.Reader) *zipIndex {
	last := len(z.File) - 1
	if last < 0 || z.File[last].Name != indexEntry {
		return nil
	}
	r, err := z.File[last].Open()
	if err != nil {
		return nil
	}
	defer r.Close()
	x := new(zipIndex)
	if readJSON(io.LimitReader(r, maxEntry+1), new(bytes.Buffer), x) != nil || x.Records != last || !x.valid(z) {
		return nil
	}
	return x
}

// buildIndex reads every record once, for buckets stored by older versions.
func buildIndex(z *zip.Reader) (*zipIndex, error) {
	x := newIndex()
	var buf bytes.Buffer
	err := walkZip(z.File, func(name string, r io.Reader) error {
		if !strings.HasSuffix(name, ".json") {
			x.add(nil)
			return nil
		}
		var v Vuln
		if err := readJSON(r, &buf, &v); err != nil {
			return err
		}
		x.add(&v)
		return nil
	})
	x.first = nil
	return x, err
}

func (x *zipIndex) write(zw *zip.Writer) error {
	data, err := json.Marshal(x)
	if err != nil {
		return err
	}
	if len(data) > maxEntry {
		return nil // still readable, only slower
	}
	w, err := zw.Create(indexEntry)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// The manager matches many hosts against the same few buckets.
var indexes struct {
	sync.Mutex
	byPath map[string]cachedIndex
}

type cachedIndex struct {
	size     int64
	modified time.Time
	index    *zipIndex
}

func indexOf(path string, f *os.File, z *zip.Reader) (*zipIndex, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	indexes.Lock()
	defer indexes.Unlock()
	if c, ok := indexes.byPath[path]; ok && c.size == st.Size() && c.modified.Equal(st.ModTime()) && c.index.valid(z) {
		return c.index, nil
	}
	x := storedIndex(z)
	if x == nil {
		if x, err = buildIndex(z); err != nil {
			return nil, err
		}
	}
	if indexes.byPath == nil {
		indexes.byPath = make(map[string]cachedIndex)
	}
	indexes.byPath[path] = cachedIndex{st.Size(), st.ModTime(), x}
	return x, nil
}
