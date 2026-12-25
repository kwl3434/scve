package vulndb

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// https://google.github.io/osv.dev/data/ uses bucket names without a release.
// https://www.first.org/epss/data lists the stable daily gzip URL.
const (
	OSVURL  = "https://storage.googleapis.com/osv-vulnerabilities/"
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

type Store struct{ Dir string }
type FileMeta struct {
	Releases  []string  `json:"releases,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
}
type Meta struct {
	Files         map[string]FileMeta `json:"files"`
	OSVUpdatedAt  time.Time           `json:"osv_updated_at"`
	KEVUpdatedAt  time.Time           `json:"kev_updated_at"`
	EPSSUpdatedAt time.Time           `json:"epss_updated_at"`
}

func status(root *os.Root, rebuilding bool) (Meta, error) {
	var meta Meta
	b, err := root.ReadFile("meta.json")
	if err != nil {
		return meta, err
	}
	err = json.Unmarshal(b, &meta)
	if err != nil && rebuilding {
		// Discard partially decoded fields. Only newly validated feeds
		// have known timestamps and checksums after corruption.
		return Meta{}, nil
	}
	return meta, err
}
func (s Store) Status() (Meta, error) {
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return Meta{}, err
	}
	defer root.Close()
	return status(root, false)
}

// language buckets have no release.
func language(bucket string) bool {
	switch bucket {
	case "PyPI", "npm", "Go", "Maven":
		return true
	}
	return false
}

func supported(bucket string) bool {
	switch bucket {
	case "Debian", "Ubuntu", "Rocky Linux", "AlmaLinux", "Red Hat", "Alpine", "Windows":
		return true
	}
	return false
}

// Supported reports whether scve can load data for an ecosystem.
func Supported(ecosystem string) bool {
	_, err := buckets([]string{ecosystem})
	return err == nil
}

func buckets(ecosystems []string) (map[string][]string, error) {
	out := make(map[string][]string)
	for _, eco := range ecosystems {
		bucket, release, _ := strings.Cut(eco, ":")
		if !language(eco) && (!supported(bucket) || release == "") {
			return nil, fs.ErrInvalid
		}
		name := "osv/" + bucket + ".zip"
		if bucket == "Windows" {
			// One set of documents describes every release.
			if !slices.Contains(windowsEcosystems(), eco) {
				return nil, fs.ErrInvalid
			}
			out[name] = windowsEcosystems()
			continue
		}
		if !slices.Contains(out[name], eco) {
			out[name] = append(out[name], eco)
		}
	}
	if len(out) == 0 {
		return nil, fs.ErrInvalid
	}
	return out, nil
}

func (s Store) Load(ecosystems []string) (*DB, map[string]KEV, map[string]float64, error) {
	return s.LoadFor(ecosystems, nil)
}

// LoadFor keeps whole OSV records affecting a requested package. A nil set
// selects all packages, while an empty set still validates the stored files.
// One bucket is read through its index. Several buckets are read completely:
// a revision in one of them can replace a record of another.
func (s Store) LoadFor(ecosystems []string, packages map[string]bool) (*DB, map[string]KEV, map[string]float64, error) {
	names, err := buckets(ecosystems)
	if err != nil {
		return nil, nil, nil, err
	}
	for name := range names {
		if name == "osv/Windows.zip" {
			names[name] = slices.DeleteFunc(slices.Clone(ecosystems), func(eco string) bool { return !strings.HasPrefix(eco, "Windows:") })
		}
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, nil, nil, err
	}
	defer root.Close()
	meta, err := status(root, false)
	if err != nil {
		return nil, nil, nil, err
	}
	db := New()
	var filter *packageFilter
	if packages != nil {
		filter = &packageFilter{names: packages, skipped: make(map[string]time.Time)}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		for _, release := range names[name] {
			if !slices.ContainsFunc(meta.Files[name].Releases, func(stored string) bool { return covers(stored, release) }) {
				return nil, nil, nil, fmt.Errorf("missing OSV data for %s: run scve db update or scve db import", release)
			}
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, nil, nil, err
		}
		path := ""
		if len(names) == 1 && len(packages) > 0 {
			path = filepath.Join(s.Dir, name)
		}
		err = db.readZip(f, filter, path)
		f.Close()
		if err != nil {
			return nil, nil, nil, err
		}
	}
	k, err := root.Open("kev.json")
	if err != nil {
		return nil, nil, nil, err
	}
	defer k.Close()
	kev, err := LoadKEV(k)
	if err != nil {
		return nil, nil, nil, err
	}
	e, err := root.Open("epss.csv")
	if err != nil {
		return nil, nil, nil, err
	}
	defer e.Close()
	epss, err := LoadEPSS(e)
	return db, kev, epss, err
}

type stage struct {
	root    *os.Root
	prefix  string
	files   []string
	meta    Meta
	left    int64
	budget  zipBudget
	pending map[string][]string
	// optional releases may have no records; they are left out then.
	optional map[string]bool
}

// Downloads and nested archives need a seekable file for the ZIP directory.
func (t *stage) put(name string, r io.Reader) error {
	if _, ok := t.pending[name]; !ok {
		return t.save(name, r, nil)
	}
	tmp := t.prefix + "all.zip"
	f, err := t.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer t.root.Remove(tmp)
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("ZIP download exceeds 32 GiB")
	}
	return t.fromFile(name, f)
}

func (t *stage) fromFile(name string, f *os.File) error {
	if _, ok := t.pending[name]; !ok {
		return t.save(name, f, nil)
	}
	z, err := t.budget.open(f)
	if err != nil {
		return err
	}
	return t.save(name, nil, z)
}

func (t *stage) save(name string, r io.Reader, z *zip.Reader) error {
	f, err := t.root.OpenFile(t.prefix+name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	w := io.MultiWriter(f, hash)
	now := time.Now().UTC()
	releases := t.pending[name]
	if z != nil {
		found, err := filterZip(z, w, releases)
		if err != nil {
			return err
		}
		all := releases
		releases = nil
		for _, release := range all {
			if found[release] {
				releases = append(releases, release)
			} else if !t.optional[release] && !strings.HasPrefix(release, "Windows:") {
				return fmt.Errorf("no OSV records for %s", release)
			}
		}
		if len(releases) == 0 && name == "osv/Windows.zip" {
			return fmt.Errorf("no records for Windows Server")
		}
		if len(releases) == 0 {
			delete(t.pending, name)
			f.Close()
			return t.root.Remove(t.prefix + name)
		}
		t.meta.OSVUpdatedAt = now
		delete(t.pending, name)
	} else {
		size, err := io.Copy(w, io.LimitReader(r, t.left+1))
		if err != nil {
			return err
		}
		if size > t.left {
			return fs.ErrInvalid
		}
		t.left -= size
		if _, err = f.Seek(0, 0); err != nil {
			return err
		}
		switch name {
		case "kev.json":
			_, err = LoadKEV(f)
			t.meta.KEVUpdatedAt = now
		case "epss.csv":
			_, err = LoadEPSS(f)
			t.meta.EPSSUpdatedAt = now
		default:
			return fs.ErrInvalid
		}
		if err != nil {
			return err
		}
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	t.meta.Files[name] = FileMeta{Releases: releases, FetchedAt: now, Size: info.Size(), SHA256: hex.EncodeToString(hash.Sum(nil))}
	t.files = append(t.files, name)
	return nil
}

// Finish validation before replacing any existing feed. Keep backups until
// the metadata rename succeeds, so an ordinary rename failure can roll back.
func (s Store) write(names map[string][]string, optional []string, fill func(*stage) error) error {
	if err := os.MkdirAll(s.Dir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return err
	}
	defer root.Close()
	meta, err := status(root, true)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if meta.Files == nil {
		meta.Files = make(map[string]FileMeta)
	}
	dir := ".scve-" + rand.Text()
	if err = root.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer root.RemoveAll(dir)
	if err = root.Mkdir(dir+"/osv", 0700); err != nil {
		return err
	}
	t := stage{pending: maps.Clone(names), root: root, prefix: dir + "/", meta: meta, left: maxBytes}
	t.optional = make(map[string]bool)
	for _, eco := range optional {
		t.optional[eco] = true
	}
	if err = fill(&t); err != nil {
		return err
	}
	if len(t.pending) > 0 {
		return fmt.Errorf("missing OSV files: %v", slices.Sorted(maps.Keys(t.pending)))
	}
	b, err := json.MarshalIndent(t.meta, "", "  ")
	if err != nil {
		return err
	}
	if err = root.WriteFile(t.prefix+"meta.json", b, 0600); err != nil {
		return err
	}
	if err = root.MkdirAll("osv", 0755); err != nil {
		return err
	}
	var replaced []string
	for _, n := range append(t.files, "meta.json") {
		tmp := t.prefix + n
		info, statErr := root.Lstat(n)
		if statErr == nil {
			if !info.Mode().IsRegular() {
				err = fs.ErrInvalid
				break
			}
			if err = root.Rename(n, tmp+".old"); err != nil {
				break
			}
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			err = statErr
			break
		}
		replaced = append(replaced, n)
		if err = root.Rename(tmp, n); err != nil {
			break
		}
	}
	if err != nil {
		for _, n := range replaced {
			old := t.prefix + n + ".old"
			if _, e := root.Stat(old); e == nil {
				err = errors.Join(err, root.Rename(old, n))
			} else {
				root.Remove(n)
			}
		}
	}
	return err
}

// Import reads the data of the ecosystems from an archive or a folder. The
// optional ones among them may have no records.
func (s Store) Import(path string, ecosystems []string, optional ...string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	return s.ImportFile(src, ecosystems, optional...)
}

// ImportFile is Import for a file or folder that is open already.
func (s Store) ImportFile(f *os.File, ecosystems []string, optional ...string) error {
	names, err := buckets(ecosystems)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return s.write(names, optional, func(t *stage) error {
		accept := func(name string) bool {
			return name == "kev.json" || name == "epss.csv" || names[name] != nil
		}
		if !st.IsDir() {
			z, err := t.budget.open(f)
			if err != nil {
				return err
			}
			layout := slices.ContainsFunc(z.File, func(entry *zip.File) bool {
				return accept(entry.Name) || strings.HasPrefix(entry.Name, "osv/") && strings.HasSuffix(entry.Name, ".zip")
			})
			if !layout {
				if len(names) != 1 {
					return fmt.Errorf("all.zip requires one OSV bucket")
				}
				for name := range names {
					return t.save(name, nil, z)
				}
			}
			return walkZip(z.File, func(n string, r io.Reader) error {
				if !accept(n) {
					return nil
				}
				return t.put(n, r)
			})
		}
		src, err := os.OpenRoot(f.Name())
		if err != nil {
			return err
		}
		defer src.Close()
		return fs.WalkDir(src.FS(), ".", func(n string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fs.ErrInvalid
			}
			if d.IsDir() && n != "." && n != "osv" {
				return fs.SkipDir
			}
			if !accept(n) {
				return nil
			}
			if !d.Type().IsRegular() {
				return fs.ErrInvalid
			}
			f, err := src.Open(n)
			if err != nil {
				return err
			}
			defer f.Close()
			return t.fromFile(n, f)
		})
	})
}

// Update downloads the data of the ecosystems. The optional ones among them
// may have no records.
func (s Store) Update(ctx context.Context, client *http.Client, ecosystems []string, optional ...string) error {
	names, err := buckets(ecosystems)
	if err != nil {
		return err
	}
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 10 {
			return fs.ErrInvalid
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		return nil
	}
	return s.write(names, optional, func(t *stage) error {
		fetch := func(name, endpoint string) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err != nil {
				return err
			}
			resp, err := c.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
			}
			if name == "epss.csv" && !resp.Uncompressed {
				gz, err := gzip.NewReader(resp.Body)
				if err != nil {
					return err
				}
				defer gz.Close()
				return t.put(name, gz)
			}
			return t.put(name, resp.Body)
		}
		for _, name := range slices.Sorted(maps.Keys(names)) {
			bucket, _, _ := strings.Cut(names[name][0], ":")
			if bucket == "Windows" {
				if err := t.updateWindows(ctx, &c, name); err != nil {
					return err
				}
				continue
			}
			if err := fetch(name, OSVURL+url.PathEscape(bucket)+"/all.zip"); err != nil {
				return err
			}
		}
		if err := fetch("kev.json", KEVURL); err != nil {
			return err
		}
		if err := fetch("epss.csv", EPSSURL); err != nil {
			return err
		}
		return ctx.Err()
	})
}
