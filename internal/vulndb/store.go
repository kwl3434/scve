package vulndb

import (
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
	"net/http"
	"net/url"
	"os"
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

func supported(bucket string) bool {
	switch bucket {
	case "Debian", "Ubuntu", "Rocky Linux", "AlmaLinux", "Red Hat":
		return true
	}
	return false
}
func buckets(ecosystems []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, eco := range ecosystems {
		bucket, _, _ := strings.Cut(eco, ":")
		if !supported(bucket) {
			return nil, fs.ErrInvalid
		}
		if !seen[bucket] {
			out = append(out, bucket)
			seen[bucket] = true
		}
	}
	return out, nil
}

func (s Store) Load(ecosystems []string) (*DB, map[string]KEV, map[string]float64, error) {
	names, err := buckets(ecosystems)
	if err != nil {
		return nil, nil, nil, err
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, nil, nil, err
	}
	defer root.Close()
	db := New()
	for _, bucket := range names {
		f, err := root.Open("osv/" + bucket + ".zip")
		if err != nil {
			return nil, nil, nil, err
		}
		err = db.readZip(f)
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
	root   *os.Root
	prefix string
	files  []string
	meta   Meta
	left   int64
}

func (t *stage) put(name string, r io.Reader) error {
	tmp := t.prefix + name
	f, err := t.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(r, t.left+1))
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
	now := time.Now().UTC()
	switch name {
	case "kev.json":
		_, err = LoadKEV(f)
		t.meta.KEVUpdatedAt = now
	case "epss.csv":
		_, err = LoadEPSS(f)
		t.meta.EPSSUpdatedAt = now
	default:
		db := New()
		err = db.readZip(f)
		if err == nil && len(db.byID) == 0 {
			return fs.ErrInvalid
		}
		t.meta.OSVUpdatedAt = now
	}
	if err != nil {
		return err
	}
	t.meta.Files[name] = FileMeta{now, size, hex.EncodeToString(hash.Sum(nil))}
	t.files = append(t.files, name)
	return nil
}

// Finish validation before replacing any existing feed. Keep backups until
// the metadata rename succeeds, so an ordinary rename failure can roll back.
func (s Store) write(fill func(*stage) error) error {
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
	t := stage{root: root, prefix: dir + "/", meta: meta, left: maxBytes}
	if err = fill(&t); err != nil {
		return err
	}
	if len(t.files) == 0 {
		return fs.ErrInvalid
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

func (s Store) Import(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	return s.write(func(t *stage) error {
		accept := func(name string) bool {
			if name == "kev.json" || name == "epss.csv" {
				return true
			}
			return strings.HasPrefix(name, "osv/") && strings.HasSuffix(name, ".zip") && supported(strings.TrimSuffix(strings.TrimPrefix(name, "osv/"), ".zip"))
		}
		if !st.IsDir() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			return walkZip(f, func(n string, r io.Reader) error {
				if !accept(n) {
					return nil
				}
				return t.put(n, r)
			})
		}
		src, err := os.OpenRoot(path)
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
			return t.put(n, f)
		})
	})
}

func (s Store) Update(ctx context.Context, client *http.Client, ecosystems []string) error {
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
	return s.write(func(t *stage) error {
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
		for _, bucket := range names {
			if err := fetch("osv/"+bucket+".zip", OSVURL+url.PathEscape(bucket)+"/all.zip"); err != nil {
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
