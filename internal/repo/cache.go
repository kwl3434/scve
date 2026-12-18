package repo

import (
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	aptLists            = "var/lib/apt/lists"
	maxCacheBytes int64 = 4 << 30
	maxCacheFiles       = 500000
)

func aptMatches(name string, r Repo) bool {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme == "" {
		return false
	}
	base := strings.TrimRight(u.Host+u.EscapedPath(), "/")
	encode := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "_", "%5f"), "/", "_") }
	if strings.HasSuffix(r.Suite, "/") {
		// A flat suite such as "./" can appear literally in the cache key.
		return name == encode(base+"/"+r.Suite+"Packages") ||
			name == encode(path.Join(base, r.Suite, "Packages"))
	}
	prefix := encode(base + "/dists/" + r.Suite + "/")
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	component, arch, ok := strings.Cut(rest, "_binary-")
	arch, packages := strings.CutSuffix(arch, "_Packages")
	return ok && packages && arch != "" && !strings.Contains(arch, "_") &&
		slices.ContainsFunc(r.Components, func(c string) bool { return encode(c) == component })
}

var dnfHash = regexp.MustCompile(`-[0-9a-fA-F]{16}$`)

func cacheRepo(file string, repos []Repo) (Repo, bool) {
	dir := path.Base(path.Dir(path.Dir(file)))
	for _, r := range repos {
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "apt":
			if path.Dir(file) == aptLists && aptMatches(path.Base(file), r) {
				return r, true
			}
		case "yum":
			if r.yumID != "" && path.Dir(file) != aptLists && (dir == r.yumID || dnfHash.ReplaceAllString(dir, "") == r.yumID) {
				return r, true
			}
		}
	}
	return Repo{}, false
}

// LocalIndexes returns relative paths as notes for skipped compressed files.
// The caller can localize the explanation without parsing diagnostic prose.
func LocalIndexes(root string, repos []Repo) ([]*Index, []string, error) {
	base, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer base.Close()
	files := base.FS()
	var indexes []*Index
	var notes []string
	remaining := maxCacheBytes
	load := func(file string) error {
		repo, ok := cacheRepo(file, repos)
		if !ok {
			return nil
		}
		if len(indexes)+len(notes) >= maxCacheFiles {
			return &fs.PathError{Op: "index", Path: file, Err: fs.ErrInvalid}
		}
		if strings.HasSuffix(file, ".zst") {
			notes = append(notes, file)
			return nil
		}
		f, err := files.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		var reader io.Reader = f
		if strings.HasSuffix(file, ".gz") {
			gz, err := gzip.NewReader(f)
			if err != nil {
				return &fs.PathError{Op: "gzip", Path: file, Err: err}
			}
			defer gz.Close()
			reader = gz
		}
		parse := LoadAptPackages
		if repo.Kind == "yum" {
			parse = LoadYumPrimary
		}
		// Count decompressed bytes across all indexes. One extra byte
		// distinguishes a complete index from a truncated prefix.
		limited := &io.LimitedReader{R: reader, N: remaining + 1}
		idx, err := parse(limited, repo)
		if limited.N == 0 {
			return &fs.PathError{Op: "index", Path: file, Err: fs.ErrInvalid}
		}
		remaining = limited.N - 1
		if err != nil {
			return &fs.PathError{Op: "parse", Path: file, Err: err}
		}
		indexes = append(indexes, idx)
		return nil
	}
	for _, dir := range []string{aptLists, "var/cache/dnf", "var/cache/yum"} {
		err := fs.WalkDir(files, dir, func(file string, entry fs.DirEntry, err error) error {
			if err != nil {
				if file == dir && errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if entry.IsDir() {
				if dir == aptLists && file != dir {
					return fs.SkipDir
				}
				return nil
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			if dir == aptLists {
				if strings.HasSuffix(file, "_Packages") {
					return load(file)
				}
			} else if path.Base(path.Dir(file)) == "repodata" {
				if strings.HasSuffix(file, "primary.xml") || strings.HasSuffix(file, "primary.xml.gz") || strings.HasSuffix(file, "primary.xml.zst") {
					return load(file)
				}
			}
			return nil
		})
		if err != nil {
			return nil, notes, err
		}
	}
	return indexes, notes, nil
}
