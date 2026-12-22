package patch

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/md5" // dpkg's installed-file manifest format
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func (a *apt) rollbackSize(ctx context.Context, s Sources, p Pkg) (uint64, error) {
	if f := a.cachedArchive(s, p); f != "" && matchesArchive(ctx, a, f, p) {
		return 0, nil
	}
	return a.rebuild(ctx, p, "", nil)
}

type controlFile struct {
	header *tar.Header
	body   []byte
}

type debBackup struct {
	root     string
	control  []controlFile
	paths    []string
	sums     map[string]string
	config   map[string]string // conffile -> digest dpkg recorded for the package's own version
	edited   map[string]string // conffile -> digest of the locally changed file
	diverted map[string]string
}

// With no stage this performs only the read-only planning check. On Apply
// verify the bytes again as they are streamed into the tar, under both locks.
func (a *apt) rebuild(ctx context.Context, p Pkg, stage string, report *rebuildReport) (uint64, error) {
	name, arch := splitArch(p.Name, p.Arch)
	if !ValidName(name) || !ValidName(arch) || !ValidName(p.Version) ||
		strings.Contains(arch, ":") || (p.Name != name && p.Name != name+":"+arch) {
		return 0, os.ErrInvalid
	}
	if _, err := installedStat(a.root, "var/lib/dpkg/info"); err != nil {
		return 0, err
	}
	release, err := lockDpkg(a.root, stage != "")
	if err != nil {
		return 0, err
	}
	defer release()
	query := name
	if arch != "all" {
		query += ":" + arch
	}
	row, err := run(ctx, a.run, aptEnv, "", "dpkg-query", "-W", "--showformat="+dpkgFormat, query)
	if err != nil {
		return 0, err
	}
	fields := strings.Split(strings.TrimSpace(string(row)), "\t")
	if len(fields) != 4 || (fields[0] != name && fields[0] != query) ||
		fields[1] != p.Version || strings.TrimSpace(fields[2]) != "ii" || fields[3] != arch {
		return 0, os.ErrInvalid
	}
	status, err := run(ctx, a.run, aptEnv, "", "dpkg-query", "-s", query)
	if err != nil {
		return 0, err
	}
	deb := debBackup{root: a.root, config: map[string]string{}, edited: map[string]string{}, sums: map[string]string{}, diverted: map[string]string{}}
	if err := deb.readControl(status, Pkg{name, arch, p.Version}); err != nil {
		return 0, err
	}
	diversions, err := run(ctx, a.run, aptEnv, "", "dpkg-divert", "--list")
	if err != nil {
		return 0, err
	}
	if err := deb.readDiversions(diversions, name); err != nil {
		return 0, err
	}
	size, err := deb.data(ctx, nil)
	if err != nil || stage == "" {
		return size, err
	}
	if report != nil && size > report.remaining {
		return 0, errRebuildSpace
	}
	file := filepath.Join(stage, name+"_"+escapeVersion(p.Version)+"_"+arch+".deb")
	return size, deb.write(ctx, file, size)
}

// Preserve folded fields verbatim except for dpkg's installed-only state.
// The recorded conffile digests come back separately ("" for obsolete ones).
func packageControl(status []byte, p Pkg) ([]byte, string, map[string]string, error) {
	var out bytes.Buffer
	fields := map[string]string{}
	recorded := map[string]string{}
	key, skip := "", false
	for _, line := range lines(bytes.TrimRight(status, "\r\n")) {
		if line == "" {
			return nil, "", nil, os.ErrInvalid
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, value, ok := strings.Cut(line, ":")
			key = strings.ToLower(name)
			if _, dup := fields[key]; !ok || key == "" || dup {
				return nil, "", nil, os.ErrInvalid
			}
			fields[key] = strings.TrimSpace(value)
			switch key {
			case "status", "config-version", "conffiles", "triggers-pending", "triggers-awaited":
				skip = true
			default:
				skip = false
			}
		} else if key == "conffiles" {
			entry, obsolete := strings.CutSuffix(strings.TrimSpace(line), " obsolete")
			if i := strings.LastIndexByte(entry, ' '); i > 0 {
				if rel, ok := installedPath(entry[:i]); ok {
					recorded[rel] = strings.ToLower(entry[i+1:])
					if obsolete {
						recorded[rel] = ""
					}
				}
			}
		}
		if !skip {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	if fields["package"] != p.Name || fields["version"] != p.Version || fields["architecture"] != p.Arch ||
		fields["status"] != "install ok installed" {
		return nil, "", nil, os.ErrInvalid
	}
	// binary:Package also qualifies foreign architectures. Only co-installable
	// instances (Multi-Arch: same) use an architecture suffix in dpkg/info.
	infoName := p.Name
	if fields["multi-arch"] == "same" {
		infoName += ":" + p.Arch
	}
	return out.Bytes(), infoName, recorded, nil
}

func (d *debBackup) readControl(status []byte, p Pkg) error {
	body, infoName, recorded, err := packageControl(status, p)
	if err != nil {
		return err
	}
	d.control = append(d.control, controlFile{&tar.Header{Name: "./control", Mode: 0644, Size: int64(len(body)), Uname: "root", Gname: "root"}, body})
	base := "var/lib/dpkg/info/" + infoName + "."
	list, err := readInfo(d.root, base+"list")
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, line := range lines(list.body) {
		if line == "/." || line == "/" || line == "" {
			continue
		}
		rel, ok := installedPath(line)
		if !ok || listed[rel] {
			return os.ErrInvalid
		}
		listed[rel] = true
		d.paths = append(d.paths, rel)
	}
	// dpkg needs each listed directory before its children even when an
	// upgrade removed the entire tree. Do not invent unlisted parents.
	slices.Sort(d.paths)
	for _, ext := range []string{"preinst", "postinst", "prerm", "postrm", "config", "templates", "triggers", "shlibs", "symbols", "conffiles", "md5sums"} {
		file, err := readInfo(d.root, base+ext)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		file.header.Name = "./" + ext
		d.control = append(d.control, file)
		switch ext {
		case "conffiles":
			for _, line := range lines(file.body) {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "remove-on-upgrade ") {
					continue
				}
				rel, ok := installedPath(line)
				if !ok || !listed[rel] {
					return os.ErrInvalid
				}
				d.config[rel] = recorded[rel]
			}
		case "md5sums":
			for _, line := range lines(file.body) {
				if line == "" {
					continue
				}
				if len(line) < 35 || (line[32:34] != "  " && line[32:34] != " *") {
					return os.ErrInvalid
				}
				rel := strings.TrimPrefix(line[34:], "./")
				if _, err := hex.DecodeString(line[:32]); err != nil || !listed[rel] || d.sums[rel] != "" {
					return os.ErrInvalid
				}
				d.sums[rel] = strings.ToLower(line[:32])
			}
		}
	}
	if len(d.sums) == 0 {
		return os.ErrInvalid
	}
	// dpkg keeps listing conffiles that this version no longer ships. They
	// are not part of its archive and stay on disk whatever happens to it.
	d.paths = slices.DeleteFunc(d.paths, func(rel string) bool {
		sum, known := recorded[rel]
		_, shipped := d.config[rel]
		return known && sum == "" && !shipped
	})
	return nil
}

func readInfo(root, rel string) (controlFile, error) {
	f, err := openInstalled(root, rel)
	if err != nil {
		return controlFile{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return controlFile{}, os.ErrInvalid
	}
	h, err := tar.FileInfoHeader(st, "")
	if err != nil {
		return controlFile{}, err
	}
	b, err := io.ReadAll(f)
	if err != nil || int64(len(b)) != st.Size() {
		return controlFile{}, os.ErrInvalid
	}
	return controlFile{h, b}, nil
}

func installedPath(s string) (string, bool) {
	rel, ok := strings.CutPrefix(s, "/")
	return rel, ok && rel != "." && fs.ValidPath(rel) && !strings.ContainsAny(rel, "\\\x00")
}

// LC_ALL=C distinguishes a local diversion from one whose owning package
// installs its own replacement at the original name.
func (d *debBackup) readDiversions(b []byte, name string) error {
	for _, line := range lines(b) {
		if line == "" {
			continue
		}
		rest, local := strings.CutPrefix(line, "local ")
		rest, ok := strings.CutPrefix(rest, "diversion of ")
		if !ok || strings.Count(rest, " to /") != 1 {
			return os.ErrInvalid
		}
		from, to, _ := strings.Cut(rest, " to ")
		if !local {
			var owner string
			to, owner, ok = strings.Cut(to, " by ")
			if !ok || !ValidName(owner) {
				return os.ErrInvalid
			}
			if n, _ := splitArch(owner, ""); n == name {
				continue
			}
		}
		src, ok := installedPath(from)
		dst, valid := installedPath(to)
		if !ok || !valid || d.diverted[src] != "" {
			return os.ErrInvalid
		}
		d.diverted[src] = dst
	}
	return nil
}

// On merged-/usr systems /bin, /sbin and /lib* are links to the directories
// below /usr, while many packages still ship files under the old names. Only
// this exact system-wide layout is followed, never other directory links.
func mergedUsr(root, rel string) string {
	top, _, _ := strings.Cut(rel, "/")
	switch top {
	case "bin", "sbin", "lib", "lib32", "lib64", "libx32":
		link, err := os.Readlink(filepath.Join(root, top))
		link = strings.TrimPrefix(filepath.ToSlash(link), "/")
		if err == nil && link == "usr/"+top {
			return "usr/" + rel
		}
	}
	return rel
}

func installedStat(root, rel string) (os.FileInfo, error) {
	dir := root
	for {
		part, rest, more := strings.Cut(rel, "/")
		dir = filepath.Join(dir, part)
		st, err := os.Lstat(dir)
		if err != nil || !more {
			return st, err
		}
		if !st.IsDir() {
			return nil, os.ErrInvalid
		}
		rel = rest
	}
}

// Preserve listed directories and their metadata without recursing into them.
func (d *debBackup) data(ctx context.Context, tw *tar.Writer) (uint64, error) {
	parents := map[string]bool{}
	for _, rel := range d.paths {
		for dir := path.Dir(rel); dir != "." && !parents[dir]; dir = path.Dir(dir) {
			parents[dir] = true
		}
	}
	var size uint64
	for _, c := range d.control {
		size += uint64(len(c.body))
	}
	for _, rel := range d.paths {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		src := d.diverted[rel]
		if src == "" {
			src = rel
		}
		src = mergedUsr(d.root, src)
		st, err := installedStat(d.root, src)
		if err != nil {
			return 0, err
		}
		var link string
		_, config := d.config[rel]
		switch {
		case parents[rel] && !st.IsDir():
			return 0, os.ErrInvalid
		case st.Mode().IsRegular():
			if !config && d.sums[rel] == "" {
				return 0, os.ErrInvalid
			}
		case d.sums[rel] != "" || config:
			return 0, os.ErrInvalid
		case st.IsDir():
			// A directory needs a tar header even if it has children.
		case st.Mode()&os.ModeSymlink != 0:
			link, err = os.Readlink(filepath.Join(d.root, filepath.FromSlash(src)))
			if err != nil {
				return 0, err
			}
		default:
			return 0, os.ErrInvalid
		}
		h, err := tar.FileInfoHeader(st, link)
		if err != nil || uint64(h.Size) > ^uint64(0)-size {
			return 0, os.ErrInvalid
		}
		// dpkg compares whole seconds only, and its tar reader does not need
		// the access and change times that GNU headers would carry.
		h.ModTime = h.ModTime.Truncate(time.Second)
		h.AccessTime, h.ChangeTime = time.Time{}, time.Time{}
		if d.edited[rel] != "" {
			h.Size++
		}
		size += uint64(h.Size)
		h.Name = "./" + rel
		if st.IsDir() {
			h.Name += "/"
		}
		var dst io.Writer = io.Discard
		if tw != nil {
			h.Format = tar.FormatGNU
			if err := tw.WriteHeader(h); err != nil {
				return 0, err
			}
			dst = tw
		}
		if st.Mode().IsRegular() {
			sum, err := copyInstalled(d.root, src, st, dst)
			if err != nil {
				return 0, err
			}
			switch want := d.sums[rel]; {
			case !config && sum != want:
				return 0, os.ErrInvalid
			case !config:
			case tw == nil && sum != d.config[rel]:
				// The original text is gone. Shipping the edited file as is
				// would make dpkg record the edits as the package default, and
				// the next upgrade would replace them without asking. A final
				// newline keeps the archive usable and the file "edited": the
				// restore keeps the one on disk (--force-confold).
				d.edited[rel] = sum
				size++
			case tw != nil && d.edited[rel] != "":
				if sum != d.edited[rel] {
					return 0, os.ErrInvalid
				}
				if _, err := io.WriteString(tw, "\n"); err != nil {
					return 0, err
				}
			case sum != d.config[rel]:
				return 0, os.ErrInvalid
			}
		}
	}
	return size, nil
}

func copyInstalled(root, src string, st os.FileInfo, dst io.Writer) (string, error) {
	f, err := openInstalled(root, src)
	if err != nil {
		return "", err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) || !actual.Mode().IsRegular() {
		return "", os.ErrInvalid
	}
	h := md5.New()
	n, err := io.Copy(io.MultiWriter(dst, h), f)
	if err != nil || n != st.Size() {
		return "", os.ErrInvalid
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
