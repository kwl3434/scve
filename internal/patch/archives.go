package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type archiveReader interface {
	metadata(context.Context, string) (Pkg, error)
}

// https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html
func (a *apt) metadata(ctx context.Context, f string) (Pkg, error) {
	if filepath.Ext(f) != ".deb" {
		return Pkg{}, os.ErrInvalid
	}
	b, err := run(ctx, a.run, aptEnv, "", "dpkg-deb", "-f", f, "Package", "Architecture", "Version")
	if err != nil {
		return Pkg{}, err
	}
	var p Pkg
	for _, l := range lines(b) {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			p.Name = v
		case "Architecture":
			p.Arch = v
		case "Version":
			p.Version = v
		}
	}
	if !ValidName(p.Name) || !ValidName(p.Arch) || !ValidName(p.Version) {
		return Pkg{}, os.ErrInvalid
	}
	return p, nil
}

// https://rpm.org/docs/6.0.x/man/rpm.8
// https://rpm.org/docs/6.0.x/man/rpmkeys.8
func (d *dnf) metadata(ctx context.Context, f string) (Pkg, error) {
	if filepath.Ext(f) != ".rpm" {
		return Pkg{}, os.ErrInvalid
	}
	b, err := run(ctx, d.run, rpmEnv, "", "rpm", "-qp", "--qf", rpmFormat, f)
	if err != nil {
		return Pkg{}, err
	}
	pkgs := parseRPMQuery(b)
	if len(pkgs) != 1 {
		return Pkg{}, os.ErrInvalid
	}
	// Check payload digests as well as header identity.
	if _, err := run(ctx, d.run, rpmEnv, "", "rpm", "-K", "--nosignature", f); err != nil {
		return Pkg{}, err
	}
	return pkgs[0], nil
}
func matchesArchive(ctx context.Context, reader archiveReader, f string, want Pkg) bool {
	info, err := os.Lstat(f)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	got, err := reader.metadata(ctx, f)
	n, a := splitArch(want.Name, want.Arch)
	return err == nil && got.Name == n && got.Arch != "" && (a == "" || got.Arch == a) && got.Version == want.Version
}

func digest(f string) (string, error) {
	in, err := os.Open(f)
	if err != nil {
		return "", err
	}
	defer in.Close()
	h := sha256.New()
	if _, err = io.Copy(h, in); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Recheck old journals and files replaced since Fetch, including RPM epochs
// which are not part of conventional file names.
func (e *Engine) oldFile(ctx context.Context, tx *Tx, c Change) string {
	f := oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From)
	if f == "" {
		return ""
	}
	if r, ok := e.PM.(archiveReader); ok && !matchesArchive(ctx, r, f, Pkg{c.Name, c.Arch, c.From}) {
		return ""
	}
	if want := tx.Digests[f]; want != "" {
		if got, err := digest(f); err != nil || got != want {
			return ""
		}
	}
	return f
}

// Each attempt gets an empty staging directory. A partial file left behind
// by a failed download can never be mistaken for a successful retry.
func saveArchive(ctx context.Context, r archiveReader, dir string, p Pkg, cache string, download func(string) error) (string, error) {
	if f := findIn(dir, p); f != "" {
		if validCached(ctx, r, f, p) {
			return f, nil
		}
		return "", nil
	}
	src := cache
	if src == "" || !validCached(ctx, r, src, p) {
		stage, err := os.MkdirTemp(dir, ".fetch-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(stage)
		if err := download(stage); err != nil {
			if errors.Is(err, ErrDBLocked) || ctx.Err() != nil {
				return "", err
			}
			return "", nil
		}
		src = findIn(stage, p)
		if !matchesArchive(ctx, r, src, p) {
			return "", nil
		}
	}
	f, err := copyInto(dir, src)
	if err != nil {
		return "", err
	}
	if !matchesArchive(ctx, r, f, p) {
		return "", nil
	}
	if err := syncDir(dir); err != nil {
		return "", err
	}
	return f, nil
}

// apt-get download verifies the repository checksum. For an existing deb
// also walk its compressed payload; -f alone only reads control.tar.
// https://manpages.debian.org/bookworm/dpkg/dpkg-deb.1.en.html
func validCached(ctx context.Context, r archiveReader, f string, p Pkg) bool {
	if !matchesArchive(ctx, r, f, p) {
		return false
	}
	if a, ok := r.(*apt); ok {
		_, err := run(ctx, a.run, aptEnv, "", "dpkg-deb", "--contents", f)
		return err == nil
	}
	return true
}
