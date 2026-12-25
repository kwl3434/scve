package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/store"
)

// A backup is a .tar.gz with the files that nobody can create again: the
// database, the key that signs jobs and the certificate that agents have
// pinned. The vulnerability data is large and public, so it is not included.
var backupFiles = []string{store.File, SigningKeyFile, certificateFile}

var (
	ErrNotBackup    = errors.New("not a complete backup")
	ErrDataExists   = errors.New("the folder already has the data of a manager")
	ErrNoSigningKey = errors.New("the signing key is missing")
)

// HasData reports whether dir has the database of a manager.
func HasData(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, store.File))
	return err == nil && st.Mode().IsRegular()
}

// Backup writes the data of the manager in dir to out. The manager may run.
func Backup(dir string, out io.Writer) error {
	tmp, err := os.MkdirTemp(dir, ".backup-*") // for its owner only
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := store.Copy(dir, tmp); err != nil {
		return err
	}
	// Never save a backup that starts with another key: agents would refuse it.
	if _, err := readSigningKey(filepath.Join(dir, SigningKeyFile)); err != nil {
		return err
	}
	z := gzip.NewWriter(out)
	t := tar.NewWriter(z)
	for _, name := range backupFiles {
		path := filepath.Join(dir, name)
		if name == store.File {
			path = filepath.Join(tmp, name)
		}
		err := addFile(t, name, path)
		if name == certificateFile && errors.Is(err, os.ErrNotExist) {
			continue // this manager uses a certificate of its owner
		}
		if err != nil {
			return err
		}
	}
	return errors.Join(t.Close(), z.Close())
}

func addFile(t *tar.Writer, name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: st.Size(), ModTime: st.ModTime(), Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err = io.CopyN(t, f, st.Size())
	return err
}

// Restore puts a backup into dir, which must not have the data of a manager.
// It turns the emergency stop on: the plans in the backup are as old as the
// backup, and nobody may want them to go on.
func Restore(dir string, in io.Reader) error {
	if err := auth.PrivateDir(dir); err != nil {
		return err
	}
	for _, name := range backupFiles {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return ErrDataExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	tmp, err := os.MkdirTemp(dir, ".restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	found, err := extract(tmp, in)
	if err != nil {
		return err
	}
	if !slices.Contains(found, store.File) || !slices.Contains(found, SigningKeyFile) {
		return ErrNotBackup
	}
	if err := store.Check(tmp); err != nil {
		return errors.Join(ErrNotBackup, err)
	}
	// Opening it also brings the database to this version.
	s, err := open(Config{DataDir: tmp})
	if err != nil {
		return err
	}
	err = s.transaction(context.Background(), func(q *request) {
		q.set("emergency_stop", jsonText(emergencyStop{On: true, Reason: "restored from a backup", By: "system", At: stamp(q.now)}))
		q.audit("system", "api", "restore", "backup")
	})
	if err := errors.Join(err, s.Close()); err != nil {
		return err
	}
	// The database last: with it the data is complete.
	for _, name := range []string{SigningKeyFile, certificateFile, store.File} {
		if !slices.Contains(found, name) {
			continue
		}
		if err := os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func extract(dir string, in io.Reader) (found []string, err error) {
	z, err := gzip.NewReader(in)
	if err != nil {
		return nil, errors.Join(ErrNotBackup, err)
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return found, nil
		}
		if err != nil {
			return nil, errors.Join(ErrNotBackup, err)
		}
		// Only names that we wrote, so nothing can leave the folder.
		if h.Typeflag != tar.TypeReg || !slices.Contains(backupFiles, h.Name) || slices.Contains(found, h.Name) ||
			h.Name != store.File && h.Size > 1<<20 {
			return nil, ErrNotBackup
		}
		f, err := auth.CreatePrivate(filepath.Join(dir, h.Name))
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(f, t)
		if err == nil {
			err = f.Sync()
		}
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		found = append(found, h.Name)
	}
}
