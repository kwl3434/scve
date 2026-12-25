package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kwl3434/scve/internal/auth"
	"modernc.org/sqlite"
)

// Copy writes a consistent copy of the database in dir to the folder to. A
// manager may use the database meanwhile: its writes wait for the moment that
// reading the pages takes. A plain copy of the file would mix pages from
// before and after a write. Copy neither creates nor migrates a database.
func Copy(dir, to string) error {
	if _, err := os.Stat(filepath.Join(dir, File)); err != nil {
		return err
	}
	target := filepath.Join(to, File)
	f, err := auth.CreatePrivate(target)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	from, err := location(filepath.Join(dir, File), "mode=rw&_pragma=busy_timeout(30000)")
	if err != nil {
		return err
	}
	copied, err := location(target, "mode=rw")
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", from)
	if err != nil {
		return err
	}
	defer db.Close()
	c, err := db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer c.Close()
	err = c.Raw(func(driver any) error {
		source, ok := driver.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return errors.New("the SQLite driver cannot copy a database")
		}
		b, err := source.NewBackup(copied)
		if err != nil {
			return err
		}
		// All pages in one step: with several, a busy manager would make the
		// copy start again and again.
		more, err := b.Step(-1)
		if err == nil && more {
			err = errors.New("the copy is not complete")
		}
		return errors.Join(err, b.Finish())
	})
	if err != nil {
		return err
	}
	return Check(to)
}

// Check refuses a damaged database in dir.
func Check(dir string) error {
	uri, err := location(filepath.Join(dir, File), "mode=ro")
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRow("PRAGMA quick_check(1)").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("the database is damaged: %s", result)
	}
	return nil
}
