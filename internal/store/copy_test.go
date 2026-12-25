package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A copy of the plain file taken while somebody writes is damaged most of the
// time, and nobody notices before the day it is needed.
func TestCopyWhileInUse(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER, pad TEXT); CREATE INDEX i ON t(v,pad);
		WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<3000) INSERT INTO t SELECT x,0,hex(randomblob(50)) FROM n`); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan bool), make(chan error, 1)
	go func() {
		for n := 1; ; n++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			// Every row gets the same number, in one transaction.
			if _, err := db.Exec("UPDATE t SET v=?, pad=hex(randomblob(50))", n); err != nil {
				done <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	for range 5 {
		to := t.TempDir()
		if err := Copy(dir, to); err != nil {
			t.Fatal(err)
		}
		c, err := Open(to)
		if err != nil {
			t.Fatal(err)
		}
		var low, high, rows int
		if err := c.QueryRow("SELECT min(v),max(v),count(*) FROM t").Scan(&low, &high, &rows); err != nil || low != high || rows != 3000 {
			t.Errorf("a mix of two moments: %d to %d, %d rows, %v", low, high, rows, err)
		}
		c.Close()
	}
	close(stop)
	if err := <-done; err != nil {
		t.Errorf("a write failed during the copy: %v", err)
	}
}

func TestCopyRefuses(t *testing.T) {
	empty := t.TempDir()
	if err := Copy(empty, t.TempDir()); !os.IsNotExist(err) {
		t.Errorf("no database: %v", err)
	}
	if list, _ := os.ReadDir(empty); len(list) != 0 {
		t.Errorf("Copy created %v", list)
	}
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE t(v TEXT); WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<5000) INSERT INTO t SELECT hex(randomblob(100)) FROM n"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	path := filepath.Join(dir, File)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clear(b[len(b)/2 : len(b)/2+20000])
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Copy(dir, t.TempDir()); err == nil {
		t.Error("a damaged database was copied without an error")
	}
}
