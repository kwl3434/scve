package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

func openStore(t *testing.T, dir string) *sql.DB {
	t.Helper()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func execSQL(t *testing.T, db *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := db.Exec(stmt, args...); err != nil {
		t.Fatal(err)
	}
}

func expectInt(t *testing.T, db *sql.DB, query string, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow(query).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("%s returned %d, want %d", query, got, want)
	}
}

// Build an actual earlier schema, without running any later migrations.
func seedVersion(t *testing.T, dir string, version int) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "scve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	execSQL(t, db, "CREATE TABLE migrations(version INTEGER PRIMARY KEY)")
	for i, migration := range migrations[:version] {
		execSQL(t, db, migration)
		execSQL(t, db, "INSERT INTO migrations VALUES(?)", i+1)
	}
	execSQL(t, db, `INSERT INTO teams(id,name) VALUES(1,'ops');
INSERT INTO users(id,name,password_hash,role,language) VALUES(1,'owner','','admin','en');
INSERT INTO team_members VALUES(1,1);
INSERT INTO hosts(id,machine_id,owner_team_id) VALUES(1,'machine',1);
INSERT INTO tokens(kind,hash,host_id,created_by) VALUES
 ('enroll',hex(randomblob(32)),NULL,1),('api',hex(randomblob(32)),NULL,1),
 ('agent',hex(randomblob(32)),1,1),('agent',hex(randomblob(32)),NULL,1);
INSERT INTO findings(host_id,package,cve_id,data) VALUES(1,'pkg','cve','{}');
INSERT INTO exceptions(cve_id,host_id) VALUES('cve',1),('cve',NULL);`)
}

func TestNumberedMigrations(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data #1 & 100%")
	db := openStore(t, dir)
	expectInt(t, db, "SELECT count(*) FROM migrations WHERE version IN (1,2,3)", 3)
	expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
	expectInt(t, db, "PRAGMA foreign_keys", 1)
	db.SetMaxIdleConns(0) // Every statement now uses a replacement connection.
	expectInt(t, db, "PRAGMA foreign_keys", 1)
	expectInt(t, db, "PRAGMA busy_timeout", 30000)
}

func TestMigrationPreservesAgentCredentials(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("from_v%d", version), func(t *testing.T) {
			dir := t.TempDir()
			seedVersion(t, dir, version)
			db := openStore(t, dir)
			expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
			expectInt(t, db, "SELECT count(*) FROM team_members", 1)
			expectInt(t, db, "SELECT count(*) FROM deliveries", 0)
			expectInt(t, db, "SELECT count(*) FROM tokens WHERE created_by=1", 4)
			execSQL(t, db, "INSERT INTO history(host_id) VALUES(1)")
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}

			db = openStore(t, dir)
			expectInt(t, db, "SELECT count(*) FROM history", 1)
			execSQL(t, db, "DELETE FROM teams WHERE id=1")
			expectInt(t, db, "SELECT count(*) FROM team_members", 0)
			expectInt(t, db, "SELECT count(*) FROM hosts WHERE owner_team_id IS NULL", 1)
			execSQL(t, db, "DELETE FROM users WHERE id=1")
			expectInt(t, db, "SELECT count(*) FROM tokens", 2)
			expectInt(t, db, "SELECT count(*) FROM tokens WHERE kind='agent' AND created_by IS NULL", 2)
			expectInt(t, db, "SELECT count(*) FROM tokens WHERE host_id=1", 1)
			expectInt(t, db, "SELECT count(*) FROM findings", 1)
			execSQL(t, db, "DELETE FROM hosts WHERE id=1")
			expectInt(t, db, "SELECT count(*) FROM tokens", 1)
			expectInt(t, db, "SELECT count(*) FROM tokens WHERE host_id IS NULL", 1)
			expectInt(t, db, "SELECT count(*) FROM findings", 0)
			expectInt(t, db, "SELECT count(*) FROM history", 0)
			expectInt(t, db, "SELECT count(*) FROM exceptions WHERE host_id IS NOT NULL", 0)
			expectInt(t, db, "SELECT count(*) FROM exceptions WHERE host_id IS NULL", 1)
			expectInt(t, db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
		})
	}
}

func TestRejectInvalidMigrationHistory(t *testing.T) {
	for name, stmt := range map[string]string{
		"missing_first": "DELETE FROM migrations WHERE version=1",
		"gap":           "DELETE FROM migrations WHERE version=2",
		"future":        "INSERT INTO migrations VALUES(99999)",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			db := openStore(t, dir)
			execSQL(t, db, stmt)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if unexpected, err := Open(dir); err == nil {
				unexpected.Close()
				t.Fatal("accepted an invalid migration history")
			}
		})
	}
}

func TestMigrationRollback(t *testing.T) {
	dir := t.TempDir()
	seedVersion(t, dir, 1)
	db, err := sql.Open("sqlite", filepath.Join(dir, "scve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Force v2 to fail after creating deliveries.
	execSQL(t, db, "CREATE TABLE history(id INTEGER)")
	if unexpected, err := Open(dir); err == nil {
		unexpected.Close()
		t.Fatal("migration with conflicting table succeeded")
	}
	expectInt(t, db, "SELECT count(*) FROM migrations", 1)
	expectInt(t, db, "SELECT count(*) FROM sqlite_schema WHERE name='deliveries'", 0)
	expectInt(t, db, "SELECT count(*) FROM tokens", 4)
	execSQL(t, db, "DROP TABLE history")
	expectInt(t, openStore(t, dir), "SELECT count(*) FROM migrations", len(migrations))
}
