package store_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/store"
	_ "modernc.org/sqlite"
)

func TestOpenCreatesM3bSchema(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, table := range []string{"plans", "plan_hosts", "jobs", "job_events", "holds"} {
		var name string
		if err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("missing table %s: %v", table, err)
		}
	}

	// Host patch defaults and foreign key cascades.
	if _, err := db.Exec("INSERT INTO hosts(machine_id,hostname) VALUES('m1','h1')"); err != nil {
		t.Fatal(err)
	}
	var hostID int64
	var allow, stateful int
	var engine string
	if err := db.QueryRow("SELECT id,allow_patch,stateful,engine FROM hosts WHERE machine_id='m1'").Scan(&hostID, &allow, &stateful, &engine); err != nil {
		t.Fatal(err)
	}
	if allow != 0 || stateful != 0 || engine != "none" {
		t.Errorf("host patch defaults = (%d,%d,%q), want (0,0,none)", allow, stateful, engine)
	}

	res, err := db.Exec(`INSERT INTO plans(group_name,ecosystem,package,target_version,priority,state,created_at,updated_at)
		VALUES('web','Debian:12','glibc','2.36-9+deb12u8','urgent','needs-approval','2026-12-19T00:00:00Z','2026-12-19T00:00:00Z')`)
	if err != nil {
		t.Fatal(err)
	}
	planID, _ := res.LastInsertId()
	if _, err := db.Exec("INSERT INTO plan_hosts(plan_id,host_id,ring,state,updated_at) VALUES(?,?,0,'sent','2026-12-19T00:00:00Z')", planID, hostID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO jobs(id,plan_id,host_id,document,signature,state,issued_at,not_after) VALUES('0123456789abcdef0123456789abcdef',?,?,?,?,'sent','2026-12-19T00:00:00Z','2026-12-19T01:00:00Z')",
		planID, hostID, []byte("{}"), []byte("sig")); err != nil {
		t.Fatal(err)
	}
	// Duplicate job_events (same job_id, time, step, status) are ignored.
	for i := 0; i < 2; i++ {
		if _, err := db.Exec("INSERT OR IGNORE INTO job_events(job_id,time,step,status) VALUES('0123456789abcdef0123456789abcdef','2026-12-19T00:01:00Z','installing','started')"); err != nil {
			t.Fatal(err)
		}
	}
	var evCount int
	if err := db.QueryRow("SELECT count(*) FROM job_events").Scan(&evCount); err != nil || evCount != 1 {
		t.Fatalf("job_events count = %d (%v), want 1", evCount, err)
	}
	if _, err := db.Exec("INSERT INTO holds(host_id,package,plan_id,reason,created_at) VALUES(?,'glibc',?,'rolled-back','2026-12-19T00:02:00Z')", hostID, planID); err != nil {
		t.Fatal(err)
	}
	// Deleting a plan sets holds.plan_id to NULL and cascades plan_hosts and jobs.
	if _, err := db.Exec("DELETE FROM plans WHERE id=?", planID); err != nil {
		t.Fatal(err)
	}
	var holdPlan sql.NullInt64
	if err := db.QueryRow("SELECT plan_id FROM holds WHERE host_id=?", hostID).Scan(&holdPlan); err != nil || holdPlan.Valid {
		t.Fatalf("holds.plan_id after plan delete = %+v (%v), want NULL", holdPlan, err)
	}
	var jobsLeft int
	if err := db.QueryRow("SELECT count(*) FROM jobs").Scan(&jobsLeft); err != nil || jobsLeft != 0 {
		t.Fatalf("jobs left after plan delete = %d (%v), want 0", jobsLeft, err)
	}
	// Deleting the host cascades its holds.
	if _, err := db.Exec("DELETE FROM hosts WHERE id=?", hostID); err != nil {
		t.Fatal(err)
	}
	var holdsLeft int
	if err := db.QueryRow("SELECT count(*) FROM holds").Scan(&holdsLeft); err != nil || holdsLeft != 0 {
		t.Fatalf("holds left after host delete = %d (%v), want 0", holdsLeft, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening an already migrated store succeeds.
	db2, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	db2.Close()
}

func TestMigrateFromV3ToV4(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "scve.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"CREATE TABLE migrations(version INTEGER PRIMARY KEY)",
		"INSERT INTO migrations VALUES(1),(2),(3)",
		"CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL)",
		"CREATE TABLE hosts(id INTEGER PRIMARY KEY AUTOINCREMENT,machine_id TEXT UNIQUE NOT NULL,hostname TEXT)",
		"INSERT INTO hosts(machine_id,hostname) VALUES('legacy-host','legacy.example.test')",
	} {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(dir)
	if err != nil {
		t.Fatalf("Open upgrading v3 -> v4: %v", err)
	}
	defer db.Close()
	var ver int
	if err := db.QueryRow("SELECT max(version) FROM migrations").Scan(&ver); err != nil || ver < 4 {
		t.Fatalf("migration version = %d (%v), want >= 4", ver, err)
	}
	var allow, stateful int
	var engine string
	if err := db.QueryRow("SELECT allow_patch,stateful,engine FROM hosts WHERE machine_id='legacy-host'").Scan(&allow, &stateful, &engine); err != nil {
		t.Fatal(err)
	}
	if allow != 0 || stateful != 0 || engine != "none" {
		t.Errorf("migrated host patch fields = (%d,%d,%q), want (0,0,none)", allow, stateful, engine)
	}
}
