package store

// Owner email feature (tools/owner-email-spec.md, feature 2): teams gain
// `email TEXT NOT NULL DEFAULT ''` through a NEW migration appended to the
// list. Existing databases must upgrade; earlier migrations stay unchanged
// (editing migration 1 would break fresh databases with "duplicate column").

import (
	"database/sql"
	"strconv"
	"strings"
	"testing"
)

// Number of migrations before the owner email feature (v1..v10).
const migrationsBeforeOwnerEmail = 10

func emailMigration(t *testing.T) int {
	t.Helper()
	if len(migrations) <= migrationsBeforeOwnerEmail {
		t.Fatalf("migrations = %d, want a new migration after v%d for teams.email", len(migrations), migrationsBeforeOwnerEmail)
	}
	for i := migrationsBeforeOwnerEmail; i < len(migrations); i++ {
		m := strings.ToLower(migrations[i])
		if strings.Contains(m, "teams") && strings.Contains(m, "email") {
			return i + 1
		}
	}
	t.Fatalf("no migration after v%d adds teams.email", migrationsBeforeOwnerEmail)
	return 0
}

func teamEmailColumn(t *testing.T, db *sql.DB) (typ string, notNull int, dflt sql.NullString, found bool) {
	t.Helper()
	rows, err := db.Query("SELECT type,\"notnull\",dflt_value FROM pragma_table_info('teams') WHERE name='email'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&typ, &notNull, &dflt); err != nil {
			t.Fatal(err)
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return
}

func checkEmailColumn(t *testing.T, db *sql.DB) {
	t.Helper()
	typ, notNull, dflt, found := teamEmailColumn(t, db)
	if !found {
		t.Fatal("teams has no email column")
	}
	if strings.ToUpper(typ) != "TEXT" || notNull != 1 || !dflt.Valid || dflt.String != "''" {
		t.Errorf("teams.email = type %q notnull %d default %v, want TEXT NOT NULL DEFAULT ''", typ, notNull, dflt)
	}
}

func teamEmail(t *testing.T, db *sql.DB, name string) string {
	t.Helper()
	var v sql.NullString
	if err := db.QueryRow("SELECT email FROM teams WHERE name=?", name).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if !v.Valid {
		t.Fatalf("team %s email is NULL, want ''", name)
	}
	return v.String
}

// Earlier migrations are immutable: the email column is not added there.
func TestOwnerEmailEarlierMigrationsUnchanged(t *testing.T) {
	emailMigration(t)
	if !strings.HasPrefix(migrations[0], "CREATE TABLE teams(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL);") {
		t.Errorf("migration 1 changed: %.120s", migrations[0])
	}
	for i, m := range migrations[:migrationsBeforeOwnerEmail] {
		if strings.Contains(strings.ToLower(m), "email") {
			t.Errorf("migration %d mentions email; add a new migration instead", i+1)
		}
	}
}

// Risk 6: a database at the current version (teams has (1,'ops')) opens with
// the new code, gains exactly the new migration(s) and keeps its data.
func TestOwnerEmailUpgradeExistingDatabase(t *testing.T) {
	version := emailMigration(t)
	dir := t.TempDir()
	seedVersion(t, dir, migrationsBeforeOwnerEmail)
	db := openStore(t, dir)
	expectInt(t, db, "SELECT max(version) FROM migrations", len(migrations))
	expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
	expectInt(t, db, "SELECT count(*) FROM migrations WHERE version="+strconv.Itoa(version), 1)
	checkEmailColumn(t, db)
	expectInt(t, db, "SELECT count(*) FROM teams", 1)
	if got := teamEmail(t, db, "ops"); got != "" {
		t.Errorf("existing team email = %q, want ''", got)
	}
	expectInt(t, db, "SELECT count(*) FROM team_members WHERE team_id=1", 1)
	expectInt(t, db, "SELECT count(*) FROM hosts WHERE owner_team_id=1", 1)
	expectInt(t, db, "SELECT count(*) FROM tokens", 4)

	// NOT NULL DEFAULT '': an insert without email gets '', NULL is refused.
	execSQL(t, db, "INSERT INTO teams(name) VALUES('web')")
	if got := teamEmail(t, db, "web"); got != "" {
		t.Errorf("new team email = %q, want ''", got)
	}
	if _, err := db.Exec("INSERT INTO teams(name,email) VALUES('nulled',NULL)"); err == nil {
		t.Error("teams.email accepted NULL")
	}
	execSQL(t, db, "UPDATE teams SET email='ops@example.com' WHERE name='ops'")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Opening again runs nothing twice and keeps the value.
	db = openStore(t, dir)
	expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
	if got := teamEmail(t, db, "ops"); got != "ops@example.com" {
		t.Errorf("email after reopen = %q, want ops@example.com", got)
	}
	// Deleting the team still detaches its hosts (ON DELETE SET NULL).
	execSQL(t, db, "DELETE FROM teams WHERE id=1")
	expectInt(t, db, "SELECT count(*) FROM hosts WHERE owner_team_id IS NULL", 1)
	expectInt(t, db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
}

// Every older version upgrades too, and a fresh database gets the column once.
func TestOwnerEmailUpgradeFromEveryVersion(t *testing.T) {
	emailMigration(t)
	for v := 1; v <= migrationsBeforeOwnerEmail; v++ {
		dir := t.TempDir()
		seedVersion(t, dir, v)
		db, err := Open(dir)
		if err != nil {
			t.Fatalf("upgrade from v%d: %v", v, err)
		}
		checkEmailColumn(t, db)
		if got := teamEmail(t, db, "ops"); got != "" {
			t.Errorf("from v%d: email = %q, want ''", v, got)
		}
		db.Close()
	}
}

func TestOwnerEmailFreshDatabase(t *testing.T) {
	emailMigration(t)
	dir := t.TempDir()
	db := openStore(t, dir)
	checkEmailColumn(t, db)
	expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
	execSQL(t, db, "INSERT INTO teams(name) VALUES('ops')")
	if got := teamEmail(t, db, "ops"); got != "" {
		t.Errorf("email = %q, want ''", got)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen fresh database: %v", err)
	}
	again.Close()
}
