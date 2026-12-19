package store

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/kwl3434/scve/internal/auth"
	_ "modernc.org/sqlite"
)

// Array positions are immutable migration numbers, starting at 1.
var migrations = []string{
	`CREATE TABLE teams(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL);
CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL,language TEXT NOT NULL,disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE team_members(user_id INTEGER REFERENCES users ON DELETE CASCADE,team_id INTEGER REFERENCES teams ON DELETE CASCADE,PRIMARY KEY(user_id,team_id));
CREATE TABLE hosts(id INTEGER PRIMARY KEY AUTOINCREMENT,machine_id TEXT UNIQUE NOT NULL,hostname TEXT,os TEXT,ecosystem TEXT,group_name TEXT,owner_team_id INTEGER REFERENCES teams ON DELETE SET NULL,agent_version TEXT,last_seen TEXT,last_inventory TEXT);
CREATE TABLE findings(
 host_id INTEGER REFERENCES hosts ON DELETE CASCADE,
 package TEXT, cve_id TEXT, data TEXT NOT NULL,
 urgent_sent INTEGER DEFAULT 0, late_sent INTEGER DEFAULT 0,
 source TEXT GENERATED ALWAYS AS (json_extract(data,'$.source')) VIRTUAL,
 advisories TEXT GENERATED ALWAYS AS (json_extract(data,'$.advisories')) VIRTUAL,
 installed_version TEXT GENERATED ALWAYS AS (json_extract(data,'$.installed_version')) VIRTUAL,
 fixed_version TEXT GENERATED ALWAYS AS (json_extract(data,'$.fixed_version')) VIRTUAL,
 kev INTEGER GENERATED ALWAYS AS (json_extract(data,'$.kev')) VIRTUAL,
 epss REAL GENERATED ALWAYS AS (json_extract(data,'$.epss')) VIRTUAL,
 priority TEXT GENERATED ALWAYS AS (json_extract(data,'$.priority')) VIRTUAL,
 due TEXT GENERATED ALWAYS AS (json_extract(data,'$.due')) VIRTUAL,
 fix TEXT GENERATED ALWAYS AS (json_extract(data,'$.fix')) VIRTUAL,
 status TEXT GENERATED ALWAYS AS (json_extract(data,'$.status')) VIRTUAL,
 first_seen TEXT GENERATED ALWAYS AS (json_extract(data,'$.first_seen')) VIRTUAL,
 last_seen TEXT GENERATED ALWAYS AS (json_extract(data,'$.last_seen')) VIRTUAL,
 fixed_at TEXT GENERATED ALWAYS AS (json_extract(data,'$.fixed_at')) VIRTUAL,
 PRIMARY KEY(host_id,package,cve_id)
);
CREATE INDEX finding_status ON findings(status,priority);
CREATE TABLE exceptions(id INTEGER PRIMARY KEY AUTOINCREMENT,cve_id TEXT,host_id INTEGER REFERENCES hosts ON DELETE CASCADE,reason TEXT,until TEXT,created_by TEXT,created_at TEXT);
CREATE TABLE tokens(id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT,hash TEXT UNIQUE NOT NULL,scope TEXT,host_id INTEGER REFERENCES hosts ON DELETE CASCADE,group_name TEXT,created_by INTEGER REFERENCES users ON DELETE CASCADE,expires_at TEXT,last_used TEXT);
CREATE TABLE audit_events(id INTEGER PRIMARY KEY,time TEXT,actor TEXT,via TEXT,action TEXT,target TEXT,detail TEXT);
CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);`,
	`CREATE TABLE deliveries(id INTEGER PRIMARY KEY AUTOINCREMENT,target INTEGER,event TEXT,attempts INTEGER DEFAULT 0,retry_at INTEGER DEFAULT 0);
CREATE TABLE history(host_id INTEGER REFERENCES hosts ON DELETE CASCADE,package TEXT,cve_id TEXT,priority TEXT,status TEXT,changed INTEGER,first_seen INTEGER);
CREATE INDEX history_host ON history(host_id,changed);`,
	// An exchanged agent credential belongs to its host, even before the
	// first inventory binds it. Detach only those credentials before the
	// user cascade runs. The host cascade still revokes bound credentials.
	`CREATE TRIGGER detach_agent_issuer BEFORE DELETE ON users
BEGIN
 UPDATE tokens SET created_by=NULL WHERE created_by=OLD.id AND kind='agent';
END;`,
	// M3b server rollouts: plans, their hosts, signed jobs, job events and
	// holds. Hosts gain the patch fields reported in the inventory.
	`CREATE TABLE plans(id INTEGER PRIMARY KEY AUTOINCREMENT,group_name TEXT NOT NULL DEFAULT '',ecosystem TEXT NOT NULL,package TEXT NOT NULL,target_version TEXT NOT NULL,priority TEXT NOT NULL,state TEXT NOT NULL,reason TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,approved_by TEXT,approved_at TEXT,start_after TEXT,updated_at TEXT NOT NULL);
CREATE INDEX plan_key ON plans(group_name,ecosystem,package,state);
CREATE TABLE plan_hosts(plan_id INTEGER NOT NULL REFERENCES plans ON DELETE CASCADE,host_id INTEGER NOT NULL REFERENCES hosts ON DELETE CASCADE,ring INTEGER NOT NULL,state TEXT NOT NULL,job_id TEXT,tx_id TEXT,updated_at TEXT NOT NULL,hold_recorded INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(plan_id,host_id));
CREATE INDEX plan_host_state ON plan_hosts(host_id,state);
CREATE TABLE jobs(id TEXT PRIMARY KEY,plan_id INTEGER NOT NULL REFERENCES plans ON DELETE CASCADE,host_id INTEGER NOT NULL REFERENCES hosts ON DELETE CASCADE,document BLOB NOT NULL,signature BLOB NOT NULL,state TEXT NOT NULL,issued_at TEXT NOT NULL,not_after TEXT NOT NULL);
CREATE INDEX job_host ON jobs(host_id,state);
CREATE TABLE job_events(job_id TEXT NOT NULL REFERENCES jobs ON DELETE CASCADE,time TEXT NOT NULL,step TEXT NOT NULL,status TEXT NOT NULL,detail_key TEXT,params TEXT,detail TEXT,UNIQUE(job_id,time,step,status));
CREATE TABLE holds(id INTEGER PRIMARY KEY AUTOINCREMENT,host_id INTEGER NOT NULL REFERENCES hosts ON DELETE CASCADE,package TEXT NOT NULL,plan_id INTEGER REFERENCES plans ON DELETE SET NULL,reason TEXT,created_at TEXT NOT NULL);
ALTER TABLE hosts ADD COLUMN allow_patch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN stateful INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN engine TEXT NOT NULL DEFAULT 'none';`,
	// M3b review 1: track the approving user id for remediator re-approval checks,
	// and store per-host skip reasons (e.g. patch.reason.notEnabled).
	`ALTER TABLE plans ADD COLUMN approved_by_uid INTEGER REFERENCES users ON DELETE SET NULL;
ALTER TABLE plan_hosts ADD COLUMN reason TEXT NOT NULL DEFAULT '';`,
	// Preserve the approving user's role so deleting a remediator still forces
	// re-approval when another host joins, while admin approvals remain unaffected.
	`ALTER TABLE plans ADD COLUMN approved_by_role TEXT NOT NULL DEFAULT '';`,
}

func Open(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path, err := filepath.Abs(filepath.Join(dir, "scve.db"))
	if err != nil {
		return nil, err
	}
	f, err := auth.CreatePrivate(path)
	if err == nil {
		err = f.Close()
	}
	if err != nil && !os.IsExist(err) {
		return nil, err
	}
	// Foreign keys must remain enabled if database/sql replaces a connection.
	// Percent-encode the data path separately from driver options.
	uri := url.URL{
		Scheme:   "file",
		Path:     "/" + strings.TrimPrefix(filepath.ToSlash(path), "/"),
		RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)",
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Do not serve requests if the driver ignored the per-connection setting.
	var enabled int
	if err = tx.QueryRow("PRAGMA foreign_keys").Scan(&enabled); err != nil {
		return err
	}
	if enabled != 1 {
		return errors.New("SQLite foreign key enforcement is required")
	}
	if _, err = tx.Exec("CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY)"); err != nil {
		return err
	}
	var n, count, first int
	if err = tx.QueryRow("SELECT coalesce(max(version),0),count(*),coalesce(min(version),1) FROM migrations").Scan(&n, &count, &first); err != nil {
		return err
	}
	if n > len(migrations) || first != 1 || n != count {
		return errors.New("unsupported database version")
	}
	for i := n; i < len(migrations); i++ {
		if _, err = tx.Exec(migrations[i]); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO migrations VALUES(?)", i+1); err != nil {
			return err
		}
	}
	return tx.Commit()
}
