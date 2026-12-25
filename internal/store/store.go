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

// File is the name of the database in the data folder.
const File = "scve.db"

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
	// Preserve the user id (including after account deletion) and the
	// conditions a human actually approved. Never infer identity from a name.
	`ALTER TABLE plans ADD COLUMN approved_by_kind TEXT;
ALTER TABLE plans ADD COLUMN approved_by_user_id INTEGER;
UPDATE plans SET approved_by_user_id=approved_by_uid,
 approved_by_kind=CASE WHEN approved_by_role='policy' THEN 'policy'
 WHEN approved_by_uid IS NOT NULL OR approved_by_role IN ('admin','remediator') THEN 'user' END;
ALTER TABLE hosts ADD COLUMN reboot_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plan_hosts ADD COLUMN approved_stateful INTEGER NOT NULL DEFAULT 0;
ALTER TABLE plan_hosts ADD COLUMN approved_hold INTEGER NOT NULL DEFAULT 0;

-- Keep immutable rollout history apart from live inventory and credentials.
CREATE TABLE archived_plan_hosts(
 plan_id INTEGER,host_id INTEGER,ring INTEGER,state TEXT,job_id TEXT,tx_id TEXT,updated_at TEXT,
 hold_recorded INTEGER,reason TEXT,approved_stateful INTEGER,approved_hold INTEGER,hostname TEXT,owner_team_id INTEGER
);
CREATE UNIQUE INDEX archived_members ON archived_plan_hosts(plan_id,host_id);
CREATE TABLE archived_jobs(
 id TEXT,plan_id INTEGER,host_id INTEGER,document BLOB,signature BLOB,state TEXT,issued_at TEXT,not_after TEXT
);
CREATE UNIQUE INDEX archived_job_ids ON archived_jobs(id);
CREATE TABLE archived_events(
 seq INTEGER,job_id TEXT,time TEXT,step TEXT,status TEXT,detail_key TEXT,params TEXT,detail TEXT
);
CREATE INDEX archived_event_jobs ON archived_events(job_id);
CREATE TABLE archived_holds(id INTEGER,host_id INTEGER,package TEXT,plan_id INTEGER,reason TEXT,created_at TEXT);`,
	// Replace the views and trigger on existing v7 databases too. Live
	// tables can grow independently without changing the archive format.
	`DROP TRIGGER IF EXISTS archive_rollout;
DROP VIEW IF EXISTS plan_members;
DROP VIEW IF EXISTS plan_events;
DROP VIEW IF EXISTS plan_holds;
CREATE VIEW plan_members AS
 SELECT ph.plan_id,ph.host_id,ph.ring,ph.state,ph.job_id,ph.tx_id,ph.updated_at,
        ph.hold_recorded,ph.reason,ph.approved_stateful,ph.approved_hold,h.hostname,h.owner_team_id
 FROM plan_hosts ph JOIN hosts h ON h.id=ph.host_id
 UNION ALL
 SELECT plan_id,host_id,ring,state,job_id,tx_id,updated_at,
        hold_recorded,reason,approved_stateful,approved_hold,hostname,owner_team_id
 FROM archived_plan_hosts;
CREATE VIEW plan_events AS
 SELECT j.plan_id,j.host_id,e.rowid AS seq,e.job_id,e.time,e.step,e.status,e.detail_key,e.params,e.detail
 FROM jobs j JOIN job_events e ON e.job_id=j.id
 UNION ALL
 SELECT j.plan_id,j.host_id,e.seq,e.job_id,e.time,e.step,e.status,e.detail_key,e.params,e.detail
 FROM archived_jobs j JOIN archived_events e ON e.job_id=j.id;
CREATE VIEW plan_holds AS
 SELECT id,host_id,package,plan_id,reason,created_at FROM holds
 UNION ALL
 SELECT id,host_id,package,plan_id,reason,created_at FROM archived_holds;
CREATE TRIGGER archive_rollout BEFORE DELETE ON hosts BEGIN
 INSERT INTO archived_plan_hosts(plan_id,host_id,ring,state,job_id,tx_id,updated_at,
        hold_recorded,reason,approved_stateful,approved_hold,hostname,owner_team_id)
 SELECT plan_id,host_id,ring,state,job_id,tx_id,updated_at,
        hold_recorded,reason,approved_stateful,approved_hold,OLD.hostname,OLD.owner_team_id
 FROM plan_hosts WHERE host_id=OLD.id;
 INSERT INTO archived_jobs(id,plan_id,host_id,document,signature,state,issued_at,not_after)
 SELECT id,plan_id,host_id,document,signature,state,issued_at,not_after FROM jobs WHERE host_id=OLD.id;
 INSERT INTO archived_events(seq,job_id,time,step,status,detail_key,params,detail)
 SELECT rowid,job_id,time,step,status,detail_key,params,detail FROM job_events
 WHERE job_id IN (SELECT id FROM jobs WHERE host_id=OLD.id);
 INSERT INTO archived_holds(id,host_id,package,plan_id,reason,created_at)
 SELECT id,host_id,package,plan_id,reason,created_at FROM holds WHERE host_id=OLD.id;
END;`,
	// Older servers opened one plan per fixed version. Keep the most
	// restrictive decision, retire duplicates without touching running jobs,
	// and let the next evaluation join the remaining affected hosts.
	`ALTER TABLE hosts ADD COLUMN auto_updates TEXT NOT NULL DEFAULT '[]';
ALTER TABLE plan_hosts ADD COLUMN targets TEXT NOT NULL DEFAULT '[]';
ALTER TABLE plan_hosts ADD COLUMN awaiting_inventory INTEGER NOT NULL DEFAULT 0;
CREATE INDEX job_plan ON jobs(plan_id,host_id);
WITH ranked AS (
 SELECT id,row_number() OVER (
   PARTITION BY group_name,ecosystem,package
   ORDER BY CASE state WHEN 'halted' THEN 0 WHEN 'paused' THEN 1
     WHEN 'needs-approval' THEN 2 WHEN 'running' THEN 3 ELSE 4 END,id
 ) AS ordinal
 FROM plans WHERE state IN ('needs-approval','approved','running','paused','halted')
)
UPDATE plans SET state='superseded' WHERE id IN (SELECT id FROM ranked WHERE ordinal>1);
UPDATE jobs SET state='cancelled' WHERE state='sent'
 AND plan_id IN (SELECT id FROM plans WHERE state='superseded');
UPDATE plan_hosts SET state='skipped' WHERE state IN ('pending','sent')
 AND plan_id IN (SELECT id FROM plans WHERE state='superseded');
CREATE UNIQUE INDEX unfinished_package ON plans(group_name,ecosystem,package)
 WHERE state IN ('needs-approval','approved','running','paused','halted');`,
	// Versions recorded from jobs that finished done are kept apart from the
	// last real inventory: they only stop a job from being repeated and never
	// change findings. Earlier servers stored "[]" also when an agent did not
	// report other updaters, so that is "unknown" until the next inventory.
	`ALTER TABLE hosts ADD COLUMN recorded TEXT NOT NULL DEFAULT '[]';
UPDATE hosts SET auto_updates='["unknown"]' WHERE auto_updates='[]';`,
	// Some legacy databases contain only the host tables.
	`CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE NOT NULL);
ALTER TABLE teams ADD COLUMN email TEXT NOT NULL DEFAULT '';
CREATE TABLE owner_urgent(
 delivery_id INTEGER REFERENCES deliveries ON DELETE CASCADE,
 host_id INTEGER REFERENCES hosts ON DELETE CASCADE,
 package TEXT, cve_id TEXT, first_seen TEXT,
 PRIMARY KEY(delivery_id,host_id,package,cve_id)
);`,
	// Findings also exist in libraries and containers, so the same package and
	// CVE can occur several times on one host. Packages of the operating
	// system keep an empty place.
	`CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY AUTOINCREMENT,target INTEGER,event TEXT,attempts INTEGER DEFAULT 0,retry_at INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS findings(host_id INTEGER,package TEXT,cve_id TEXT,data TEXT,urgent_sent INTEGER,late_sent INTEGER);
CREATE TABLE IF NOT EXISTS history(host_id INTEGER,package TEXT,cve_id TEXT,priority TEXT,status TEXT,changed INTEGER,first_seen INTEGER);
CREATE TABLE findings_old AS SELECT host_id,package,cve_id,data,urgent_sent,late_sent FROM findings;
DROP TABLE findings;
CREATE TABLE findings(
 host_id INTEGER REFERENCES hosts ON DELETE CASCADE,
 place TEXT NOT NULL DEFAULT '',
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
 PRIMARY KEY(host_id,place,package,cve_id)
);
INSERT INTO findings(host_id,package,cve_id,data,urgent_sent,late_sent) SELECT * FROM findings_old;
DROP TABLE findings_old;
CREATE INDEX finding_status ON findings(status,priority);
ALTER TABLE history ADD COLUMN place TEXT NOT NULL DEFAULT '';
CREATE TABLE owner_urgent_old AS SELECT delivery_id,host_id,package,cve_id,first_seen FROM owner_urgent;
DROP TABLE owner_urgent;
CREATE TABLE owner_urgent(
 delivery_id INTEGER REFERENCES deliveries ON DELETE CASCADE,
 host_id INTEGER REFERENCES hosts ON DELETE CASCADE,
 package TEXT, cve_id TEXT, first_seen TEXT,
 place TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(delivery_id,host_id,place,package,cve_id)
);
INSERT INTO owner_urgent(delivery_id,host_id,package,cve_id,first_seen) SELECT * FROM owner_urgent_old;
DROP TABLE owner_urgent_old;
ALTER TABLE hosts ADD COLUMN extra_ecosystems TEXT NOT NULL DEFAULT '[]';
ALTER TABLE hosts ADD COLUMN missing_data TEXT NOT NULL DEFAULT '[]';`,
	// M6: a gateway reports its cluster. Keep the last owner and all
	// deployment history when the host (and its credentials) goes away.
	`ALTER TABLE hosts ADD COLUMN images TEXT NOT NULL DEFAULT '[]';
CREATE TABLE clusters(
 host_id INTEGER PRIMARY KEY REFERENCES hosts ON DELETE CASCADE,
 context TEXT NOT NULL, allow_deploy INTEGER NOT NULL, problem TEXT NOT NULL,
 reported_at TEXT NOT NULL, listed_at TEXT, workloads TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE deployments(
 id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT UNIQUE NOT NULL,
 host_id INTEGER REFERENCES hosts ON DELETE SET NULL, hostname TEXT NOT NULL, owner_team_id INTEGER,
 context TEXT NOT NULL, namespace TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
 container TEXT NOT NULL, action TEXT NOT NULL, undo_of INTEGER REFERENCES deployments,
 before_image TEXT NOT NULL, image TEXT NOT NULL, state TEXT NOT NULL,
 reason TEXT NOT NULL DEFAULT '', params TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '[]',
 tx TEXT NOT NULL DEFAULT '', document BLOB NOT NULL, signature BLOB NOT NULL,
 created_by TEXT NOT NULL, created_by_uid INTEGER NOT NULL, created_at TEXT NOT NULL,
 not_after TEXT NOT NULL, started_at TEXT, updated_at TEXT NOT NULL, comment TEXT NOT NULL
);
CREATE UNIQUE INDEX unfinished_deployment ON deployments(host_id,namespace,kind,name)
 WHERE state IN ('sent','running');
CREATE INDEX deployment_history ON deployments(host_id,namespace,kind,name,id);
CREATE INDEX deployment_undo ON deployments(undo_of) WHERE undo_of IS NOT NULL;
CREATE TABLE deployment_events(
 deployment_id INTEGER NOT NULL REFERENCES deployments ON DELETE CASCADE,
 time TEXT NOT NULL, state TEXT NOT NULL, key TEXT NOT NULL, params TEXT NOT NULL,
 UNIQUE(deployment_id,time,state,key)
);
CREATE TRIGGER deployment_owner AFTER UPDATE OF owner_team_id ON hosts BEGIN
 UPDATE deployments SET owner_team_id=NEW.owner_team_id WHERE host_id=NEW.id;
END;
CREATE TRIGGER deployment_lost BEFORE DELETE ON hosts BEGIN
 UPDATE deployments SET state='lost' WHERE host_id=OLD.id AND state IN ('sent','running');
END;`,
	`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_step INTEGER NOT NULL DEFAULT 0;
CREATE TABLE recovery_codes(user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,hash TEXT NOT NULL,PRIMARY KEY(user_id,hash));`,
}

func Open(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, File)
	f, err := auth.CreatePrivate(path)
	if err == nil {
		err = f.Close()
	}
	if err != nil && !os.IsExist(err) {
		return nil, err
	}
	// Foreign keys must remain enabled if database/sql replaces a connection.
	// Wait for "scve serve backup", which reads the whole file at once.
	uri, err := location(path, "_pragma=foreign_keys(1)&_pragma=busy_timeout(30000)")
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", uri)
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

// location percent-encodes a path separately from the options of the driver.
func location(path, options string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	uri := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(path), "/"), RawQuery: options}
	return uri.String(), nil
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
