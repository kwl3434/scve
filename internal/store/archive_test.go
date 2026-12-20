package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestArchiveUpgradeKeepsExistingHistory(t *testing.T) {
	dir := t.TempDir()
	seedVersion(t, dir, 7)
	old, err := sql.Open("sqlite", filepath.Join(dir, "scve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	// Existing installations already have objects with these names.
	execSQL(t, old, `CREATE VIEW plan_members AS SELECT 0;
CREATE VIEW plan_events AS SELECT 0;
CREATE VIEW plan_holds AS SELECT 0;
CREATE TRIGGER archive_rollout BEFORE DELETE ON hosts BEGIN SELECT RAISE(ABORT,'old trigger'); END;
INSERT INTO archived_plan_hosts(plan_id,host_id,hostname,state) VALUES(3,9,'old-host','done');
INSERT INTO archived_jobs(id,plan_id,host_id) VALUES('first',3,9);
INSERT INTO archived_events(seq,job_id,detail) VALUES(1,'first','kept');
INSERT INTO archived_holds(id,host_id,plan_id,package) VALUES(1,9,3,'glibc');`)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	db := openStore(t, dir)
	execSQL(t, db, "DELETE FROM hosts WHERE id=1")
	expectInt(t, db, "SELECT count(*) FROM plan_members WHERE hostname='old-host' AND state='done'", 1)
	expectInt(t, db, "SELECT count(*) FROM plan_events WHERE host_id=9 AND detail='kept'", 1)
	expectInt(t, db, "SELECT count(*) FROM plan_holds WHERE host_id=9 AND package='glibc'", 1)
}

func TestArchiveIndependentOfNewLiveColumns(t *testing.T) {
	db := openStore(t, t.TempDir())
	for _, table := range []string{"plan_hosts", "jobs", "job_events", "holds"} {
		execSQL(t, db, "ALTER TABLE "+table+" ADD COLUMN extra TEXT DEFAULT 'new'")
	}
	execSQL(t, db, `INSERT INTO hosts(id,machine_id,hostname) VALUES(1,'m','host');
INSERT INTO plans(id,ecosystem,package,target_version,priority,state,created_at,updated_at)
 VALUES(1,'Debian:12','glibc','2','urgent','halted','t','t');
INSERT INTO plan_hosts(plan_id,host_id,ring,state,job_id,updated_at) VALUES(1,1,0,'rolled-back','job','t');
INSERT INTO jobs(id,plan_id,host_id,document,signature,state,issued_at,not_after) VALUES('job',1,1,x'00',x'00','final','t','t');
INSERT INTO job_events(job_id,time,step,status,detail) VALUES('job','t','installing','failed','detail');
INSERT INTO holds(host_id,package,plan_id,reason,created_at) VALUES(1,'glibc',1,'rolled-back','t');`)
	for i := 0; i < 2; i++ {
		if i == 1 {
			execSQL(t, db, "DELETE FROM hosts WHERE id=1")
		}
		expectInt(t, db, "SELECT count(*) FROM plan_members WHERE hostname='host' AND state='rolled-back' AND job_id='job'", 1)
		expectInt(t, db, "SELECT count(*) FROM plan_events WHERE plan_id=1 AND host_id=1 AND job_id='job' AND detail='detail'", 1)
		expectInt(t, db, "SELECT count(*) FROM plan_holds WHERE plan_id=1 AND host_id=1 AND reason='rolled-back'", 1)
	}
}
