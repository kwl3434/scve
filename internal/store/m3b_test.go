package store

import "testing"

// The M3b migration adds the rollout tables to an M2 database and keeps the
// host cascade: deleting a host removes its plan rows, jobs, events and holds.
func TestRolloutMigrationFromM2(t *testing.T) {
	dir := t.TempDir()
	seedVersion(t, dir, 3)
	db := openStore(t, dir)
	expectInt(t, db, "SELECT count(*) FROM migrations", len(migrations))
	expectInt(t, db, "SELECT allow_patch+stateful FROM hosts WHERE id=1", 0)
	expectInt(t, db, "SELECT count(*) FROM hosts WHERE engine='none'", 1)
	execSQL(t, db, `INSERT INTO plans(id,ecosystem,package,target_version,priority,state,created_at,updated_at) VALUES(1,'Debian:12','glibc','2','urgent','running','t','t');
INSERT INTO plan_hosts(plan_id,host_id,ring,state,job_id,updated_at) VALUES(1,1,0,'sent','00000000000000000000000000000001','t');
INSERT INTO jobs(id,plan_id,host_id,document,signature,state,issued_at,not_after) VALUES('00000000000000000000000000000001',1,1,x'7b7d',x'00','sent','t','t');
INSERT INTO job_events(job_id,time,step,status) VALUES('00000000000000000000000000000001','t','installing','started');
INSERT OR IGNORE INTO job_events(job_id,time,step,status) VALUES('00000000000000000000000000000001','t','installing','started');
INSERT INTO holds(host_id,package,plan_id,created_at) VALUES(1,'glibc',1,'t');`)
	expectInt(t, db, "SELECT count(*) FROM job_events", 1)
	execSQL(t, db, "DELETE FROM hosts WHERE id=1")
	for _, table := range []string{"plan_hosts", "jobs", "job_events", "holds"} {
		expectInt(t, db, "SELECT count(*) FROM "+table, 0)
	}
	expectInt(t, db, "SELECT count(*) FROM plans", 1)
	expectInt(t, db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
}
