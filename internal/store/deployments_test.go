package store

import "testing"

func TestDeploymentMigration(t *testing.T) {
	dir := t.TempDir()
	seedVersion(t, dir, 12)
	db := openStore(t, dir)
	expectInt(t, db, "SELECT count(*) FROM migrations WHERE version=13", 1)
	expectInt(t, db, "SELECT count(*) FROM hosts WHERE images='[]'", 1)
	expectInt(t, db, "SELECT count(*) FROM findings", 1)
	execSQL(t, db, `INSERT INTO clusters(host_id,context,allow_deploy,problem,reported_at) VALUES(1,'prod',1,'','t')`)
	const insert = `INSERT INTO deployments(job_id,host_id,hostname,owner_team_id,context,namespace,kind,name,
		container,action,before_image,image,state,document,signature,created_by,created_by_uid,created_at,not_after,updated_at,comment)
		VALUES(?,1,'host',1,'prod','shop','deployment','web',?,'redeploy','web:1','web:2','sent','','','admin',1,'t','t','t','')`
	execSQL(t, db, insert, "first", "web")
	if _, err := db.Exec(insert, "second", "sidecar"); err == nil {
		t.Fatal("two simultaneous deployments of one workload")
	}
	execSQL(t, db, "UPDATE deployments SET state='done'")
	execSQL(t, db, insert, "second", "sidecar")
	execSQL(t, db, "DELETE FROM hosts")
	expectInt(t, db, "SELECT count(*) FROM clusters", 0)
	expectInt(t, db, "SELECT count(*) FROM deployments WHERE host_id IS NULL AND owner_team_id=1", 2)
	expectInt(t, db, "SELECT count(*) FROM deployments WHERE state='done'", 1)
	expectInt(t, db, "SELECT count(*) FROM deployments WHERE state='lost'", 1)
	expectInt(t, db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
}
