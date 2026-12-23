package store

import "testing"

// Version 12 rebuilds the tables of findings. Everything that was recorded
// stays, in the empty place of operating system packages.
func TestFindingsKeepTheirData(t *testing.T) {
	const before = 11
	dir := t.TempDir()
	seedVersion(t, dir, 1)
	all := migrations
	migrations = all[:before]
	db := openStore(t, dir)
	migrations = all
	host := func() (id int) {
		if err := db.QueryRow("SELECT min(id) FROM hosts").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return
	}()
	execSQL(t, db, "DELETE FROM findings")
	execSQL(t, db, "DELETE FROM history")
	for _, q := range []string{
		`INSERT INTO findings(host_id,package,cve_id,data,urgent_sent,late_sent) VALUES(?1,'openssl','CVE-1','{"status":"open","priority":"urgent","source":"openssl","fixed_version":"2"}',1,0)`,
		`INSERT INTO findings(host_id,package,cve_id,data,urgent_sent,late_sent) VALUES(?1,'zlib','CVE-2','{"status":"fixed","priority":"high"}',0,1)`,
		`INSERT INTO history(host_id,package,cve_id,priority,status,changed,first_seen) VALUES(?1,'openssl','CVE-1','urgent','open',5,5)`,
		`INSERT INTO deliveries(id,target,event) VALUES(?1+100,0,'{}')`,
		`INSERT INTO owner_urgent(delivery_id,host_id,package,cve_id,first_seen) VALUES(?1+100,?1,'openssl','CVE-1','x')`,
	} {
		if _, err := db.Exec(q, host); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()

	db = openStore(t, dir)
	expectInt(t, db, "SELECT max(version) FROM migrations", len(all))
	expectInt(t, db, "SELECT count(*) FROM findings WHERE place=''", 2)
	expectInt(t, db, "SELECT count(*) FROM findings WHERE package='openssl' AND status='open' AND priority='urgent' AND fixed_version='2' AND urgent_sent=1 AND late_sent=0", 1)
	expectInt(t, db, "SELECT count(*) FROM findings WHERE package='zlib' AND status='fixed' AND late_sent=1", 1)
	expectInt(t, db, "SELECT count(*) FROM history WHERE place='' AND changed=5", 1)
	expectInt(t, db, "SELECT count(*) FROM owner_urgent WHERE place='' AND first_seen='x'", 1)
	expectInt(t, db, "SELECT count(*) FROM hosts WHERE extra_ecosystems='[]' AND missing_data='[]'", func() (n int) { db.QueryRow("SELECT count(*) FROM hosts").Scan(&n); return }())
	expectInt(t, db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
	expectInt(t, db, "SELECT count(*) FROM sqlite_master WHERE name LIKE '%\\_old' ESCAPE '\\'", 0)
	// The same package and CVE can now occur in several places.
	execSQL(t, db, "INSERT INTO findings(host_id,place,package,cve_id,data) SELECT host_id,'library||/srv|npm',package,cve_id,data FROM findings WHERE package='openssl'")
	// Deleting a host still deletes its findings.
	execSQL(t, db, "DELETE FROM hosts")
	expectInt(t, db, "SELECT count(*) FROM findings", 0)
}
