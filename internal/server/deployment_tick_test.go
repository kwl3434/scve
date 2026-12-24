package server

import (
	"testing"
	"time"
)

func TestDeploymentMinuteTick(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 15, 0, 123, time.UTC)
	s, err := open(Config{DataDir: t.TempDir(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.transaction(t.Context(), func(q *request) {
		for _, d := range []struct {
			name, state string
			deadline    time.Time
		}{
			{"at", "sent", now}, {"later", "sent", now.Add(time.Nanosecond)}, {"running", "running", now.Add(-time.Minute)},
		} {
			q.exec(`INSERT INTO deployments(job_id,hostname,context,namespace,kind,name,container,action,
				before_image,image,state,document,signature,created_by,created_by_uid,created_at,not_after,updated_at,comment)
				VALUES(?,'gateway','prod','shop','deployment',?,'app','redeploy','web:1','web:2',?,'','','admin',1,?,?,?,'')`,
				d.name, d.name, d.state, stamp(d.deadline.Add(-15*time.Minute)), stamp(d.deadline), stamp(now))
		}
		q.tick()
		for _, d := range q.rows("SELECT name,state FROM deployments") {
			want := map[string]string{"at": "expired", "later": "sent", "running": "running"}[d["name"]]
			if d["state"] != want {
				t.Errorf("%s: %s, want %s", d["name"], d["state"], want)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
