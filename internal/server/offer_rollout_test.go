package server_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
)

// The stock Debian fixture offers libc-bin u10 but only libc6 u7.
// No common fixing source version exists until the next inventory.
func TestRolloutWaitsForCommonSourceOffer(t *testing.T) {
	r := newRolloutEnvWithFixture(t, 1, "web", debian12)
	h := r.hosts[0]
	pid := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	row := hostEntry(t, r.plan(t, pid), h.id)
	if str(row, "state") != "skipped" || str(row, "reason") != "needs-import" {
		t.Fatal("incomplete source group was not skipped")
	}
	if jobs := r.e.withToken(h.cfg.Token).getItems("/agent/jobs"); len(jobs) != 0 {
		t.Fatal("signed a job without a common source version")
	}
	if err := r.e.srv.RolloutTick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.admin.getItems("/plans")) != 1 {
		t.Fatal("unchanged offers created a duplicate plan")
	}
	r.e.patchInventory(h.cfg, cleanDebian12(t), h.machine, h.name, true, false)
	plans := r.admin.getItems("/plans?state=needs-approval")
	if len(plans) != 1 {
		t.Fatal("a complete source group should produce a new plan")
	}
	pid = str(plans[0], "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	h.poll(t)
	if str(r.plan(t, pid), "state") != "done" {
		t.Fatal("plan with complete offers did not finish")
	}
}

func TestRolloutWithCompleteOffersHaltsOnSecondRing(t *testing.T) {
	r := newReview2Env(t, 4, "web")
	pid := str(r.start(t), "id")
	r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
	r.hosts[0].poll(t)
	r.hosts[1].eng.state = patch.StateRolledBack
	r.hosts[1].poll(t)
	p := r.plan(t, pid)
	st := hostStates(t, p)
	if str(p, "state") != "halted" || st[r.hosts[0].id] != "done" || st[r.hosts[1].id] != "rolled-back" ||
		st[r.hosts[2].id] != "pending" || st[r.hosts[3].id] != "pending" || len(r.admin.getItems("/holds")) != 1 {
		t.Fatalf("unexpected plan state %s with hosts %v", str(p, "state"), st)
	}
}
