package kube

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUndoImageChangedBeforePatch(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	tx, err := e.Deploy(t.Context(), ask("shop:2"))
	if err != nil || tx.State != StateDone {
		t.Fatal("deploy failed")
	}
	last := c.asks
	c.onAsk = func(c *cluster) {
		if c.asks == last+2 {
			c.image = "shop:3"
			c.version++
		}
	}
	r := tx.Request
	r.Origin, r.Expected, r.Image = "deploy:undo", "shop:2", ""
	_, err = e.UndoRequest(t.Context(), tx.ID, r)
	var p *Problem
	if !errors.As(err, &p) || p.Key != ReasonExpected || len(c.patches) != 1 || onlyTx(t, e).State != StateDone {
		t.Fatalf("undo after an external change: %v, patches %v", err, c.patches)
	}
}

func TestRecoverRejectsUnrelatedRollbackTemplate(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	tx, err := e.Deploy(t.Context(), ask("shop:2"))
	if err != nil || tx.State != StateDone {
		t.Fatal("deploy failed")
	}
	killAt(t, c, e, 2, withoutAnswer, func(k *Engine) { k.Undo(t.Context(), tx.ID) })
	c.stamp = m{"another": "change"}
	got, err := e.Recover(t.Context())
	if err != nil || len(got) != 1 || got[0].State != StateRollbackFailed || got[0].Reason != ReasonChanged || len(c.patches) != 2 {
		t.Fatalf("another change during undo: %v, patches %v", err, c.patches)
	}
}

func TestImageWithTwoTags(t *testing.T) {
	if ValidImage("nginx:1:2") {
		t.Error("accepted two tags")
	}
}

func TestRecoverDifferentGateway(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	killAt(t, c, e, 1, whileWatching, func(k *Engine) { k.Deploy(t.Context(), ask("shop:2")) })
	e.Gateway = "another cluster"
	e.Kubectl = func(context.Context, []byte, ...string) ([]byte, error) {
		t.Fatal("contacted the new cluster")
		return nil, nil
	}
	done, err := e.Recover(t.Context())
	if err != nil || len(done) != 1 || done[0].State != StateRollbackFailed || done[0].Reason != ReasonChanged {
		t.Fatalf("finished %d journals, err %v", len(done), err)
	}
	if again, err := e.Recover(t.Context()); err != nil || len(again) != 0 {
		t.Fatalf("still recovering: %d, %v", len(again), err)
	}
}

func TestRecoverExistingPodRestarts(t *testing.T) {
	for _, moment := range []string{withoutAnswer, whileWatching} {
		t.Run(moment, func(t *testing.T) {
			c := newCluster(t)
			e := setup(t, c)
			c.ready = func(string, int) bool { return len(c.patches) == 0 }
			killAt(t, c, e, 2, moment, func(k *Engine) { k.Deploy(t.Context(), ask("shop:2")) })
			c.ready = nil
			c.restarts = map[string]int{"shop:1": 3}
			done, err := e.Recover(t.Context())
			if err != nil || len(done) != 1 || done[0].State != StateRolledBack || len(c.patches) != 2 {
				t.Fatalf("restored healthy pod: %s, %v", onlyTx(t, e).State, err)
			}
		})
	}
}

func TestRecoverLongTimeout(t *testing.T) {
	c := newCluster(t)
	e := setup(t, c)
	r := ask("shop:2")
	r.Timeout = time.Hour
	killAt(t, c, e, 1, whileWatching, func(k *Engine) { k.Deploy(t.Context(), r) })
	c.ready = func(string, int) bool { return false }
	start, sleep := e.Now(), e.Sleep
	e.Sleep = func(ctx context.Context, d time.Duration) error {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= r.Timeout {
			t.Fatal("rollback context would interrupt the watch before its timeout")
		}
		return sleep(ctx, d)
	}
	done, err := e.Recover(t.Context())
	if err != nil || len(done) != 1 || done[0].State != StateRollbackFailed || done[0].Reason != ReasonRollout || e.Now().Sub(start) < r.Timeout {
		t.Fatalf("unhealthy after %v: %s, %v", e.Now().Sub(start), onlyTx(t, e).State, err)
	}
}
