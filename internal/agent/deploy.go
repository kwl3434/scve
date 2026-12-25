package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
)

const (
	reasonDeployOff  = "deploy.reason.allow-deploy-off"
	reasonKubeconfig = "deploy.reason.kubeconfig"
	reasonImage      = "deploy.reason.image-source"
)

func (g *gateway) get(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := call(ctx, g.client, g.cfg, "GET", "deploys"+path, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errRequest
	}
	return json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(out)
}

func (g *gateway) deployments(ctx context.Context) error {
	var list []envelope
	if err := g.get(ctx, "", &list); err != nil || len(list) == 0 {
		return err
	}
	seen, err := g.seen.loadSeen()
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	for id := range seen {
		ids[id] = true
	}
	pub, _ := g.cfg.PublicKey()
	for _, item := range list {
		if item.State != "sent" && item.State != "running" {
			continue
		}
		if err := jobsig.Verify(pub, item.Job, item.Sig); err != nil {
			g.logf("ignored a deployment (%s)", jobsig.Reason(err))
			continue
		}
		if err := jobsig.CheckMachine(item.Job, g.machine); err != nil {
			g.logf("ignored a deployment (%s)", jobsig.Reason(err))
			continue
		}
		d, err := jobsig.ParseDeploy(item.Job)
		if err != nil || !jobsig.ValidID(d.ID) || item.ID != "" && item.ID != d.ID {
			if !jobsig.ValidID(item.ID) || g.deferred[item.ID] {
				continue
			}
			return g.refuse(ctx, item.ID, jobsig.ReasonMalformed)
		}
		if g.deferred[d.ID] {
			continue
		}
		if item.State == "running" {
			return g.running(ctx, d)
		}
		err = jobsig.CheckDeploy(d, g.machine, g.now(), ids)
		if err == nil && latestIssue(seen).After(d.NotAfter.Add(jobsig.SeenKeep)) {
			err = &jobsig.Error{Key: jobsig.ReasonReplayed}
		}
		if err != nil {
			if jobsig.Silent(err) {
				g.logf("ignored a deployment (%s)", jobsig.Reason(err))
				continue
			}
			return g.refuse(ctx, d.ID, jobsig.Reason(err))
		}
		return g.start(ctx, d)
	}
	return nil
}

func (g *gateway) remember(d jobsig.Deploy) error {
	return g.seen.remember(jobsig.Job{ID: d.ID, IssuedAt: d.IssuedAt, NotAfter: d.NotAfter})
}

func (g *gateway) refuse(ctx context.Context, id, key string, params ...string) error {
	ev := kube.Event{Time: g.now().UTC(), State: kube.StateRefused, Key: key, Params: deployParams(key, params)}
	g.queue(id, DeployReport{State: ev.State, Reason: key, Params: ev.Params, Events: []kube.Event{ev}})
	g.flush(ctx)
	return nil
}

// A running instruction can only be reconciled. Never claim it again,
// even if the reply to the first claim never reached this host.
func (g *gateway) running(ctx context.Context, d jobsig.Deploy) error {
	if err := g.remember(d); err != nil {
		return err
	}
	list, err := g.engine.List()
	if err != nil {
		return err
	}
	for _, tx := range list {
		if deploymentID(tx) != d.ID {
			continue
		}
		if tx.Manager != "" && !g.sameManager(tx) {
			g.logf("ignored a deployment belonging to another manager")
			g.deferred[d.ID] = true
			return nil
		}
		switch tx.State {
		case kube.StateDone, kube.StateRefused, kube.StateRolledBack, kube.StateRollbackFailed:
			g.queueTx(tx)
			g.flush(ctx)
		}
		return nil
	}
	return g.refuse(ctx, d.ID, kube.ReasonInterrupt)
}

// allowed reads the settings of this host again. The previous image of an undo
// comes from the journal of this host, not from the manager.
func (g *gateway) allowed(d jobsig.Deploy) (string, []string) {
	c, err := Load(g.path)
	if err != nil || !c.AllowDeploy {
		return reasonDeployOff, nil
	}
	if c.Kubeconfig == "" || c.Kubeconfig != g.cfg.Kubeconfig || c.KubeContext != g.cfg.KubeContext || c.enrollment() != g.cfg.enrollment() {
		return reasonKubeconfig, nil
	}
	if g.fake == nil {
		if _, err := checkKubeconfig(c.Kubeconfig); err != nil || c.KubeContext == "" {
			return reasonKubeconfig, nil
		}
	}
	if d.Action == "redeploy" && !c.allowsImage(d.Image, d.Expected) {
		return reasonImage, []string{kube.Repository(d.Image)}
	}
	return "", nil
}

func (g *gateway) start(ctx context.Context, d jobsig.Deploy) error {
	if key, params := g.allowed(d); key != "" {
		if err := g.remember(d); err != nil {
			return err
		}
		return g.refuse(ctx, d.ID, key, params...)
	}
	var claim struct{ ID, State string }
	if err := g.get(ctx, "/"+d.ID, &claim); err != nil {
		return err
	}
	if claim.ID != d.ID || claim.State != "running" {
		return nil
	}
	if err := g.remember(d); err != nil {
		return g.refuse(ctx, d.ID, ReasonReplayList)
	}
	// The host switch or the clock may have changed during the claim.
	if key, params := g.allowed(d); key != "" {
		return g.refuse(ctx, d.ID, key, params...)
	}
	if err := jobsig.CheckDeploy(d, g.machine, g.now(), nil); err != nil {
		return g.refuse(ctx, d.ID, jobsig.Reason(err))
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	r := kube.Request{Context: g.cfg.KubeContext, Namespace: d.Namespace, Kind: d.Kind, Name: d.Name,
		Container: d.Container, Expected: d.Expected, Image: d.Image, Origin: "deploy:" + d.ID, Repair: d.Repair}
	r.Timeout, _ = time.ParseDuration(d.Timeout)
	r.Soak, _ = time.ParseDuration(d.Soak)
	e := g.engine
	finish := g.progress(ctx, &e, d.ID)
	var tx *kube.Tx
	var err error
	if d.Action == "undo" {
		tx, err = e.UndoRequest(ctx, d.Tx, r)
	} else {
		tx, err = e.Deploy(ctx, r)
	}
	finish()
	if err != nil {
		// Undo returns the original journal on refusal, possibly still
		// marked done. A write error after starting needs recovery instead.
		if d.Action == "undo" && (tx == nil || tx.State == kube.StateDone || tx.UndoOrigin != r.Origin) {
			var p *kube.Problem
			if errors.As(err, &p) {
				return g.refuse(ctx, d.ID, p.Key, p.Params...)
			}
			return g.refuse(ctx, d.ID, kube.ReasonChanged)
		}
		g.recovering = true
		return err
	}
	g.queueTx(*tx)
	g.flush(ctx)
	g.reportWorkloads(ctx)
	return nil
}
