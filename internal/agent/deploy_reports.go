package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
)

type DeployReport struct {
	State  string       `json:"state,omitempty"`
	Reason string       `json:"reason,omitempty"`
	Params []string     `json:"params,omitempty"`
	Before string       `json:"before,omitempty"`
	After  string       `json:"after,omitempty"`
	Tx     string       `json:"tx,omitempty"`
	Notes  []string     `json:"notes,omitempty"`
	Events []kube.Event `json:"events"`
}

// kubectl stderr and condition messages are arbitrary text. Only send
// controlled details such as image names, states and counts.
func deployParams(key string, params []string) []string {
	switch key {
	case kube.ReasonKubectl:
		return []string{"kubectl failed"}
	case kube.ReasonRollout:
		if len(params) == 1 {
			if _, err := time.ParseDuration(params[0]); err == nil || kube.ValidPodFailure(params[0]) {
				return params
			}
		}
		return []string{"rollout failed"}
	}
	return params
}

func (g *gateway) sendEvents(ctx context.Context, id string, r DeployReport) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := call(ctx, g.client, g.cfg, "POST", "deploys/"+id+"/events", b)
	if err != nil {
		return err
	}
	res.Body.Close()
	switch code := res.StatusCode; {
	case code/100 == 2:
		return nil
	case code/100 == 4 && code != http.StatusTooManyRequests && code != http.StatusRequestTimeout:
		if r.State != "" {
			g.logf("deployment %s: the server rejected the report (%d)", id, code)
		}
		return errPermanent
	}
	return errRequest
}

// Events are also included in the durable final report. A slow manager
// must never delay a look at the pods or a rollback.
func (g *gateway) progress(ctx context.Context, e *kube.Engine, id string) func() {
	events := make(chan kube.Event, 8)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(done)
		// A long soak can outlast several workload reports. Keep these
		// reads off the rollout's five-second watch loop too.
		timer := time.NewTimer(g.nextList.Sub(g.now()))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-events:
				ev.Params = deployParams(ev.Key, ev.Params)
				g.sendEvents(ctx, id, DeployReport{Events: []kube.Event{ev}})
			case <-timer.C:
				if c, err := Load(g.path); err == nil && c == g.cfg {
					g.reportWorkloads(ctx)
					timer.Reset(g.nextList.Sub(g.now()))
				}
			}
		}
	}()
	log := e.Log
	e.Log = func(ev kube.Event) {
		if log != nil {
			log(ev)
		}
		switch ev.State {
		case kube.StateStarted, kube.StateChecking, kube.StateRollingBack:
			select {
			case events <- ev:
			default:
			}
		}
	}
	return func() {
		cancel()
		<-done
	}
}

func deploymentID(tx kube.Tx) string {
	origin := tx.Request.Origin
	if tx.UndoOrigin != "" {
		origin = tx.UndoOrigin
	}
	id, ok := strings.CutPrefix(origin, "deploy:")
	if !ok || !jobsig.ValidID(id) {
		return ""
	}
	return id
}

// A crash can fall between the last journal write and queuing the
// result. A deployment marked lost will no longer be in the server list.
func (g *gateway) restoreReports() {
	seen, err := g.seen.loadSeen()
	if err != nil || len(seen) == 0 {
		return
	}
	list, err := g.engine.List()
	if err != nil {
		return
	}
	for _, tx := range list {
		entry, ok := seen[deploymentID(tx)]
		if !ok || entry.Reported || !g.sameManager(tx) {
			continue
		}
		switch tx.State {
		case kube.StateDone, kube.StateRefused, kube.StateRolledBack, kube.StateRollbackFailed:
			g.queueTx(tx)
		}
	}
}

func (g *gateway) queueTx(tx kube.Tx) {
	r := DeployReport{State: tx.State, Reason: tx.Reason, Params: deployParams(tx.Reason, tx.Params),
		Before: tx.Before, After: tx.After, Tx: tx.ID, Notes: tx.Notes, Events: slices.Clone(tx.Events)}
	if tx.UndoOrigin != "" {
		r.Before, r.After = tx.After, tx.Before
		if tx.Always {
			r.After = tx.Restore
		}
		// The same journal records the original deployment and its undo.
		if i := slices.IndexFunc(r.Events, func(ev kube.Event) bool { return ev.State == kube.StateDone }); i >= 0 {
			r.Events = r.Events[i+1:]
		}
	}
	for i, ev := range r.Events {
		r.Events[i].Params = deployParams(ev.Key, ev.Params)
	}
	g.queue(deploymentID(tx), r)
}

func (g *gateway) queue(id string, r DeployReport) {
	if !jobsig.ValidID(id) {
		return
	}
	b, err := json.Marshal(r)
	if err == nil {
		err = writeJobFile(filepath.Join(g.reports, id+".json"), b)
	}
	if err != nil {
		g.logf("cannot save deployment result")
	}
}

// As for patch jobs, leave a rejected report on disk for the next start.
// Only a transient error should hold up another deployment.
func (g *gateway) flush(ctx context.Context) bool {
	files, err := os.ReadDir(g.reports)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, file := range files {
		id, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || !jobsig.ValidID(id) || !file.Type().IsRegular() || g.deferred[id] {
			continue
		}
		path := filepath.Join(g.reports, file.Name())
		var r DeployReport
		b, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(b, &r) != nil || r.State == "" {
			g.logf("cannot read deployment result %s", id)
			g.deferred[id] = true
			continue
		}
		if err := g.sendEvents(ctx, id, r); errors.Is(err, errPermanent) {
			g.deferred[id] = true
			continue
		} else if err != nil {
			return true
		}
		g.seen.markReported(id)
		if err := os.Remove(path); err != nil {
			return true
		}
		syncJobDir(g.reports)
	}
	return false
}
