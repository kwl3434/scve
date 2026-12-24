package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/kube"
	"github.com/kwl3434/scve/internal/patch"
)

type Workloads struct {
	Schema      string          `json:"schema"`
	Context     string          `json:"context"`
	AllowDeploy bool            `json:"allow_deploy"`
	Problem     string          `json:"problem"`
	Off         bool            `json:"off,omitempty"`
	Workloads   []kube.Workload `json:"workloads,omitzero"`
}

const (
	deployPoll     = 30 * time.Second
	reportInterval = 5 * time.Minute
)

type gateway struct {
	path, machine                   string
	fake                            *kube.Engine
	now                             func() time.Time
	logf                            func(string, ...any)
	seen                            *Jobs
	cfg                             Config
	client                          *http.Client
	engine                          kube.Engine
	reports                         string
	deferred                        map[string]bool
	nextList, nextPoll, unsupported time.Time
	recovering, off, logged         bool
}

func (g *gateway) configure(c Config, client *http.Client) {
	if g.cfg == c {
		return
	}
	enrollment := c.enrollment()
	changed := g.cfg.enrollment() != enrollment
	g.client, g.cfg = client, c
	if runtime.GOOS != "linux" && g.fake == nil {
		return
	}
	e := kube.Engine{Dir: filepath.Join(patch.DefaultStateDir, "kube")}
	if g.fake != nil {
		e = *g.fake
	}
	e.Kubectl = gatewayKubectl(c.Kubeconfig, e.Kubectl)
	e.Gateway = enrollment + "\x00" + c.Kubeconfig + "\x00" + c.KubeContext
	e.Manager = c.managerID()
	g.engine = e
	g.reports = filepath.Join(e.Dir, "reports", enrollment)
	g.nextList, g.nextPoll = time.Time{}, time.Time{}
	if changed {
		g.unsupported, g.logged = time.Time{}, false
		g.deferred = make(map[string]bool)
	}
	g.recovering = c.Kubeconfig != ""
	notice, _ := os.ReadFile(g.path + ".kubernetes-off")
	g.off = c.Kubeconfig == "" && string(notice) == enrollment
	if c.Kubeconfig != "" && changed {
		g.restoreReports()
	}
}

func (g *gateway) sameManager(tx kube.Tx) bool {
	if tx.Manager != "" {
		return tx.Manager == g.engine.Manager
	}
	// Older journals only identify the enrollment.
	enrollment, _, _ := strings.Cut(tx.Gateway, "\x00")
	return enrollment == g.cfg.enrollment()
}

// Recovery runs before the first inventory, even when the manager is down.
// With changes disabled we can still close journals for a different cluster.
func (g *gateway) recover(ctx context.Context) {
	if !g.recovering {
		return
	}
	e := g.engine
	if !g.cfg.AllowDeploy {
		e.Kubectl = nil
	}
	done, err := e.Recover(ctx)
	g.recovering = err != nil
	if err != nil {
		g.logf("Kubernetes recovery pending")
	}
	for _, tx := range done {
		if g.sameManager(tx) {
			g.queueTx(tx)
		}
		g.nextList = time.Time{}
	}
}

// poll shares the agent loop with inventory, package jobs and upgrades.
// Only reporting runs in the background during a deployment.
func (g *gateway) poll(ctx context.Context) time.Time {
	if g.reports == "" {
		return time.Time{}
	}
	now := g.now()
	if now.Before(g.nextPoll) {
		return g.nextPoll
	}
	if g.recovering {
		g.recover(ctx)
	}
	pending := g.flush(ctx)
	if g.cfg.Kubeconfig == "" && !g.off && !pending {
		return time.Time{}
	}
	if !now.Before(g.unsupported) {
		if (g.cfg.Kubeconfig != "" || g.off) && !now.Before(g.nextList) {
			g.reportWorkloads(ctx)
		}
		if g.cfg.Kubeconfig != "" && !g.recovering && !pending && !now.Before(g.unsupported) {
			if _, ok := g.cfg.PublicKey(); ok {
				if err := g.deployments(ctx); err != nil && ctx.Err() == nil {
					g.logf("deployment poll failed")
				}
			}
		}
	}
	g.nextPoll = g.now().Add(deployPoll)
	if g.cfg.Kubeconfig == "" && !g.off && !pending {
		return time.Time{}
	}
	if !pending && !g.recovering && g.now().Before(g.unsupported) {
		g.nextPoll = g.unsupported
	} else if !g.cfg.AllowDeploy && !pending && !g.off {
		g.nextPoll = g.nextList
	}
	if !g.nextList.IsZero() && g.nextList.Before(g.nextPoll) && !g.nextList.Before(g.now()) {
		g.nextPoll = g.nextList
	}
	return g.nextPoll
}

func (g *gateway) reportWorkloads(ctx context.Context) {
	if g.now().Before(g.unsupported) {
		return
	}
	g.nextList = g.now().Add(reportInterval)
	c := g.cfg
	v := Workloads{Schema: "scve.workloads/v1", Context: c.KubeContext, AllowDeploy: c.AllowDeploy, Off: g.off}
	if !g.off {
		list, err := g.engine.Workloads(ctx, c.KubeContext)
		switch {
		case errors.Is(err, ErrKubeconfig):
			v.Problem = ErrKubeconfig.Error()
		case err != nil:
			// stderr and Kubernetes status messages may contain secrets.
			v.Problem = ErrWorkloads.Error()
		default:
			v.Workloads = list
		}
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) > 8<<20 {
		v.Workloads = nil
		v.Problem = "workload report exceeds 8 MiB"
		b, err = json.Marshal(v)
		if err != nil || len(b) > 8<<20 {
			return
		}
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write(b); err != nil || z.Close() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := post(ctx, g.client, c.Server, "workloads", c.Token, buf.Bytes())
	if err == nil {
		res.Body.Close()
		switch {
		case res.StatusCode/100 == 2:
			if g.off {
				if err := os.Remove(g.path + ".kubernetes-off"); err == nil || errors.Is(err, os.ErrNotExist) {
					g.off = false
				}
			}
			return
		case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound:
			if !g.logged {
				g.logf("manager does not accept Kubernetes workload reports")
				g.logged = true
			}
			g.unsupported = g.now().Add(6 * time.Hour)
			g.nextList = g.unsupported
			return
		}
	}
	if g.off {
		g.nextList = g.now().Add(deployPoll)
	}
	g.logf("Kubernetes workload report not delivered")
}
