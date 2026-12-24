package agent_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/kube"
)

func TestGatewayChangedDuringDeployment(t *testing.T) {
	for _, change := range []string{"context", "path", "enrollment", "lost before enrollment"} {
		t.Run(change, func(t *testing.T) {
			g := newGateway(t)
			id := g.deploy(nil)
			g.crash(watching(1))
			c, err := agent.Load(g.path())
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "context":
				c.KubeContext, c.AllowDeploy = "other", false
			case "path":
				c.Kubeconfig, c.AllowDeploy = c.Kubeconfig+".new", false
			case "enrollment", "lost before enrollment":
				c.Token = randomToken(t)
				g.m.set(func(m *deployManager) {
					m.token, m.jobs.token = c.Token, c.Token
					if change == "lost before enrollment" {
						m.state[id] = "lost"
					}
				})
			}
			if err := agent.Save(g.path(), c); err != nil {
				t.Fatal(err)
			}
			g.run(g.after(6 * time.Minute))
			g.ends(id, kube.StateRollbackFailed, kube.ReasonChanged)
			g.wantPatches("corp/web:2")
			g.allowDeploy(true)
			next := g.deploy(func(d *jobsig.Deploy) { d.Expected, d.Image = "corp/web:2", "corp/web:3" })
			g.run(g.reported(next, 1))
			g.ends(next, kube.StateDone, "")
			g.ends(id, kube.StateRollbackFailed, kube.ReasonChanged)
			g.wantPatches("corp/web:2", "corp/web:3")
		})
	}
}

func TestRecoveryDoesNotReportToAnotherManager(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	g.crash(watching(1))
	other := newGateway(t)
	c, err := agent.Load(other.path())
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Save(g.path(), c); err != nil {
		t.Fatal(err)
	}
	g.run(g.after(2 * time.Minute))
	if tx := g.journal()[0]; tx.State != kube.StateRollbackFailed || tx.Reason != kube.ReasonChanged {
		t.Errorf("previous deployment still open: %s", tx.State)
	}
	if len(other.m.finals(id)) != 0 {
		t.Fatal("reported to another manager")
	}
	g.wantPatches("corp/web:2")
}

func TestRejectedResultDoesNotBlockDeployments(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusConflict} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			g := newGateway(t)
			id := g.deploy(nil)
			g.m.answer = func(path string) int {
				if path == "deploys/"+id+"/events" {
					return code
				}
				return 0
			}
			g.run(g.after(2 * time.Minute))
			g.wantPatches("corp/web:2")
			next := g.deploy(func(d *jobsig.Deploy) { d.Expected, d.Image = "corp/web:2", "corp/web:3" })
			g.run(g.after(3 * time.Minute))
			g.ends(next, kube.StateDone, "")
			g.m.set(func(m *deployManager) { m.answer = nil })
			g.run(g.reported(id, 1))
			g.ends(id, kube.StateDone, "")
			g.wantPatches("corp/web:2", "corp/web:3")
		})
	}
}

func TestDeploymentProblemDetails(t *testing.T) {
	for _, undo := range []bool{false, true} {
		g := newGateway(t)
		var id, state, key, want string
		if undo {
			_, tx := g.deployed()
			g.web.argo = true
			id = g.undo(tx)
			state, key, want = kube.StateRefused, kube.ReasonGitOps, "Argo CD"
		} else {
			id = g.deploy(nil)
			g.web.ready = func(image string) bool { return image == "corp/web:1" }
			g.web.waiting = "ImagePullBackOff"
			state, key, want = kube.StateRolledBack, kube.ReasonRollout, "web-0: ImagePullBackOff"
		}
		g.run(g.reported(id, 1))
		r := g.ends(id, state, key)
		if !slices.Equal(r.Params, []string{want}) || len(r.Events) == 0 || !slices.Equal(r.Events[len(r.Events)-1].Params, r.Params) {
			t.Errorf("missing detail %q for %s", want, key)
		}
	}
}

func TestUndoChecksSignedTarget(t *testing.T) {
	g := newGateway(t)
	_, tx := g.deployed()
	id := g.deploy(func(d *jobsig.Deploy) {
		d.Action, d.Tx, d.Image, d.Expected = "undo", tx, "", "corp/web:2"
		d.Namespace = "other"
	})
	g.run(g.reported(id, 1))
	g.ends(id, kube.StateRefused, kube.ReasonChanged)
	g.wantPatches("corp/web:2")
}

func TestGatewayKeepsInterruptedChangeUntilAllowed(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	g.crash(watching(1))
	g.allowDeploy(false)
	g.run(g.after(6 * time.Minute))
	g.wantPatches("corp/web:2")
	if len(g.m.finals(id)) != 0 {
		t.Fatal("reported an unfinished change")
	}
	g.allowDeploy(true)
	g.run(g.reported(id, 1))
	g.ends(id, kube.StateRolledBack, kube.ReasonInterrupt)
	g.wantPatches("corp/web:2", "corp/web:1")
}

func TestUnreportedJournalAfterManagerGaveUp(t *testing.T) {
	g := newGateway(t)
	id := g.deploy(nil)
	g.crash(watching(1))
	// Simulate recovery finishing just before a second crash. There is a
	// final journal, but the agent never queued its result.
	e := g.options(g.web.kubectl).Kube
	e.Gateway = g.journal()[0].Gateway
	if done, err := e.Recover(t.Context()); err != nil || len(done) != 1 {
		t.Fatalf("recovered %d, %v", len(done), err)
	}
	g.m.set(func(m *deployManager) { m.state[id] = "lost" })
	g.run(g.reported(id, 1))
	g.ends(id, kube.StateRolledBack, kube.ReasonInterrupt)
	g.wantPatches("corp/web:2", "corp/web:1")
}

func TestGatewayDoesNotForwardKubectlErrors(t *testing.T) {
	g := newGateway(t)
	g.web.broken = "untrusted plugin output"
	id := g.deploy(nil)
	g.run(g.reported(id, 1))
	r := g.ends(id, kube.StateRefused, kube.ReasonKubectl)
	b, _ := json.Marshal([]any{g.m.posts()[0].body, r, g.logged(), g.journal()})
	if strings.Contains(string(b), g.web.broken) {
		t.Fatal("stored or forwarded kubectl output")
	}
}

func TestGatewayReenrollmentStartsDisabled(t *testing.T) {
	g := newGateway(t)
	token := randomToken(t)
	ts, pin := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"token": token})
	}))
	next, err := agent.Enroll(t.Context(), agent.HTTPClient(pin), ts.URL, randomToken(t), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Save(g.path(), next); err != nil {
		t.Fatal(err)
	}
	c, err := agent.Load(g.path())
	if err != nil || c.Kubeconfig != "" || c.KubeContext != "" || c.AllowDeploy {
		t.Fatal("old gateway settings kept")
	}
}
