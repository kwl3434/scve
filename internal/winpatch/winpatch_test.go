package winpatch

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/winhost"
)

const (
	before = "10.0.20348.100"
	after  = "10.0.20348.200"
)

// fake is a Windows Server: installed changes count after a restart.
type fake struct {
	t           *testing.T
	build, next string
	boot        int
	pending     bool
	offers      []winhost.Offer
	server      string
	searchErr   error
	installErr  error
	removeErr   error
	restartErr  error
	broken      map[string]bool // builds on which the service is down
	noRestart   int             // restarts that Windows ignores
	calls       []string
	alsoBefore  bool // the removal does not repair the service
	agentStops  bool // the agent ends during the installation
	now         time.Time
}

func (f *fake) Build() (string, error) { return f.build, nil }
func (f *fake) Boot() (string, error)  { return string(rune('a' + f.boot)), nil }
func (f *fake) Search(context.Context) (winhost.Updates, error) {
	return winhost.Updates{Offers: f.offers, RebootPending: f.pending, Server: f.server}, f.searchErr
}

var errStopped = errors.New("the agent was stopped")

func (f *fake) Install(_ context.Context, o winhost.Offer) error {
	f.calls = append(f.calls, "install "+o.KB)
	if f.agentStops {
		panic(errStopped)
	}
	if f.installErr != nil {
		return f.installErr
	}
	f.next, f.pending = after, true
	return nil
}

func (f *fake) Remove(_ context.Context, build string) error {
	f.calls = append(f.calls, "remove "+build)
	if f.removeErr != nil {
		return f.removeErr
	}
	f.next, f.pending = before, true
	f.broken[before] = f.alsoBefore
	return nil
}

func (f *fake) Restart(context.Context, string) error {
	f.calls = append(f.calls, "restart")
	if f.restartErr != nil {
		return f.restartErr
	}
	if f.noRestart > 0 {
		f.noRestart--
		return nil
	}
	f.boot++
	if f.next != "" {
		f.build, f.next = f.next, ""
	}
	f.pending = false
	return nil
}

type services struct {
	patch.Services
	f *fake
}

func (s services) Active(context.Context, string) (bool, error) { return !s.f.broken[s.f.build], nil }

func engine(t *testing.T, f *fake) *Engine {
	f.t = t
	if f.build == "" {
		f.build = before
	}
	if f.offers == nil {
		f.offers = []winhost.Offer{{KB: "KB890830"}, {KB: "KB5000200"}}
	}
	f.now = time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	clock := func() time.Time { f.now = f.now.Add(time.Millisecond); return f.now }
	return &Engine{Host: f, Dir: t.TempDir(), AllowRestart: func() bool { return true }, Now: clock,
		Wait: func(context.Context) error { return nil },
		Checks: &patch.Engine{Svc: services{f: f}, Now: clock, Sleep: func(_ context.Context, d time.Duration) error {
			f.now = f.now.Add(d)
			return nil
		}}}
}

func request() patch.Request {
	return patch.Request{Targets: []patch.Pkg{{Name: "KB5000200", Arch: "amd64", Version: after}}, Checks: []patch.Check{{Kind: "unit", Unit: "W3SVC"}}, Soak: time.Minute, Origin: "job:1"}
}

// run applies the update and starts the agent again until the transaction
// ends, like Windows does.
func run(t *testing.T, e *Engine, r patch.Request) patch.Tx {
	t.Helper()
	tx, err := e.Apply(t.Context(), r)
	if err == nil {
		if !patch.Terminal(tx.State) {
			t.Fatalf("Apply returned the open state %s", tx.State)
		}
		return tx
	}
	if tx.State != "" {
		t.Fatalf("Apply: a result and an error: %s, %v", tx.State, err)
	}
	return starts(t, e)
}

func starts(t *testing.T, e *Engine) patch.Tx {
	t.Helper()
	for range 8 {
		list, err := e.Recover(t.Context())
		if err != nil {
			if !errors.Is(err, errClosed) {
				t.Fatal(err)
			}
			continue
		}
		if len(list) != 1 || !patch.Terminal(list[0].State) {
			t.Fatalf("recovered %+v", list)
		}
		if again, err := e.Recover(t.Context()); err != nil || len(again) != 0 {
			t.Errorf("a finished transaction ran again: %v, %v", again, err)
		}
		return list[0]
	}
	t.Fatal("no end after 8 starts")
	return patch.Tx{}
}

func TestInstall(t *testing.T) {
	f := &fake{}
	tx := run(t, engine(t, f), request())
	if tx.State != patch.StateDone || f.build != after || tx.Request.Origin != "job:1" || !slices.Equal(f.calls, []string{"install KB5000200", "restart"}) {
		t.Errorf("%s %s %v", tx.State, f.build, f.calls)
	}
}

func TestRemoveWhenUnhealthy(t *testing.T) {
	f := &fake{broken: map[string]bool{after: true}}
	tx := run(t, engine(t, f), request())
	if tx.State != patch.StateRolledBack || f.build != before || !slices.Equal(f.calls, []string{"install KB5000200", "restart", "remove " + after, "restart"}) {
		t.Errorf("%s %s %v", tx.State, f.build, f.calls)
	}
	if tx.Reason != patch.ReasonCheckFailed {
		t.Errorf("reason %s", tx.Reason)
	}
}

func TestEndings(t *testing.T) {
	for name, c := range map[string]struct {
		f     fake
		r     func(*patch.Request)
		e     func(*Engine)
		state string
		why   string
		calls string
	}{
		"restart not allowed": {e: func(e *Engine) { e.AllowRestart = func() bool { return false } }, state: patch.StateRefused, why: ReasonNotAllowed},
		"already waiting":     {f: fake{pending: true}, state: patch.StateRefused, why: ReasonPending},
		"not offered":         {f: fake{offers: []winhost.Offer{{KB: "KB1000000"}}}, state: patch.StateRefused, why: patch.ReasonNotOffered},
		"only from Microsoft": {r: func(r *patch.Request) { r.Sources.InternalOnly = true }, state: patch.StateRefused, why: patch.ReasonNotOffered},
		"from WSUS":           {f: fake{server: "http://wsus.corp.local:8530"}, r: func(r *patch.Request) { r.Sources.InternalOnly = true }, state: patch.StateDone, calls: "install KB5000200,restart"},
		"no answer":           {f: fake{searchErr: errors.New("0x80072EE2")}, state: patch.StateRefused, why: ReasonSearch},
		"already there":       {f: fake{build: after}, state: patch.StateRefused, why: ReasonBuild},
		"another release":     {f: fake{build: "10.0.17763.100"}, state: patch.StateRefused, why: ReasonBuild},
		"a package name":      {r: func(r *patch.Request) { r.Targets[0].Name = "nginx" }, state: patch.StateRefused, why: patch.ReasonInvalidTarget},
		"two targets":         {r: func(r *patch.Request) { r.Targets = append(r.Targets, r.Targets[0]) }, state: patch.StateRefused, why: patch.ReasonInvalidTarget},
		"unhealthy before":    {f: fake{broken: map[string]bool{before: true}}, state: patch.StateUnhealthyBefore, why: patch.ReasonUnhealthy},
		"installation fails":  {f: fake{installErr: errors.New("0x800F0922")}, state: patch.StateRolledBack, why: ReasonInstallFailed, calls: "install KB5000200"},
		"stateful":            {f: fake{broken: map[string]bool{after: true}}, r: func(r *patch.Request) { r.Stateful = true }, state: patch.StateFailedNeedsHuman, why: patch.ReasonCheckFailed, calls: "install KB5000200,restart"},
		"cannot be removed":   {f: fake{broken: map[string]bool{after: true}, removeErr: errors.New("0x800F0825")}, state: patch.StateRollbackFailed, why: ReasonRemoveFailed, calls: "install KB5000200,restart,remove " + after},
		"broken either way":   {f: fake{broken: map[string]bool{after: true}}, e: func(e *Engine) { e.Host.(*fake).alsoBefore = true }, state: patch.StateFailedNeedsHuman, why: patch.ReasonCheckFailed, calls: "install KB5000200,restart,remove " + after + ",restart"},
		"restart refused":     {f: fake{restartErr: errors.New("no")}, state: patch.StateFailedNeedsHuman, why: ReasonNotRestarted, calls: "install KB5000200,restart"},
		"second try restarts": {f: fake{noRestart: 1}, state: patch.StateDone, calls: "install KB5000200,restart,restart"},
		"never restarts":      {f: fake{noRestart: 99}, state: patch.StateFailedNeedsHuman, why: ReasonNotRestarted, calls: "install KB5000200,restart,restart,restart"},
	} {
		t.Run(name, func(t *testing.T) {
			f := c.f
			e := engine(t, &f)
			r := request()
			if c.r != nil {
				c.r(&r)
			}
			if c.e != nil {
				c.e(e)
			}
			tx := run(t, e, r)
			if tx.State != c.state || tx.Reason != c.why || strings.Join(f.calls, ",") != c.calls {
				t.Errorf("%s (%s) %v, want %s (%s) %s", tx.State, tx.Reason, f.calls, c.state, c.why, c.calls)
			}
			last := tx.Events[len(tx.Events)-1]
			if last.Status == "started" || last.Status == "failed" && last.DetailKey == "" {
				t.Errorf("the last event explains nothing: %+v", last)
			}
		})
	}
}

// Windows undid the update while it restarted.
func TestUndoneByWindows(t *testing.T) {
	f := &fake{}
	e := engine(t, f)
	e.Wait = func(context.Context) error { f.build = before; return nil }
	if tx := run(t, e, request()); tx.State != patch.StateRolledBack || tx.Reason != ReasonBuild {
		t.Errorf("%s %s", tx.State, tx.Reason)
	}
}

func TestAgentEndsDuringInstallation(t *testing.T) {
	for _, finished := range []bool{true, false} {
		f := &fake{agentStops: true}
		e := engine(t, f)
		func() {
			defer func() {
				if recover() != errStopped {
					t.Error("the installation was not reached")
				}
			}()
			e.Apply(t.Context(), request())
		}()
		want := patch.StateFailedNeedsHuman
		if finished {
			f.build, f.boot, want = after, 1, patch.StateDone
		}
		if tx := starts(t, e); tx.State != want {
			t.Errorf("finished %v: %s", finished, tx.State)
		}
		if len(f.calls) != 1 {
			t.Errorf("changed again: %v", f.calls)
		}
	}
}

func TestOneAtATime(t *testing.T) {
	f := &fake{noRestart: 1}
	e := engine(t, f)
	if _, err := e.Apply(t.Context(), request()); !errors.Is(err, errClosed) {
		t.Fatal(err)
	}
	if tx, err := e.Apply(t.Context(), request()); err != nil || tx.State != patch.StateRefused || tx.Reason != patch.ReasonUnfinished {
		t.Errorf("%s %s %v", tx.State, tx.Reason, err)
	}
}
