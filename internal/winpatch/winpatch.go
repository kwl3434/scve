// Package winpatch installs a cumulative update on a Windows Server for a
// signed job of the manager, and removes it again when the server is not
// healthy afterwards.
//
// An update only counts after a restart, so one transaction lives across
// restarts of the host:
//
//	checks before -> download and install -> restart -> build and checks
//	   done, or remove the update -> restart -> build and checks -> rolled back
//
// Every step is written to a journal first. After a restart the agent calls
// Recover, which continues where the journal ends. Not every update can be
// removed (Windows deletes the old files with DISM /ResetBase), so a failed
// removal ends as failed and asks for a person; scve never tries anything else.
package winpatch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/patch"
	"github.com/kwl3434/scve/internal/winhost"
)

// States of a transaction that waits for a restart. The others are those of
// internal/patch.
const (
	StateRestartPending  = "restart-pending"
	StateRollbackPending = "rollback-restart-pending"
)

// Reasons besides those of internal/patch; all are message keys.
const (
	ReasonNotAllowed    = "patch.win.restart-not-allowed"
	ReasonPending       = "patch.win.restart-pending"
	ReasonSearch        = "patch.win.search"
	ReasonBuild         = "patch.win.build"
	ReasonNotRestarted  = "patch.win.not-restarted"
	ReasonRemoveFailed  = "patch.win.remove-failed"
	ReasonInstallFailed = patch.ReasonInstallFailed
)

// Host is everything that changes or reads the real system.
type Host interface {
	// Build is the running build, such as 10.0.20348.6016.
	Build() (string, error)
	// Boot identifies the current start of Windows.
	Boot() (string, error)
	Search(ctx context.Context) (winhost.Updates, error)
	// Install downloads and installs one offered update without a restart.
	Install(ctx context.Context, o winhost.Offer) error
	// Remove removes the cumulative update of a build without a restart.
	Remove(ctx context.Context, build string) error
	// Restart restarts Windows after a minute.
	Restart(ctx context.Context, reason string) error
}

// Tx is the journal of one transaction.
type Tx struct {
	patch.Tx
	KB       string    `json:"kb"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Boot     string    `json:"boot"` // start of Windows in which the restart was asked for
	Asked    time.Time `json:"asked"`
	Problems []string  `json:"problems"` // checks that failed before the update
}

type Engine struct {
	Host   Host
	Checks *patch.Engine // runs the health checks; Svc and Probe are set
	Dir    string
	// AllowRestart is the local switch: without it no job is started.
	AllowRestart func() bool
	Now          func() time.Time
	// Wait blocks until the service is stopped by the restart. nil = ctx.
	Wait func(ctx context.Context) error
	// Progress is told what happened before the restart. May be nil.
	Progress func(ctx context.Context, tx patch.Tx)
	// Settle is how long services get to start after a restart. 0 = 5 minutes
	Settle time.Duration
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) file(id string) string { return filepath.Join(e.Dir, id+".json") }

func (e *Engine) save(tx *Tx) error {
	tx.Schema = 1
	b, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(e.Dir, ".tx-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), e.file(tx.ID))
}

func (e *Engine) all() ([]Tx, error) {
	entries, err := os.ReadDir(e.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Tx
	for _, f := range entries {
		id, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok || strings.HasPrefix(id, ".") {
			continue
		}
		b, err := os.ReadFile(e.file(id))
		if err != nil {
			return nil, err
		}
		var tx Tx
		if err := json.Unmarshal(b, &tx); err != nil || tx.ID != id || tx.Schema != 1 {
			return nil, fmt.Errorf("unreadable journal %s", e.file(id))
		}
		out = append(out, tx)
	}
	slices.SortFunc(out, func(a, b Tx) int { return strings.Compare(b.ID, a.ID) }) // newest first
	return out, nil
}

// List returns all transactions, newest first.
func (e *Engine) List() ([]patch.Tx, error) {
	list, err := e.all()
	out := make([]patch.Tx, 0, len(list))
	for _, tx := range list {
		out = append(out, tx.Tx)
	}
	return out, err
}

func (e *Engine) event(tx *Tx, step, status, key string, params ...string) {
	tx.Events = append(tx.Events, patch.Event{Time: e.now().UTC(), Step: step, Status: status, DetailKey: key, Params: params})
}

func (e *Engine) step(tx *Tx, state string) error {
	tx.State = state
	e.event(tx, state, "started", "")
	return e.save(tx)
}

// finish ends a transaction. A reason explains everything but success.
func (e *Engine) finish(tx *Tx, state, reason string, params ...string) (patch.Tx, error) {
	step := tx.State
	tx.State, tx.Reason = state, reason
	status := "failed"
	if state == patch.StateDone || state == patch.StateRolledBack {
		status, step = "passed", state
	}
	e.event(tx, step, status, reason, params...)
	return tx.Tx, e.save(tx)
}

var errClosed = errors.New("scve stops for the restart of Windows")

// Apply installs one update and restarts Windows. It returns only when
// nothing was changed, or with an error when the agent has to stop for the
// restart: Recover reports the result afterwards.
func (e *Engine) Apply(ctx context.Context, r patch.Request) (patch.Tx, error) {
	if err := os.MkdirAll(e.Dir, 0700); err != nil {
		return patch.Tx{}, err
	}
	var b [4]byte
	rand.Read(b[:])
	tx := &Tx{Tx: patch.Tx{ID: e.now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:]), State: patch.StatePlanned, Request: r}}
	refuse := func(reason string, params ...string) (patch.Tx, error) {
		return e.finish(tx, patch.StateRefused, reason, params...)
	}
	if err := e.step(tx, patch.StateCheckingBefore); err != nil {
		return tx.Tx, err
	}
	if len(r.Targets) != 1 || !strings.HasPrefix(r.Targets[0].Name, "KB") {
		return refuse(patch.ReasonInvalidTarget)
	}
	tx.KB, tx.To = r.Targets[0].Name, r.Targets[0].Version
	if e.AllowRestart == nil || !e.AllowRestart() {
		return refuse(ReasonNotAllowed)
	}
	list, err := e.all()
	if err != nil {
		return refuse(patch.ReasonJournal)
	}
	for _, old := range list {
		if old.ID != tx.ID && !patch.Terminal(old.State) {
			return refuse(patch.ReasonUnfinished)
		}
	}
	if tx.From, err = e.Host.Build(); err != nil {
		return refuse(ReasonBuild, "-", tx.To)
	}
	if !sameRelease(tx.From, tx.To) || !older(tx.From, tx.To) {
		return refuse(ReasonBuild, tx.From, tx.To)
	}
	updates, err := e.Host.Search(ctx)
	if err == nil && updates.Error != "" {
		err = errors.New(updates.Error)
	}
	if err != nil {
		return refuse(ReasonSearch, short(err.Error()))
	}
	// Another change that waits for a restart would be mixed up with this one.
	if updates.RebootPending {
		return refuse(ReasonPending)
	}
	source := updates.Repo().Location
	if source != "internal" && r.Sources.InternalOnly {
		return refuse(patch.ReasonNotOffered, tx.KB)
	}
	i := slices.IndexFunc(updates.Offers, func(o winhost.Offer) bool { return o.KB == tx.KB })
	if i < 0 {
		return refuse(patch.ReasonNotOffered, tx.KB)
	}
	if failed := e.Checks.CheckOnce(ctx, r.Checks); len(failed) > 0 {
		tx.Problems = failed
		return e.finish(tx, patch.StateUnhealthyBefore, patch.ReasonUnhealthy, strings.Join(failed, ", "))
	}
	if tx.Boot, err = e.Host.Boot(); err != nil {
		return refuse(ReasonBuild, tx.From, tx.To)
	}
	if ctx.Err() != nil {
		return e.finish(tx, patch.StateAborted, patch.ReasonInterrupted)
	}
	e.event(tx, patch.StateCheckingBefore, "passed", "")

	if err := e.step(tx, patch.StateInstalling); err != nil {
		return tx.Tx, err
	}
	tx.Plan = []patch.Change{{Name: tx.KB, From: tx.From, To: tx.To}}
	if err := e.Host.Install(ctx, updates.Offers[i]); err != nil {
		return e.installFailed(ctx, tx, err)
	}
	e.event(tx, patch.StateInstalling, "passed", "")
	return e.restart(ctx, tx, StateRestartPending)
}

// installFailed: the Windows Update Agent undoes a failed installation
// itself. If it left something that waits for a restart, a person must look.
func (e *Engine) installFailed(ctx context.Context, tx *Tx, cause error) (patch.Tx, error) {
	e.event(tx, patch.StateInstalling, "failed", ReasonInstallFailed, short(cause.Error()))
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
	defer cancel()
	if u, err := e.Host.Search(bg); err != nil || u.RebootPending {
		return e.finish(tx, patch.StateFailedNeedsHuman, ReasonInstallFailed, short(cause.Error()))
	}
	return e.finish(tx, patch.StateRolledBack, ReasonInstallFailed, short(cause.Error()))
}

// restart records the restart before asking for it.
func (e *Engine) restart(ctx context.Context, tx *Tx, state string) (patch.Tx, error) {
	bg := context.WithoutCancel(ctx) // the update is in: it must be finished
	boot, err := e.Host.Boot()
	if err != nil {
		return e.finish(tx, patch.StateFailedNeedsHuman, ReasonNotRestarted)
	}
	tx.Boot, tx.Asked = boot, e.now().UTC()
	if err := e.step(tx, state); err != nil {
		return tx.Tx, err
	}
	if err := e.Host.Restart(bg, "scve: "+tx.KB); err != nil {
		return e.finish(tx, patch.StateFailedNeedsHuman, ReasonNotRestarted)
	}
	if e.Progress != nil {
		e.Progress(ctx, tx.Tx)
	}
	// Do not take another job. Windows stops the agent within minutes.
	if e.Wait != nil {
		if err := e.Wait(ctx); err != nil {
			return patch.Tx{}, err
		}
		return patch.Tx{}, errClosed
	}
	select {
	case <-ctx.Done():
	case <-time.After(30 * time.Minute):
	}
	return patch.Tx{}, errClosed
}

// Recover continues unfinished transactions after the agent starts. It
// returns those that ended.
func (e *Engine) Recover(ctx context.Context) ([]patch.Tx, error) {
	list, err := e.all()
	if err != nil {
		return nil, err
	}
	var out []patch.Tx
	for i := len(list) - 1; i >= 0; i-- {
		tx := &list[i]
		if patch.Terminal(tx.State) {
			continue
		}
		done, err := e.resume(ctx, tx)
		if err != nil {
			return out, err
		}
		out = append(out, done)
	}
	return out, nil
}

func (e *Engine) resume(ctx context.Context, tx *Tx) (patch.Tx, error) {
	switch tx.State {
	case patch.StatePlanned, patch.StateCheckingBefore:
		return e.finish(tx, patch.StateAborted, patch.ReasonCrash)
	}
	boot, err := e.Host.Boot()
	if err != nil {
		return patch.Tx{}, err
	}
	build, err := e.Host.Build()
	if err != nil {
		return patch.Tx{}, err
	}
	switch tx.State {
	case StateRestartPending:
		if boot == tx.Boot {
			return e.again(ctx, tx, StateRestartPending)
		}
		return e.verify(ctx, tx, build)
	case patch.StateChecking:
		return e.verify(ctx, tx, build)
	case StateRollbackPending, patch.StateCheckAfter:
		if boot == tx.Boot && tx.State == StateRollbackPending {
			return e.again(ctx, tx, StateRollbackPending)
		}
		return e.verifyRollback(ctx, tx, build)
	case patch.StateInstalling:
		// The agent ended while Windows installed. The build tells what a
		// restart would bring only after it, so a person decides.
		if boot != tx.Boot && build == tx.To {
			return e.verify(ctx, tx, build)
		}
	}
	return e.finish(tx, patch.StateFailedNeedsHuman, patch.ReasonCrash)
}

// again: the agent started, but Windows did not. Ask once more, then give up.
func (e *Engine) again(ctx context.Context, tx *Tx, state string) (patch.Tx, error) {
	asked := 0
	for _, ev := range tx.Events {
		if ev.Step == state && ev.Status == "started" {
			asked++
		}
	}
	if asked >= 3 {
		return e.finish(tx, patch.StateFailedNeedsHuman, ReasonNotRestarted)
	}
	return e.restart(ctx, tx, state)
}

func (e *Engine) settle() time.Duration {
	if e.Settle != 0 {
		return e.Settle
	}
	return 5 * time.Minute
}

// healthy waits for services to start and runs the checks for the soak time.
func (e *Engine) healthy(ctx context.Context, tx *Tx, soak time.Duration) (failed string, err error) {
	deadline := e.now().Add(e.settle())
	for {
		problems := e.Checks.CheckOnce(ctx, tx.Request.Checks)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if len(problems) == 0 {
			break
		}
		if !e.now().Before(deadline) {
			return strings.Join(problems, ", "), nil
		}
	}
	detail, interrupted := e.Checks.Soak(ctx, tx.Request.Checks, soak)
	if interrupted {
		return "", errClosed
	}
	return detail, nil
}

func (e *Engine) verify(ctx context.Context, tx *Tx, build string) (patch.Tx, error) {
	if err := e.step(tx, patch.StateChecking); err != nil {
		return patch.Tx{}, err
	}
	if older(build, tx.To) {
		// Windows undid the update during the restart.
		if build == tx.From {
			return e.finish(tx, patch.StateRolledBack, ReasonBuild, build, tx.To)
		}
		return e.finish(tx, patch.StateFailedNeedsHuman, ReasonBuild, build, tx.To)
	}
	tx.Diff = []patch.Change{{Name: tx.KB, From: tx.From, To: build}}
	soak := tx.Request.Soak
	if soak == 0 {
		soak = 5 * time.Minute
	}
	failed, err := e.healthy(ctx, tx, soak)
	if err != nil {
		return patch.Tx{}, err // continues with the next start
	}
	if failed == "" {
		return e.finish(tx, patch.StateDone, "")
	}
	e.event(tx, patch.StateChecking, "failed", patch.ReasonCheckFailed, failed)
	tx.Reason = patch.ReasonCheckFailed
	if tx.Request.Stateful {
		return e.finish(tx, patch.StateFailedNeedsHuman, patch.ReasonCheckFailed, failed)
	}
	if err := e.step(tx, patch.StateRollingBack); err != nil {
		return patch.Tx{}, err
	}
	if err := e.Host.Remove(context.WithoutCancel(ctx), build); err != nil {
		return e.finish(tx, patch.StateRollbackFailed, ReasonRemoveFailed, short(err.Error()))
	}
	return e.restart(ctx, tx, StateRollbackPending)
}

func (e *Engine) verifyRollback(ctx context.Context, tx *Tx, build string) (patch.Tx, error) {
	if err := e.step(tx, patch.StateCheckAfter); err != nil {
		return patch.Tx{}, err
	}
	if !older(build, tx.To) {
		return e.finish(tx, patch.StateRollbackFailed, ReasonRemoveFailed, build)
	}
	failed, err := e.healthy(ctx, tx, 0)
	if err != nil {
		return patch.Tx{}, err
	}
	if failed != "" {
		return e.finish(tx, patch.StateFailedNeedsHuman, patch.ReasonCheckFailed, failed)
	}
	return e.finish(tx, patch.StateRolledBack, patch.ReasonCheckFailed)
}

const anyRelease = "Windows:any"

func older(a, b string) bool {
	c, err := match.CompareVersions(anyRelease, a, b)
	return err == nil && c < 0
}

// sameRelease: an update never moves a host to another Windows release.
func sameRelease(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	return len(x) == 4 && len(y) == 4 && slices.Equal(x[:3], y[:3])
}

// short keeps one line of an error of Windows.
func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}
