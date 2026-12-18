package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	defaultLockWait = 10 * time.Minute
	defaultInterval = 10 * time.Second
	defaultGrace    = 30 * time.Second
	defaultSoak     = 5 * time.Minute
	lockPoll        = 10 * time.Second
	spaceReserve    = 200 << 20 // bytes kept free besides 2 × the download size
)

// downloadSizer is implemented by backends that can tell the download size
// of a plan (apt); others count as 0, so only the 200 MiB reserve applies.
type downloadSizer interface {
	DownloadSize(ctx context.Context, s Sources, targets []Pkg) (uint64, error)
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) sleep(ctx context.Context, d time.Duration) error {
	if e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (e *Engine) lockWait() time.Duration {
	if e.LockWait > 0 {
		return e.LockWait
	}
	return defaultLockWait
}

func (e *Engine) interval() time.Duration {
	if e.CheckInterval > 0 {
		return e.CheckInterval
	}
	return defaultInterval
}

func (e *Engine) grace() time.Duration {
	if e.RestartGrace > 0 {
		return e.RestartGrace
	}
	return defaultGrace
}

func soakOf(r Request) time.Duration {
	if r.Soak > 0 {
		return r.Soak
	}
	return defaultSoak
}

func (e *Engine) free(dir string) (uint64, error) {
	if e.FreeSpace != nil {
		return e.FreeSpace(dir)
	}
	return diskFree(dir)
}

func existingParent(dir string) string {
	dir = filepath.Clean(dir)
	for {
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return dir
		}
		dir = parent
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (e *Engine) event(tx *Tx, step, status, detail string) {
	tx.Events = append(tx.Events, Event{Time: e.now().UTC(), Step: step, Status: status, Detail: detail})
}

// step enters a state: event first, then the journal, before the step runs.
func (e *Engine) step(tx *Tx, state string) error {
	tx.State = state
	e.event(tx, state, "started", "")
	return e.save(tx)
}

// isLockError recognises "the package database is locked" from a backend.
func isLockError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDBLocked) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, p := range []string{"could not get lock", "unable to acquire the dpkg", "unable to lock the administration directory",
		"waiting for process with pid", "another app is currently holding the yum lock", "waiting for cache lock"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// retryLocked runs op again while the package database is locked, through
// Engine.Sleep, until deadline.
func (e *Engine) retryLocked(ctx context.Context, deadline time.Time, op func() error) error {
	for {
		err := op()
		if err == nil || !isLockError(err) {
			return err
		}
		left := deadline.Sub(e.now())
		if left <= 0 {
			return err
		}
		if e.sleep(ctx, min(lockPoll, left)) != nil {
			return err
		}
	}
}

// installed reads the installed list, trying three times.
func (e *Engine) installed(ctx context.Context) ([]Pkg, error) {
	var err error
	for try := 0; try < 3; try++ {
		var list []Pkg
		if list, err = e.PM.Installed(ctx); err == nil {
			return list, nil
		}
		if try < 2 && e.sleep(ctx, time.Second) != nil {
			break
		}
	}
	return nil, err
}

func oldNeeded(plan []Change) []Pkg {
	var out []Pkg
	for _, c := range plan {
		p := Pkg{Name: c.Name, Arch: c.Arch, Version: c.From}
		if c.From != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func reverseChanges(cs []Change) []Change {
	out := make([]Change, len(cs))
	for i, c := range cs {
		out[i] = Change{Name: c.Name, Arch: c.Arch, From: c.To, To: c.From}
	}
	return out
}

// ---------------------------------------------------------------------------
// Step 1: Check before.

// checkBefore runs step 1 and the dry run without changing anything. On
// refusal it sets the state, the reason and a failed event and returns false.
func (e *Engine) checkBefore(ctx context.Context, tx *Tx) ([]string, bool) {
	r := tx.Request
	refuse := func(state, reason, detail string) ([]string, bool) {
		tx.State, tx.Reason = state, reason
		e.event(tx, StateCheckingBefore, "failed", detail)
		return nil, false
	}

	holds, err := e.PM.Holds(ctx)
	if err != nil {
		return refuse(StateRefused, ReasonPackageManager, "list holds: "+err.Error())
	}
	var held []string
	for _, t := range r.Targets {
		for _, h := range holds {
			h = strings.TrimSpace(h)
			if h != "" && samePkg(h, "", t.Name, t.Arch) {
				held = append(held, fmt.Sprintf("%s (hold %s)", t.Name, h))
				break
			}
		}
	}
	if len(held) > 0 {
		return refuse(StateRefused, ReasonHeld, "held, scve never removes a hold: "+strings.Join(held, ", "))
	}

	deadline := e.now().Add(e.lockWait())
	locked := func(err error) ([]string, bool) {
		return refuse(StateRefused, ReasonDBLocked, fmt.Sprintf("package database locked for longer than %v: %v", e.lockWait(), err))
	}
	if err := e.retryLocked(ctx, deadline, func() error { return e.PM.Refresh(ctx, r.Sources) }); err != nil {
		if ctx.Err() != nil {
			return refuse(StateAborted, ReasonInterrupted, "interrupted while waiting for the package database")
		}
		if isLockError(err) {
			return locked(err)
		}
		return refuse(StateRefused, ReasonPackageManager, "refresh: "+err.Error())
	}
	var plan []Change
	err = e.retryLocked(ctx, deadline, func() error {
		var perr error
		plan, perr = e.PM.Plan(ctx, r.Sources, r.Targets)
		return perr
	})
	if err != nil {
		if ctx.Err() != nil {
			return refuse(StateAborted, ReasonInterrupted, "interrupted while waiting for the package database")
		}
		if isLockError(err) {
			return locked(err)
		}
		return refuse(StateRefused, ReasonNotOffered, "dry run: "+err.Error())
	}
	list, err := e.PM.Installed(ctx)
	if err != nil {
		return refuse(StateRefused, ReasonPackageManager, "installed packages: "+err.Error())
	}
	var wrong []string
	for _, t := range r.Targets {
		found := false
		for _, c := range plan {
			if c.To == "" || !samePkg(c.Name, c.Arch, t.Name, t.Arch) {
				continue
			}
			found = true
			if c.To != t.Version {
				wrong = append(wrong, fmt.Sprintf("%s %s: the dry run resolves %s instead", t.Name, t.Version, c.To))
			}
		}
		if found {
			continue
		}
		installed := false
		for _, p := range list {
			if samePkg(p.Name, p.Arch, t.Name, t.Arch) && p.Version == t.Version {
				installed = true
			}
		}
		if !installed {
			wrong = append(wrong, fmt.Sprintf("%s %s is not offered by the allowed repositories", t.Name, t.Version))
		}
	}
	if len(wrong) > 0 {
		return refuse(StateRefused, ReasonNotOffered, strings.Join(wrong, "; "))
	}

	var size uint64
	if s, ok := e.PM.(downloadSizer); ok && len(plan) > 0 {
		if n, err := s.DownloadSize(ctx, r.Sources, r.Targets); err == nil {
			size = n
		}
	}
	free, err := e.free(e.StateDir)
	if err != nil {
		return refuse(StateRefused, ReasonSpace, "cannot measure free space in "+e.StateDir+": "+err.Error())
	}
	if need := 2*size + spaceReserve; free < need {
		return refuse(StateRefused, ReasonSpace, fmt.Sprintf("free space in %s is %d MiB, need %d MiB (2 x download %d MiB + 200 MiB)",
			e.StateDir, free>>20, need>>20, size>>20))
	}

	if failed := e.checkOnce(ctx, r.Checks); len(failed) > 0 {
		if ctx.Err() != nil {
			return refuse(StateAborted, ReasonInterrupted, "interrupted during the health checks")
		}
		return refuse(StateUnhealthyBefore, ReasonUnhealthy, strings.Join(failed, "; "))
	}
	if ctx.Err() != nil {
		return refuse(StateAborted, ReasonInterrupted, "interrupted")
	}
	tx.Plan = plan
	e.event(tx, StateCheckingBefore, "passed", fmt.Sprintf("%d packages change", len(plan)))
	return holds, true
}

// ---------------------------------------------------------------------------
// Plan and Apply.

// Plan runs step 1 and the dry run; State is "planned", "refused" or
// "unhealthy-before". It writes no journal. To tell whether a rollback is
// possible it fetches the previous versions into a temporary directory that
// is removed again; when some cannot be fetched and the request allows no
// rollback, the planned tx carries Reason patch.reason.no-rollback.
func (e *Engine) Plan(ctx context.Context, r Request) (Tx, error) {
	tx := Tx{State: StateCheckingBefore, Request: r}
	e.event(&tx, StateCheckingBefore, "started", "dry run")
	if reason, detail := validateRequest(r); reason != "" {
		tx.State, tx.Reason = StateRefused, reason
		e.event(&tx, StateCheckingBefore, "failed", detail)
		return tx, nil
	}
	if release, err := e.lock(); err == nil {
		defer release()
	} else if errors.Is(err, ErrBusy) {
		tx.State, tx.Reason = StateRefused, ReasonTxRunning
		e.event(&tx, StateCheckingBefore, "failed", err.Error())
		return tx, nil
	}
	if _, ok := e.checkBefore(ctx, &tx); !ok {
		return tx, nil
	}
	if need := oldNeeded(tx.Plan); len(need) > 0 {
		dir, err := os.MkdirTemp("", "scve-plan-")
		if err != nil {
			return tx, err
		}
		_, missing, ferr := e.PM.Fetch(ctx, dir, need)
		_ = os.RemoveAll(dir)
		if ferr != nil {
			tx.State, tx.Reason = StateRefused, ReasonPackageManager
			e.event(&tx, StateFetching, "failed", "fetch previous versions: "+ferr.Error())
			return tx, nil
		}
		if len(missing) > 0 {
			detail := "no previous package file for " + pkgsText(missing)
			if !r.AllowNoRollback {
				tx.State, tx.Reason = StateRefused, ReasonNoRollback
				e.event(&tx, StateFetching, "failed", detail)
				return tx, nil
			}
			tx.Reason = ReasonNoRollback
			e.event(&tx, StateFetching, "skipped", detail+"; no rollback possible")
		}
	}
	tx.State = StatePlanned
	return tx, nil
}

// Apply runs the whole transaction and returns the final Tx. Refusals and
// rollbacks are reported through Tx.State; the error is for failures of the
// engine itself (for example the journal cannot be written).
func (e *Engine) Apply(ctx context.Context, r Request) (Tx, error) {
	tx := Tx{ID: e.newID(), State: StateCheckingBefore, Request: r}
	e.event(&tx, StateCheckingBefore, "started", "")
	if reason, detail := validateRequest(r); reason != "" {
		return e.refuseEarly(&tx, reason, detail)
	}
	release, err := e.lock()
	if err != nil {
		reason := ReasonTxRunning
		if !errors.Is(err, ErrBusy) {
			reason = ReasonJournal
		}
		return e.refuseEarly(&tx, reason, err.Error())
	}
	defer release()
	if err := e.save(&tx); err != nil {
		tx.State, tx.Reason = StateRefused, ReasonJournal
		e.event(&tx, StateCheckingBefore, "failed", "write journal: "+err.Error())
		return tx, err
	}
	holds, ok := e.checkBefore(ctx, &tx)
	if !ok {
		return e.finish(&tx)
	}
	if len(tx.Plan) == 0 {
		tx.State = StateDone
		e.event(&tx, StateDone, "passed", "nothing to change")
		return e.finish(&tx)
	}
	return e.change(ctx, &tx, holds)
}

func (e *Engine) refuseEarly(tx *Tx, reason, detail string) (Tx, error) {
	tx.State, tx.Reason = StateRefused, reason
	e.event(tx, StateCheckingBefore, "failed", detail)
	_ = e.save(tx) // best effort: the refusal itself changed nothing
	return *tx, nil
}

// finish writes the final journal and applies retention.
func (e *Engine) finish(tx *Tx) (Tx, error) {
	err := e.save(tx)
	e.retention()
	return *tx, err
}

// stop ends a tx before any package changed.
func (e *Engine) stop(tx *Tx, state, reason, detail string) (Tx, error) {
	e.event(tx, tx.State, "failed", detail)
	tx.State, tx.Reason = state, reason
	_ = os.RemoveAll(e.oldDir(tx.ID))
	tx.OldFiles = nil
	return e.finish(tx)
}

// change runs steps 2 to 8.
func (e *Engine) change(ctx context.Context, tx *Tx, holds []string) (Tx, error) {
	r := tx.Request

	// Step 2: snapshot and the pre_patch hook.
	if err := e.step(tx, StateSnapshot); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, "write journal: "+err.Error())
	}
	snap, err := e.installed(ctx)
	if err != nil {
		return e.stop(tx, StateAborted, ReasonPackageManager, "installed packages: "+err.Error())
	}
	tx.Snapshot = snap
	heldText := "none"
	if len(holds) > 0 {
		heldText = strings.Join(holds, ", ")
	}
	e.event(tx, StateSnapshot, "passed", fmt.Sprintf("%d packages installed; holds: %s", len(snap), heldText))
	if len(e.Hooks.PrePatch) > 0 {
		if err := e.save(tx); err != nil {
			return e.stop(tx, StateAborted, ReasonJournal, "write journal: "+err.Error())
		}
		if err := e.runHook(ctx, e.Hooks.PrePatch); err != nil {
			return e.stop(tx, StateAborted, ReasonPrePatch, "pre_patch hook: "+err.Error())
		}
		e.event(tx, StepHook, "passed", "pre_patch")
	}
	if ctx.Err() != nil {
		return e.stop(tx, StateAborted, ReasonInterrupted, "interrupted before any change")
	}

	// Step 3: save the previous versions.
	if err := e.step(tx, StateFetching); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, "write journal: "+err.Error())
	}
	var knownMissing []Pkg
	if need := oldNeeded(tx.Plan); len(need) > 0 {
		files, missing, err := e.PM.Fetch(ctx, e.oldDir(tx.ID), need)
		tx.OldFiles = files
		if err != nil {
			if ctx.Err() != nil {
				return e.stop(tx, StateAborted, ReasonInterrupted, "interrupted before any change")
			}
			return e.stop(tx, StateRefused, ReasonPackageManager, "fetch previous versions: "+err.Error())
		}
		if len(missing) > 0 {
			detail := "no previous package file for " + pkgsText(missing)
			if !r.AllowNoRollback {
				return e.stop(tx, StateRefused, ReasonNoRollback, detail)
			}
			e.event(tx, StateFetching, "skipped", detail+"; patching without a way back (AllowNoRollback)")
			knownMissing = missing
		}
	}
	if ctx.Err() != nil {
		return e.stop(tx, StateAborted, ReasonInterrupted, "interrupted before any change")
	}
	e.event(tx, StateFetching, "passed", fmt.Sprintf("%d previous package files saved", len(tx.OldFiles)))

	// Step 4: install.
	if err := e.step(tx, StateInstalling); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, "write journal: "+err.Error())
	}
	installErr := e.retryLocked(ctx, e.now().Add(e.lockWait()), func() error { return e.PM.Install(ctx, r.Sources, r.Targets) })
	interrupted := ctx.Err() != nil
	bg := context.WithoutCancel(ctx) // a rollback must never be cut short

	// Step 5: the real change.
	after, listErr := e.installed(bg)
	if listErr != nil {
		tx.Diff = slices.Clone(tx.Plan) // best guess; verification reads the list again
	} else {
		tx.Diff = diffOf(tx.Snapshot, after)
	}
	unrestorable := e.fetchUnplanned(bg, tx, knownMissing)
	reason, detail := "", ""
	switch {
	case interrupted:
		reason, detail = ReasonInterrupted, "interrupted during the install"
	case installErr != nil:
		reason, detail = ReasonInstallFailed, "install: "+installErr.Error()
	case listErr != nil:
		reason, detail = ReasonInstallFailed, "installed packages after the install: "+listErr.Error()
	case len(unrestorable) > 0:
		reason, detail = ReasonUnrestorable, "changed beyond the plan without a previous package file: "+changesText(unrestorable)
	}
	if reason != "" {
		e.event(tx, StateInstalling, "failed", detail)
		return e.fail(ctx, tx, reason)
	}
	e.event(tx, StateInstalling, "passed", changesText(tx.Diff))

	// Step 6: restart.
	_ = e.step(tx, StateRestarting)
	units, note := e.unitsFor(ctx, tx.Diff, r.Checks)
	if note != "" {
		e.event(tx, StateRestarting, "skipped", note)
	}
	var restartErrs []string
	for _, u := range units {
		if ctx.Err() != nil {
			break
		}
		if err := e.Svc.Restart(ctx, u); err != nil {
			restartErrs = append(restartErrs, fmt.Sprintf("%s: %v", u, err))
		}
		tx.Restarted = append(tx.Restarted, u)
	}
	if reboot, err := e.Svc.RebootRequired(bg); err == nil {
		tx.RebootRequired = reboot
	} else {
		e.event(tx, StateRestarting, "skipped", "reboot status unknown: "+err.Error())
	}
	if ctx.Err() != nil {
		e.event(tx, StateRestarting, "failed", "interrupted")
		return e.fail(ctx, tx, ReasonInterrupted)
	}
	if len(restartErrs) > 0 {
		e.event(tx, StateRestarting, "failed", "restart: "+strings.Join(restartErrs, "; "))
		return e.fail(ctx, tx, ReasonRestartFailed)
	}
	e.event(tx, StateRestarting, "passed", strings.Join(units, ", "))
	if e.sleep(ctx, e.grace()) != nil {
		e.event(tx, StateRestarting, "failed", "interrupted")
		return e.fail(ctx, tx, ReasonInterrupted)
	}

	// Step 7: health checks over the soak.
	_ = e.step(tx, StateChecking)
	failDetail, intr := e.soak(ctx, r.Checks, soakOf(r))
	if intr {
		e.event(tx, StateChecking, "failed", "interrupted")
		return e.fail(ctx, tx, ReasonInterrupted)
	}
	if failDetail != "" {
		e.event(tx, StateChecking, "failed", failDetail)
		return e.fail(ctx, tx, ReasonCheckFailed)
	}
	e.event(tx, StateChecking, "passed", fmt.Sprintf("%d checks passed for %v", len(r.Checks), soakOf(r)))

	// Step 8: done; the previous package files stay for a manual rollback.
	tx.State = StateDone
	detail = ""
	if tx.RebootRequired {
		detail = "reboot required"
	}
	e.event(tx, StateDone, "passed", detail)
	return e.finish(tx)
}

// fetchUnplanned saves previous versions of diff entries that have none yet
// (the package manager changed more than planned). It returns the changes
// outside the plan whose previous version could not be saved.
func (e *Engine) fetchUnplanned(ctx context.Context, tx *Tx, knownMissing []Pkg) []Change {
	var need []Pkg
	var needC []Change
	for _, c := range tx.Diff {
		if c.From == "" || oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From) != "" {
			continue
		}
		known := false
		for _, k := range knownMissing {
			if k.Version == c.From && samePkg(k.Name, k.Arch, c.Name, c.Arch) {
				known = true
			}
		}
		if known {
			continue
		}
		need = append(need, Pkg{Name: c.Name, Arch: c.Arch, Version: c.From})
		needC = append(needC, c)
	}
	if len(need) == 0 {
		return nil
	}
	files, _, err := e.PM.Fetch(ctx, e.oldDir(tx.ID), need)
	tx.OldFiles = append(tx.OldFiles, files...)
	if err != nil {
		e.event(tx, tx.State, "failed", "fetch previous versions: "+err.Error())
	}
	var out []Change
	for _, c := range needC {
		if oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From) == "" && !inPlan(c, tx.Plan) {
			out = append(out, c)
		}
	}
	return out
}

// unitsFor returns the units to restart for a change: what Services detects
// plus local unit checks whose package changed. Without detection, all
// local unit checks are restarted.
func (e *Engine) unitsFor(ctx context.Context, diff []Change, checks []Check) ([]string, string) {
	if len(diff) == 0 {
		return nil, ""
	}
	found, err := e.Svc.NeedRestart(ctx, diff)
	note := ""
	if err != nil {
		found = nil
		note = ErrNoRestartDetection.Error()
		if !errors.Is(err, ErrNoRestartDetection) {
			note += ": " + err.Error()
		}
		note += "; restarting only locally configured units"
	}
	for _, c := range checks {
		if c.Kind == "unit" && c.Local && (err != nil || unitPackageChanged(c.Unit, diff)) {
			found = append(found, c.Unit)
		}
	}
	var units []string
	for _, u := range found {
		if ValidUnit(u) && !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	return units, note
}

func unitPackageChanged(unit string, diff []Change) bool {
	base := strings.TrimSuffix(unit, ".service")
	base, _, _ = strings.Cut(base, "@")
	for _, c := range diff {
		if n, _ := splitArch(c.Name, c.Arch); n == base {
			return true
		}
	}
	return false
}

func (e *Engine) runHook(ctx context.Context, argv []string) error {
	hctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	return e.Probe.Command(hctx, argv)
}

// ---------------------------------------------------------------------------
// Rollback.

// fail handles a failed tx after packages may have changed: roll back, or
// stop for a human on a stateful host.
func (e *Engine) fail(ctx context.Context, tx *Tx, reason string) (Tx, error) {
	tx.Reason = reason
	if tx.Request.Stateful {
		tx.State = StateFailedNeedsHuman
		e.event(tx, StateFailedNeedsHuman, "failed", "stateful host: no automatic rollback; scve rollback "+tx.ID+" remains available")
		return e.finish(tx)
	}
	e.rollback(context.WithoutCancel(ctx), tx, "automatic rollback")
	return e.finish(tx)
}

// rollback restores every package of the diff to its snapshot state in one
// Restore call, verifies the result and, after a successful rollback,
// restarts the same units and runs the checks once more. It is idempotent:
// packages already back at the snapshot are left alone.
func (e *Engine) rollback(ctx context.Context, tx *Tx, why string) {
	tx.State = StateRollingBack
	e.event(tx, StateRollingBack, "started", why)
	_ = e.save(tx)

	snap := stateOf(tx.Snapshot)
	cur := stateOf(applyDiff(tx.Snapshot, tx.Diff))
	if list, err := e.installed(ctx); err == nil {
		cur = stateOf(list)
	}
	var files []string
	var remove []Pkg
	var missing []Change
	for _, c := range tx.Diff {
		if restored(c, snap, cur) {
			continue
		}
		if c.From != "" && !cur.has(c.Name, c.Arch, c.From) {
			f := oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From)
			switch {
			case f == "" || !fileExists(f):
				missing = append(missing, c)
			case !slices.Contains(files, f):
				files = append(files, f)
			}
		}
		if len(snap.versions(c.Name, c.Arch)) == 0 {
			for _, v := range cur.versions(c.Name, c.Arch) {
				if p := (Pkg{Name: c.Name, Arch: c.Arch, Version: v}); !slices.Contains(remove, p) {
					remove = append(remove, p)
				}
			}
		} else if c.From == "" && c.To != "" && !snap.has(c.Name, c.Arch, c.To) && cur.has(c.Name, c.Arch, c.To) {
			if p := (Pkg{Name: c.Name, Arch: c.Arch, Version: c.To}); !slices.Contains(remove, p) {
				remove = append(remove, p)
			}
		}
	}
	if len(missing) > 0 {
		e.event(tx, StateRollingBack, "failed", "no previous package file for "+changesText(missing))
	}
	if len(files)+len(remove) > 0 {
		err := e.retryLocked(ctx, e.now().Add(e.lockWait()), func() error { return e.PM.Restore(ctx, files, remove) })
		if err != nil {
			e.event(tx, StateRollingBack, "failed", "restore: "+err.Error())
		}
	}

	// Verify: the installed list decides, not the exit status.
	var mism []Change
	if list, err := e.installed(ctx); err != nil {
		for _, c := range tx.Diff {
			mism = append(mism, Change{Name: c.Name, Arch: c.Arch, From: c.From, To: c.To})
		}
		e.event(tx, StateRollingBack, "failed", "cannot verify, installed packages: "+err.Error())
	} else {
		now := stateOf(list)
		for _, c := range tx.Diff {
			if !restored(c, snap, now) {
				mism = append(mism, Change{Name: c.Name, Arch: c.Arch, From: c.From, To: now.describe(c.Name, c.Arch)})
			}
		}
	}
	if len(mism) > 0 {
		tx.State, tx.Reason, tx.Mismatches = StateRollbackFailed, ReasonRollbackFailed, mism
		e.event(tx, StateRollingBack, "failed", "not back at the snapshot (want -> got): "+changesText(mism))
		_ = e.save(tx)
		e.postRollbackHook(ctx, tx)
		return
	}
	tx.State, tx.Mismatches = StateRolledBack, nil
	e.event(tx, StateRollingBack, "passed", fmt.Sprintf("%d changes undone", len(tx.Diff)))
	_ = e.save(tx)
	e.afterRollbackChecks(ctx, tx)
	e.postRollbackHook(ctx, tx)
}

// applyDiff is the installed list the diff describes (used only when the real
// list cannot be read).
func applyDiff(snapshot []Pkg, diff []Change) []Pkg {
	out := slices.Clone(snapshot)
	for _, c := range diff {
		if c.From != "" {
			out = slices.DeleteFunc(out, func(p Pkg) bool { return p.Name == c.Name && p.Arch == c.Arch && p.Version == c.From })
		}
		if c.To != "" {
			out = append(out, Pkg{Name: c.Name, Arch: c.Arch, Version: c.To})
		}
	}
	return out
}

// afterRollbackChecks restarts the same units and runs the checks once more.
// The result is recorded; it never triggers another rollback.
func (e *Engine) afterRollbackChecks(ctx context.Context, tx *Tx) {
	units := slices.Clone(tx.Restarted)
	if len(units) == 0 && len(tx.Diff) > 0 {
		units, _ = e.unitsFor(ctx, reverseChanges(tx.Diff), tx.Request.Checks)
	}
	var failed []string
	for _, u := range units {
		if err := e.Svc.Restart(ctx, u); err != nil {
			failed = append(failed, fmt.Sprintf("restart %s: %v", u, err))
		}
	}
	if len(units) > 0 {
		_ = e.sleep(ctx, e.grace())
	}
	var checks []Check
	for _, c := range tx.Request.Checks {
		if c.Kind != "error_rate" && runnableLater(c) {
			checks = append(checks, c)
		}
	}
	failed = append(failed, e.checkOnce(ctx, checks)...)
	switch {
	case len(failed) > 0:
		e.event(tx, StepAfterRollback, "failed", strings.Join(failed, "; "))
	case len(checks) == 0:
		e.event(tx, StepAfterRollback, "skipped", "no checks to run")
	default:
		e.event(tx, StepAfterRollback, "passed", fmt.Sprintf("%d checks passed", len(checks)))
	}
	_ = e.save(tx)
}

func (e *Engine) postRollbackHook(ctx context.Context, tx *Tx) {
	if len(e.Hooks.PostRollback) == 0 {
		return
	}
	if err := e.runHook(ctx, e.Hooks.PostRollback); err != nil {
		e.event(tx, StepHook, "failed", "post_rollback hook: "+err.Error())
	} else {
		e.event(tx, StepHook, "passed", "post_rollback")
	}
	_ = e.save(tx)
}

// Rollback puts back the previous versions of a finished tx (scve rollback).
// It is refused, naming the package and both versions, when a package of the
// diff is no longer at the version the tx left.
func (e *Engine) Rollback(ctx context.Context, id string) (Tx, error) {
	if _, err := e.load(id); err != nil {
		return Tx{}, err
	}
	release, err := e.lock()
	if err != nil {
		return Tx{ID: id}, err
	}
	defer release()
	tx, err := e.load(id) // read again under the lock
	if err != nil {
		return Tx{}, err
	}
	refuse := func(reason, detail string) (Tx, error) {
		out := tx
		out.Events = slices.Clone(tx.Events)
		out.State, out.Reason = StateRefused, reason
		e.event(&out, StateRollingBack, "failed", detail)
		return out, fmt.Errorf("%w: %s", ErrRefused, detail)
	}
	switch tx.State {
	case StateDone, StateFailedNeedsHuman, StateRollbackFailed:
	default:
		return refuse(ReasonNotRollbackable, fmt.Sprintf("tx %s is %s; only done, failed-needs-human or rollback-failed can be rolled back", tx.ID, tx.State))
	}
	list, err := e.PM.Installed(ctx)
	if err != nil {
		return tx, err
	}
	cur, snap := stateOf(list), stateOf(tx.Snapshot)
	var changed []string
	for _, c := range tx.Diff {
		if leftAsTx(c, snap, cur) || (tx.State == StateRollbackFailed && restored(c, snap, cur)) {
			continue
		}
		name := c.Name
		if c.Arch != "" {
			name += ":" + c.Arch
		}
		changed = append(changed, fmt.Sprintf("%s: the tx left %s, now %s", name, describeVersion(c.To), describeVersion(cur.describe(c.Name, c.Arch))))
	}
	if len(changed) > 0 {
		return refuse(ReasonChangedSince, "changed since the tx: "+strings.Join(changed, "; "))
	}
	if tx.State != StateRollbackFailed {
		var gone []string
		for _, c := range tx.Diff {
			if c.From == "" {
				continue
			}
			if f := oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From); f == "" || !fileExists(f) {
				gone = append(gone, c.Name+" "+c.From)
			}
		}
		if len(gone) > 0 {
			return refuse(ReasonOldFilesGone, "previous package files are no longer kept: "+strings.Join(gone, ", "))
		}
	}
	e.rollback(context.WithoutCancel(ctx), &tx, "manual rollback")
	return e.finish(&tx)
}

// Recover finishes what a crash or power loss interrupted (see the journal
// table in the spec). It returns the transactions it handled. When another
// tx holds the lock it does nothing and returns ErrBusy.
func (e *Engine) Recover(ctx context.Context) ([]Tx, error) {
	release, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	list, err := e.List()
	if err != nil {
		return nil, err
	}
	bg := context.WithoutCancel(ctx)
	var out []Tx
	for i := len(list) - 1; i >= 0; i-- {
		tx := list[i]
		switch tx.State {
		case StateCheckingBefore, StateSnapshot, StateFetching:
			tx.State, tx.Reason = StateAborted, ReasonCrash
			e.event(&tx, StateAborted, "passed", "interrupted before any change; nothing to undo")
			_ = os.RemoveAll(e.oldDir(tx.ID))
			tx.OldFiles = nil
		case StateInstalling, StateRestarting, StateChecking, StateRollingBack:
			if len(tx.Snapshot) > 0 {
				if now, err := e.installed(bg); err == nil {
					tx.Diff = mergeDiff(tx.Diff, diffOf(tx.Snapshot, now))
				}
			}
			if tx.Reason == "" {
				tx.Reason = ReasonCrash
			}
			if tx.State != StateRollingBack && tx.Request.Stateful {
				tx.State = StateFailedNeedsHuman
				e.event(&tx, StateFailedNeedsHuman, "failed", "interrupted while changing a stateful host; no automatic rollback")
				break
			}
			e.fetchUnplanned(bg, &tx, nil)
			e.rollback(bg, &tx, "recovery after an interruption")
		default:
			continue
		}
		if err := e.save(&tx); err != nil {
			return out, err
		}
		out = append(out, tx)
	}
	e.retention()
	return out, nil
}
