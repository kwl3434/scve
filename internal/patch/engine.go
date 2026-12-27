package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
// of the complete transaction. Unknown sizes must stop the operation.
type downloadSizer interface {
	DownloadSize(ctx context.Context, s Sources, targets []Pkg) (uint64, error)
}

// Backends can check a local fallback without fetching or writing an archive.
type rollbackEstimator interface {
	rollbackSize(context.Context, Sources, Pkg) (uint64, error)
}

// Fetch has a fixed signature. Keep the remaining space and the provenance
// of successful saves local to this transaction, across lock retries.
type rebuildKeyContext struct{}
type rebuildReport struct {
	remaining uint64
	packages  []Pkg
	files     []string
}

var errRebuildSpace = errors.New(ReasonSpace)

func (r *rebuildReport) saved(p Pkg, file string, size uint64) {
	r.remaining -= size
	r.packages = append(r.packages, p)
	r.files = append(r.files, file)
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

func (e *Engine) reasonEvent(tx *Tx, step, reason string, value any) {
	if err, ok := value.(error); ok {
		e.errorEvent(tx, step, reason, err)
		return
	}
	detail := fmt.Sprint(value)
	switch reason {
	case ReasonHeld:
		e.message(tx, step, "failed", "patch.event.held", detail)
	case ReasonUnhealthy:
		e.message(tx, step, "failed", "patch.event.check", detail)
	default:
		if detail == "" {
			e.message(tx, step, "failed", reason)
			return
		}
		e.message(tx, step, "failed", reason, detail)
	}
}

// step persists the state before starting the operation.
func (e *Engine) step(tx *Tx, state string) error {
	tx.State = state
	e.event(tx, state, "started", "")
	return e.save(tx)
}

// isLockError recognises "the package database is locked" from a backend.
func isLockError(err error) bool {
	var launch *launchFailure
	var pending *writerPending
	if err == nil || errors.As(err, &launch) || errors.As(err, &pending) {
		return false
	}
	if errors.Is(err, ErrDBLocked) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, p := range []string{"could not get lock", "unable to acquire the dpkg", "unable to lock the administration directory",
		"waiting for a lock on the system repository", "waiting for process with pid", "another app is currently holding the yum lock", "waiting for cache lock"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// errPMTimeout is a command that ran out of LockWait without ever reporting
// a lock: a repository that hangs, or DNF5 waiting silently for its lock.
// It is handled like a lock (nothing changed, may be tried again) but must
// not send the reader looking for a process that does not exist.
var errPMTimeout = &diagnostic{key: ReasonTimeout, cause: ErrDBLocked}

// lockReason is the Tx.Reason for an error isLockError accepts.
func lockReason(err error) string {
	if errors.Is(err, errPMTimeout) {
		return ReasonTimeout
	}
	return ReasonDBLocked
}

// Only non-transactional commands may be killed if they wait inside DNF5.
func (e *Engine) retryLocked(ctx context.Context, deadline time.Time, op func(context.Context) error) error {
	locked := false
	return e.retryLockAttempts(ctx, deadline, func(left time.Duration) error {
		attempt, cancel := context.WithTimeout(ctx, left)
		defer cancel()
		err := op(attempt)
		if errors.Is(attempt.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			if locked {
				return ErrDBLocked
			}
			return errPMTimeout
		}
		locked = isLockError(err)
		return err
	})
}

// A transaction may take much longer than LockWait. Cancellation stops
// retries, never the package writer. Inspect the real diff once it returns.
func (e *Engine) retryWrite(ctx context.Context, op func(context.Context) error) error {
	w, _ := ctx.Value(writerKey{}).(writerInfo)
	// StateRollingBack repairs a package database that a failed install may
	// have left half-configured or unpacked (e.g. dpkg iF/iU). Do not abort
	// lock retries because of a pre-existing databaseHealth error.
	checkHealth := !w.rollingBack || databaseHealth(ctx, e.PM) == nil
	retry := false
	var stop error
	err := e.retryLockAttempts(ctx, e.now().Add(e.lockWait()), func(left time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if retry {
			list, err := e.PM.Installed(ctx)
			if err != nil || len(diffOf(w.before, list)) != 0 || (checkHealth && databaseHealth(ctx, e.PM) != nil) {
				stop = errLockDrift
				return nil
			}
		}
		retry = false
		writer := context.WithValue(context.WithoutCancel(ctx), lockBudget{}, left)
		err := op(writer)
		var journal *installJournalError
		if errors.As(err, &journal) {
			stop = err
			return nil
		}
		var probe *probeFailure
		if errors.As(err, &probe) {
			retry = w.before != nil
			return err
		}
		if !isLockError(err) {
			return err
		}
		// Exit 200 (DNF/YUM) can mean failure to release a lock, and APT's
		// merged stdout/stderr log can include "Could not get lock" from a
		// maintainer script or DPkg::Post-Invoke hook after changes already
		// happened. Establish that nothing changed before persisting
		// PreparingInstall=true or replaying.
		if w.before == nil || !acquisitionFailure(err) {
			stop = err
			return nil
		}
		list, readErr := e.PM.Installed(writer)
		if readErr != nil || len(diffOf(w.before, list)) != 0 || (checkHealth && databaseHealth(writer, e.PM) != nil) {
			stop = err
			return nil
		}
		// Persist PreparingInstall=true only after proving an unchanged,
		// healthy database before sleeping.
		if w.setPreparing != nil {
			if stop = w.setPreparing(true); stop != nil {
				return nil
			}
		}
		retry = true
		return err
	})
	if stop != nil {
		return stop
	}
	if err != nil && retry {
		return &probeFailure{err}
	}
	return err
}

func acquisitionFailure(err error) bool {
	var ce *cmdError
	if errors.As(err, &ce) {
		return ce.name == "apt-get" && strings.Contains(ce.stderr, "Could not get lock") ||
			(ce.name == "dnf" || ce.name == "yum") && ce.code == 200
	}
	return errors.Is(err, ErrDBLocked) || strings.Contains(err.Error(), "Could not get lock")
}

type lockBudget struct{}

var errLockDrift = detailError("patch.lockDrift")

type healthReader interface{ databaseHealth(context.Context) error }

func databaseHealth(ctx context.Context, pm PackageManager) error {
	if db, ok := pm.(healthReader); ok {
		return db.databaseHealth(ctx)
	}
	return nil
}

func (e *Engine) retryLockAttempts(ctx context.Context, deadline time.Time, op func(time.Duration) error) error {
	last := ErrDBLocked
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		left := deadline.Sub(e.now())
		if left <= 0 {
			return last
		}
		err := op(left)
		if err == nil || !isLockError(err) {
			return err
		}
		left = deadline.Sub(e.now())
		if left <= 0 {
			return err
		}
		last = err
		if err := e.sleep(ctx, min(lockPoll, left)); err != nil {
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
func (e *Engine) checkBefore(ctx context.Context, tx *Tx, report *rebuildReport) ([]string, bool) {
	r := tx.Request
	refuse := func(state, reason string, detail any) ([]string, bool) {
		tx.State, tx.Reason = state, reason
		e.reasonEvent(tx, StateCheckingBefore, reason, detail)
		return nil, false
	}

	locked := func(err error) ([]string, bool) {
		return refuse(StateRefused, lockReason(err), e.lockWait().String())
	}
	deadline := e.now().Add(e.lockWait())
	// Reject an already broken database before refreshing metadata, running
	// local checks or saving packages. Installed omits incomplete dpkg rows.
	err := e.retryLocked(ctx, deadline, func(ctx context.Context) error {
		return databaseHealth(ctx, e.PM)
	})
	if isLockError(err) {
		return locked(err)
	}
	if err != nil {
		return refuse(StateRefused, ReasonPackageManager, err)
	}
	var holds []string
	err = e.retryLocked(ctx, deadline, func(ctx context.Context) error { var err error; holds, err = e.PM.Holds(ctx); return err })
	if isLockError(err) {
		return locked(err)
	}
	if err != nil {
		return refuse(StateRefused, ReasonPackageManager, err)
	}
	var held []string
	for _, t := range r.Targets {
		if e.PM.Name() == "dnf" || e.PM.Name() == "yum" {
			if rpmHeld(t, holds) {
				held = append(held, t.Name+" "+t.Version)
			}
			continue
		}
		for _, h := range holds {
			h = strings.TrimSpace(h)
			if h != "" && samePkg(h, "", t.Name, t.Arch) {
				held = append(held, h)
				break
			}
		}
	}
	if len(held) > 0 {
		return refuse(StateRefused, ReasonHeld, strings.Join(held, ", "))
	}

	if tx.ID != "" {
		if err := e.retryLocked(ctx, deadline, func(ctx context.Context) error { return e.PM.Refresh(ctx, r.Sources) }); err != nil {
			if ctx.Err() != nil {
				return refuse(StateAborted, ReasonInterrupted, "")
			}
			if isLockError(err) {
				return locked(err)
			}
			return refuse(StateRefused, ReasonPackageManager, err)
		}
	}
	var plan []Change
	err = e.retryLocked(ctx, deadline, func(ctx context.Context) error {
		var perr error
		plan, perr = e.PM.Plan(ctx, r.Sources, r.Targets)
		return perr
	})
	if err != nil {
		if ctx.Err() != nil {
			return refuse(StateAborted, ReasonInterrupted, "")
		}
		if isLockError(err) {
			return locked(err)
		}
		return refuse(StateRefused, ReasonNotOffered, err)
	}
	list, err := e.PM.Installed(ctx)
	if err != nil {
		return refuse(StateRefused, ReasonPackageManager, err)
	}
	// APT can omit the native arch on a removal line. Resolve it from
	// the full installed list only when the old version is unambiguous.
	for i, c := range plan {
		if c.Arch != "" || c.From == "" {
			continue
		}
		name, arch := splitArch(c.Name, c.Arch)
		if arch == "" {
			for _, p := range list {
				if p.Name == name && p.Version == c.From {
					if arch != "" && arch != p.Arch {
						return refuse(StateRefused, ReasonInvalidTarget, name)
					}
					arch = p.Arch
				}
			}
		}
		plan[i].Name, plan[i].Arch = name, arch
	}
	var wrong []string
	for _, t := range r.Targets {
		found := false
		for _, c := range plan {
			cn, ca := splitArch(c.Name, c.Arch)
			tn, ta := splitArch(t.Name, t.Arch)
			if c.To == "" || cn != tn || ca != ta {
				continue
			}
			found = true
			if c.To != t.Version {
				wrong = append(wrong, fmt.Sprintf("%s %s → %s", t.Name, t.Version, c.To))
			}
		}
		if found {
			continue
		}
		if len(missingTargets([]Pkg{t}, list)) != 0 {
			wrong = append(wrong, t.Name+" "+t.Version)
		}
	}
	if len(wrong) > 0 {
		return refuse(StateRefused, ReasonNotOffered, strings.Join(wrong, "; "))
	}

	var size uint64
	if len(plan) > 0 {
		sizer, ok := e.PM.(downloadSizer)
		if !ok {
			return refuse(StateRefused, ReasonSpaceUnknown, e.PM.Name())
		}
		downloads := r.Targets
		if _, rpm := e.PM.(*dnf); rpm {
			downloads = oldNeeded(reverseChanges(plan))
		}
		err = e.retryLocked(ctx, deadline, func(ctx context.Context) error {
			var err error
			size, err = sizer.DownloadSize(ctx, r.Sources, downloads)
			return err
		})
		if isLockError(err) {
			return locked(err)
		}
		if err != nil {
			return refuse(StateRefused, ReasonSpaceUnknown, err)
		}
		if size > (^uint64(0)-spaceReserve)/2 {
			return refuse(StateRefused, ReasonSpaceUnknown, strconv.FormatUint(size, 10)+" B")
		}
	}
	free, err := e.free(e.StateDir)
	if err != nil {
		return refuse(StateRefused, ReasonSpaceUnknown, e.StateDir+" ("+err.Error()+")")
	}
	if need := 2*size + spaceReserve; free < need {
		tx.State, tx.Reason = StateRefused, ReasonSpace
		e.message(tx, StateCheckingBefore, "failed", "patch.event.space", strconv.FormatUint(free>>20, 10), strconv.FormatUint(need>>20, 10))
		return nil, false
	}
	// Like downloads, a rebuilt archive needs both a stage and a durable copy.
	report.remaining = (free-spaceReserve)/2 - size

	checks := r.Checks
	if tx.ID == "" {
		checks = slices.DeleteFunc(slices.Clone(checks), func(c Check) bool { return c.Kind == "command" })
		if len(checks) != len(r.Checks) {
			e.message(tx, StateCheckingBefore, "skipped", "patch.commandsSkipped", strconv.Itoa(len(r.Checks)-len(checks)))
		}
	}
	if failed := e.checkOnce(ctx, checks); len(failed) > 0 {
		if ctx.Err() != nil {
			return refuse(StateAborted, ReasonInterrupted, strings.Join(failed, "; "))
		}
		return refuse(StateUnhealthyBefore, ReasonUnhealthy, strings.Join(failed, "; "))
	}
	if ctx.Err() != nil {
		return refuse(StateAborted, ReasonInterrupted, "")
	}
	tx.Plan = plan
	tx.PlannedRestarts = PlannedUnits(plan, r.Checks)
	e.message(tx, StateCheckingBefore, "passed", "patch.event.targets", strconv.Itoa(len(plan)))
	return holds, true
}

// ---------------------------------------------------------------------------
// Plan and Apply.

// PlannedUnits lists the known restarts before post-install detection.
func PlannedUnits(plan []Change, checks []Check) []string {
	var out []string
	for _, c := range checks {
		if c.Local && c.Kind == "unit" && unitPackageChanged(c.Unit, plan) {
			out = appendNew(out, c.Unit)
		}
	}
	return out
}

// PendingRefusal lets the CLI report the same structured refusal as Plan
// before collecting inventory or consulting repository metadata.
func (e *Engine) PendingRefusal() (Tx, bool) {
	var tx Tx
	blocked := e.blocked(&tx)
	return tx, blocked
}

func (e *Engine) blocked(tx *Tx) bool {
	id, err := e.Pending()
	if err != nil {
		tx.State, tx.Reason = StateRefused, ReasonJournal
		e.reasonEvent(tx, StateCheckingBefore, tx.Reason, err)
		return true
	}
	if id != "" {
		tx.State, tx.Reason = StateRefused, ReasonUnfinished
		e.reasonEvent(tx, StateCheckingBefore, tx.Reason, id)
		return true
	}
	return false
}

func (e *Engine) unavailable(ctx context.Context, s Sources, need []Pkg, remaining uint64) ([]Pkg, error) {
	l, ok := e.PM.(Lister)
	if !ok {
		return need, nil
	}
	var names []string
	for _, p := range need {
		n, _ := splitArch(p.Name, p.Arch)
		names = appendNew(names, n)
	}
	var offers []Offer
	err := e.retryLocked(ctx, e.now().Add(e.lockWait()), func(ctx context.Context) error { var err error; offers, err = l.Available(ctx, s, names); return err })
	if err != nil {
		return nil, err
	}
	var missing []Pkg
	for _, p := range need {
		if !slices.ContainsFunc(offers, func(o Offer) bool {
			on, oa := splitArch(o.Name, o.Arch)
			pn, pa := splitArch(p.Name, p.Arch)
			return on == pn && offerArch(oa, pa) && o.Version == p.Version
		}) {
			if local, ok := e.PM.(rollbackEstimator); ok {
				var size uint64
				err := e.retryLocked(ctx, e.now().Add(e.lockWait()), func(ctx context.Context) error {
					var err error
					size, err = local.rollbackSize(ctx, s, p)
					return err
				})
				if isLockError(err) || ctx.Err() != nil {
					return nil, err
				}
				if err == nil {
					if size > remaining {
						return nil, errRebuildSpace
					}
					remaining -= size
					continue
				}
			}
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// Plan uses only cached repository metadata. It never acquires the tx lock.
func (e *Engine) Plan(ctx context.Context, r Request) (Tx, error) {
	tx := Tx{State: StateCheckingBefore, Request: r}
	e.message(&tx, StateCheckingBefore, "started", "patch.state.planned")
	if e.RequireRoot && os.Geteuid() != 0 {
		tx.State, tx.Reason = StateRefused, "patch.notRoot"
		return tx, nil
	}
	if reason, detail := validateRequest(r); reason != "" {
		tx.State, tx.Reason = StateRefused, reason
		e.reasonEvent(&tx, StateCheckingBefore, reason, detail)
		return tx, nil
	}
	if e.blocked(&tx) {
		return tx, nil
	}
	var report rebuildReport
	if _, ok := e.checkBefore(ctx, &tx, &report); !ok {
		return tx, nil
	}
	if need := oldNeeded(tx.Plan); len(need) > 0 {
		missing, ferr := e.unavailable(ctx, r.Sources, need, report.remaining)
		if ferr != nil {
			if errors.Is(ferr, errRebuildSpace) {
				tx.State, tx.Reason = StateRefused, ReasonSpace
				e.reasonEvent(&tx, StateFetching, ReasonSpace, "")
				return tx, nil
			}
			tx.State, tx.Reason = StateRefused, ReasonPackageManager
			if isLockError(ferr) {
				tx.Reason = lockReason(ferr)
			}
			e.reasonEvent(&tx, StateFetching, tx.Reason, ferr)
			return tx, nil
		}
		if len(missing) > 0 {
			detail := pkgsText(missing)
			if !r.AllowNoRollback {
				tx.State, tx.Reason = StateRefused, ReasonNoRollback
				e.message(&tx, StateFetching, "failed", ReasonNoRollback, detail)
				return tx, nil
			}
			tx.Reason = ReasonNoRollback
			e.message(&tx, StateFetching, "skipped", ReasonNoRollback, detail)
		}
	}
	tx.State = StatePlanned
	return tx, nil
}

// Apply runs the whole transaction and returns the final Tx. Refusals and
// rollbacks are reported through Tx.State; the error is for failures of the
// engine itself (for example the journal cannot be written).
func (e *Engine) Apply(ctx context.Context, r Request) (Tx, error) {
	tx := Tx{ID: e.newID(), State: StateCheckingBefore, Request: r, InternalSuffixes: e.hostSuffixes()}
	e.event(&tx, StateCheckingBefore, "started", "")
	if e.RequireRoot && os.Geteuid() != 0 {
		tx.State, tx.Reason = StateRefused, "patch.notRoot"
		return tx, nil
	}
	if reason, detail := validateRequest(r); reason != "" {
		return e.refuseEarly(&tx, reason, detail)
	}
	release, err := e.lock()
	if err != nil {
		reason := ReasonTxRunning
		if !errors.Is(err, ErrBusy) {
			reason = ReasonJournal
		}
		return e.refuseEarly(&tx, reason, err)
	}
	defer release()
	if e.blocked(&tx) {
		return tx, nil
	}
	if err := e.save(&tx); err != nil {
		tx.State, tx.Reason = StateRefused, ReasonJournal
		e.reasonEvent(&tx, StateCheckingBefore, ReasonJournal, err)
		return tx, err
	}
	var report rebuildReport
	holds, ok := e.checkBefore(ctx, &tx, &report)
	if !ok {
		return e.finish(&tx)
	}
	if len(tx.Plan) == 0 {
		tx.Snapshot, err = e.installed(ctx)
		if err != nil {
			return e.stop(&tx, StateAborted, ReasonPackageManager, err)
		}
		if !validSnapshot(tx.Snapshot) {
			return e.stop(&tx, StateAborted, ReasonPackageManager, detailError("patch.badDatabase", e.PM.Name()))
		}
		if missing := missingTargets(r.Targets, tx.Snapshot); len(missing) != 0 {
			return e.stop(&tx, StateAborted, ReasonNotOffered, pkgsText(missing))
		}
		tx.State = StateDone
		e.message(&tx, StateDone, "passed", "patch.nothing")
		return e.finish(&tx)
	}
	return e.change(context.WithValue(ctx, rebuildKeyContext{}, &report), &tx, holds)
}

func (e *Engine) refuseEarly(tx *Tx, reason string, detail any) (Tx, error) {
	tx.State, tx.Reason = StateRefused, reason
	e.reasonEvent(tx, StateCheckingBefore, reason, detail)
	return *tx, e.save(tx)
}

// finish writes the final journal and applies retention.
func (e *Engine) finish(tx *Tx) (Tx, error) {
	if err := e.save(tx); err != nil {
		if tx.State == StateRolledBack {
			err = e.rollbackWriteFailed(tx, err)
		}
		return *tx, err
	}
	e.retention()
	return *tx, nil
}

// stop ends a tx before any package changed.
func (e *Engine) stop(tx *Tx, state, reason string, detail any) (Tx, error) {
	e.reasonEvent(tx, tx.State, reason, detail)
	tx.State, tx.Reason = state, reason
	_ = os.RemoveAll(e.oldDir(tx.ID))
	tx.OldFiles = nil
	tx.RebuiltFiles = nil
	return e.finish(tx)
}

// change runs steps 2 to 8.
func (e *Engine) change(ctx context.Context, tx *Tx, holds []string) (Tx, error) {
	r := tx.Request

	// Step 2: snapshot and the pre_patch hook.
	if err := e.step(tx, StateSnapshot); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, err)
	}
	snap, err := e.installed(ctx)
	if err != nil {
		return e.stop(tx, StateAborted, ReasonPackageManager, err)
	}
	if !validSnapshot(snap) {
		return e.stop(tx, StateAborted, ReasonPackageManager, detailError("patch.badDatabase", e.PM.Name()))
	}
	tx.Snapshot = snap
	tx.Holds = holds
	heldText := "-"
	if len(holds) > 0 {
		heldText = strings.Join(holds, ", ")
	}
	e.message(tx, StateSnapshot, "passed", "patch.event.snapshot", strconv.Itoa(len(snap)), heldText)
	if len(e.Hooks.PrePatch) > 0 {
		if err := e.save(tx); err != nil {
			return e.stop(tx, StateAborted, ReasonJournal, err)
		}
		if err := e.runHook(ctx, e.Hooks.PrePatch); err != nil {
			return e.stop(tx, StateAborted, ReasonPrePatch, err)
		}
		e.event(tx, StepHook, "passed", "pre_patch")
	}
	if ctx.Err() != nil {
		return e.stop(tx, StateAborted, ReasonInterrupted, tx.State)
	}

	// Step 3: save the previous versions.
	if err := e.step(tx, StateFetching); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, err)
	}
	var knownMissing []Pkg
	if need := oldNeeded(tx.Plan); len(need) > 0 {
		files, missing, err := e.fetch(ctx, tx, need)
		tx.OldFiles = files
		if err != nil {
			if ctx.Err() != nil {
				return e.stop(tx, StateAborted, ReasonInterrupted, tx.State)
			}
			if errors.Is(err, errRebuildSpace) {
				return e.stop(tx, StateRefused, ReasonSpace, "")
			}
			return e.stop(tx, StateRefused, ReasonPackageManager, err)
		}
		if len(missing) > 0 {
			detail := pkgsText(missing)
			if !r.AllowNoRollback {
				return e.stop(tx, StateRefused, ReasonNoRollback, detail)
			}
			e.message(tx, StateFetching, "skipped", ReasonNoRollback, detail)
			knownMissing = missing
		}
	}
	if ctx.Err() != nil {
		return e.stop(tx, StateAborted, ReasonInterrupted, tx.State)
	}
	e.message(tx, StateFetching, "passed", "patch.event.files", strconv.Itoa(len(tx.OldFiles)))

	// Step 4: install. The built-in backends signal the boundary between
	// preparation and a possible writer. A crash during repository checks
	// must not turn someone else's changes into our rollback scope.
	tx.InstallBackend = e.PM.Name()
	switch e.PM.(type) {
	case *apt, *dnf:
		tx.PreparingInstall = true
	}
	if err := e.step(tx, StateInstalling); err != nil {
		return e.stop(tx, StateAborted, ReasonJournal, err)
	}
	started := false
	installErr := e.retryWrite(e.writerContext(ctx, tx, tx.Snapshot), func(ctx context.Context) error {
		started = true
		return e.PM.Install(ctx, r.Sources, r.Targets)
	})
	// A lock probe can fail without starting any package writer. Another
	// process's changes must never become this transaction's rollback scope.
	var probe *probeFailure
	var launch *launchFailure
	var pending *writerPending
	var journal *installJournalError
	if errors.As(installErr, &journal) {
		return e.stop(tx, StateAborted, ReasonJournal, installErr)
	}
	if errors.As(installErr, &pending) {
		e.errorEvent(tx, tx.State, ReasonPackageManager, installErr)
		return *tx, errors.Join(installErr, e.save(tx))
	}
	if errors.As(installErr, &launch) {
		return e.stop(tx, StateRefused, ReasonLaunchFailed, installErr)
	}
	if !started || errors.As(installErr, &probe) || errors.Is(installErr, errLockDrift) {
		if ctx.Err() != nil {
			return e.stop(tx, StateAborted, ReasonInterrupted, tx.State)
		}
		if isLockError(installErr) {
			return e.stop(tx, StateRefused, ReasonDBLocked, installErr)
		}
		return e.stop(tx, StateRefused, ReasonPackageManager, installErr)
	}
	interrupted := ctx.Err() != nil
	bg := context.WithoutCancel(ctx) // a rollback must never be cut short

	// Step 5: the real change.
	after, listErr := e.installed(bg)
	if listErr != nil {
		tx.ScopeUnknown = true
		tx.Diff = slices.Clone(tx.Plan) // Emergency fallback. Full verification is required.
	} else {
		tx.Diff = diffOf(tx.Snapshot, after)
		if healthErr := databaseHealth(bg, e.PM); healthErr != nil {
			listErr = healthErr
		} else if len(tx.Diff) == 0 && isLockError(installErr) && acquisitionFailure(installErr) {
			return e.stop(tx, StateRefused, ReasonDBLocked, installErr)
		}
	}
	tx.RebootRequired = slices.ContainsFunc(tx.Diff, func(c Change) bool { return kernelName(c.Name) })
	missing := missingTargets(r.Targets, after)
	unrestorable := e.fetchUnplanned(bg, tx, knownMissing)
	var reason string
	var detail any = ""
	switch {
	case interrupted:
		reason, detail = ReasonInterrupted, ""
	case installErr != nil:
		reason, detail = ReasonInstallFailed, installErr
	case listErr != nil:
		reason, detail = ReasonInstallFailed, listErr
	case len(missing) > 0:
		reason, detail = ReasonInstallFailed, pkgsText(missing)
	case len(unrestorable) > 0:
		reason, detail = ReasonUnrestorable, changesText(unrestorable)
	}
	if reason != "" {
		e.reasonEvent(tx, StateInstalling, reason, detail)
		return e.fail(ctx, tx, reason)
	}
	e.event(tx, StateInstalling, "passed", changesText(tx.Diff))

	// Step 6: restart.
	if err := e.step(tx, StateRestarting); err != nil {
		return e.journalFailure(bg, tx, err)
	}
	units, note := e.unitsFor(ctx, tx.Diff, r.Checks)
	units = e.excludeRebootOnly(tx, units)
	if err := e.save(tx); err != nil {
		return e.journalFailure(bg, tx, err)
	}
	if note != "" {
		e.message(tx, StateRestarting, "skipped", "patch.event.detect")
	}
	var restartErrs []string
	for _, u := range units {
		if ctx.Err() != nil {
			break
		}
		if err := e.Svc.Restart(ctx, u); err != nil {
			restartErrs = append(restartErrs, u)
		}
		tx.Restarted = append(tx.Restarted, u)
	}
	if reboot, err := e.Svc.RebootRequired(bg); err == nil {
		tx.RebootRequired = tx.RebootRequired || reboot
	} else {
		e.message(tx, StateRestarting, "skipped", "patch.event.rebootUnknown")
	}
	if ctx.Err() != nil {
		e.message(tx, StateRestarting, "failed", ReasonInterrupted)
		return e.fail(ctx, tx, ReasonInterrupted)
	}
	if len(restartErrs) > 0 {
		e.message(tx, StateRestarting, "failed", ReasonRestartFailed, strings.Join(restartErrs, ", "))
		return e.fail(ctx, tx, ReasonRestartFailed)
	}
	e.event(tx, StateRestarting, "passed", strings.Join(units, ", "))
	if e.sleep(ctx, e.grace()) != nil {
		e.message(tx, StateRestarting, "failed", ReasonInterrupted)
		return e.fail(ctx, tx, ReasonInterrupted)
	}

	// Step 7: health checks over the soak.
	if err := e.step(tx, StateChecking); err != nil {
		return e.journalFailure(bg, tx, err)
	}
	failDetail, intr := e.soak(ctx, r.Checks, soakOf(r))
	if intr {
		e.message(tx, StateChecking, "failed", ReasonInterrupted)
		return e.fail(ctx, tx, ReasonInterrupted)
	}
	if failDetail != "" {
		key := "patch.event.streak"
		if strings.HasPrefix(failDetail, "error_rate ") {
			key = "patch.event.rate"
			failDetail = strings.TrimPrefix(failDetail, "error_rate ")
		}
		e.message(tx, StateChecking, "failed", key, failDetail)
		return e.fail(ctx, tx, ReasonCheckFailed)
	}
	e.message(tx, StateChecking, "passed", "patch.event.soak", strconv.Itoa(len(r.Checks)), soakOf(r).String())

	// Step 8: done; the previous package files stay for a manual rollback.
	tx.State = StateDone
	doneDetail := ""
	if tx.RebootRequired {
		doneDetail = "patch.reboot"
	}
	e.message(tx, StateDone, "passed", doneDetail)
	if err := e.save(tx); err != nil {
		return e.journalFailure(bg, tx, err)
	}
	e.retention()
	return *tx, nil
}

// Fetch and Restore have no Sources argument in the fixed interface.
// Bind the journal's policy to each call, including after a process restart.
type policyKey struct{}
type suffixKey struct{}

// This policy comes only from local configuration, never from Request.
func (e *Engine) hostSuffixes() []string {
	switch m := e.PM.(type) {
	case *apt:
		return slices.Clone(m.suffixes)
	case *dnf:
		return slices.Clone(m.suffixes)
	}
	return nil
}
func (tx *Tx) policyContext(ctx context.Context) context.Context {
	return context.WithValue(withPolicy(ctx, tx.Request.Sources), suffixKey{}, tx.InternalSuffixes)
}
func policySuffixes(ctx context.Context, fallback []string) []string {
	if v, ok := ctx.Value(suffixKey{}).([]string); ok {
		return v
	}
	return fallback
}

func withPolicy(ctx context.Context, s Sources) context.Context {
	return context.WithValue(ctx, policyKey{}, s)
}
func policy(ctx context.Context) Sources { s, _ := ctx.Value(policyKey{}).(Sources); return s }
func (e *Engine) fetch(ctx context.Context, tx *Tx, need []Pkg) (files []string, missing []Pkg, err error) {
	report, ok := ctx.Value(rebuildKeyContext{}).(*rebuildReport)
	if !ok {
		report = &rebuildReport{remaining: ^uint64(0)}
		ctx = context.WithValue(ctx, rebuildKeyContext{}, report)
	}
	start := len(report.files)
	var saved []string
	var digestErr error
	err = e.retryLocked(ctx, e.now().Add(e.lockWait()), func(ctx context.Context) error {
		var ferr error
		files, missing, ferr = e.PM.Fetch(tx.policyContext(ctx), e.oldDir(tx.ID), need)
		if len(files) > 0 {
			if tx.Digests == nil {
				tx.Digests = map[string]string{}
			}
			for _, f := range files {
				sum, derr := digest(f)
				if derr != nil {
					digestErr = derr
					return derr
				}
				if old, ok := tx.Digests[f]; ok && old != sum {
					digestErr = detailError("patch.archiveChanged", filepath.Base(f))
					return digestErr
				}
				tx.Digests[f] = sum
				saved = appendNew(saved, f)
			}
		}
		return ferr
	})
	if digestErr != nil {
		return nil, need, digestErr
	}
	if len(report.files) > start && err == nil {
		tx.RebuiltFiles = appendNew(tx.RebuiltFiles, report.files[start:]...)
		e.message(tx, StateFetching, "passed", "patch.event.rebuilt", pkgsText(report.packages[start:]))
	}
	files = saved
	return
}
func missingTargets(targets, after []Pkg) []Pkg {
	var missing []Pkg
	for _, t := range targets {
		if !slices.ContainsFunc(after, func(p Pkg) bool {
			n, a := splitArch(t.Name, t.Arch)
			pn, pa := splitArch(p.Name, p.Arch)
			return n == pn && a != "" && a == pa && t.Version == p.Version
		}) {
			missing = append(missing, t)
		}
	}
	return missing
}

// fetchUnplanned saves previous versions of diff entries that have none yet
// (the package manager changed more than planned). It returns the changes
// outside the plan whose previous version could not be saved.
func (e *Engine) fetchUnplanned(ctx context.Context, tx *Tx, knownMissing []Pkg) []Change {
	var need []Pkg
	var needC []Change
	var out []Change
	for _, c := range tx.Diff {
		if c.From == "" || e.oldFile(ctx, tx, c) != "" {
			continue
		}
		// Never let Fetch re-adopt an archive which failed its pinned
		// digest or metadata check, even if its filename still matches.
		if f := oldFileFor(tx.OldFiles, c.Name, c.Arch, c.From); f != "" && (tx.Digests[f] != "" || len(tx.Digests) > 0) && fileExists(f) {
			out = append(out, c)
			continue
		}
		known := false
		for _, k := range knownMissing {
			if k.Version == c.From && samePkg(k.Name, k.Arch, c.Name, c.Arch) {
				known = true
			}
		}
		if known && inPlan(c, tx.Plan) {
			continue
		}
		need = append(need, Pkg{Name: c.Name, Arch: c.Arch, Version: c.From})
		needC = append(needC, c)
	}
	if len(need) == 0 {
		return out
	}
	files, _, err := e.fetch(ctx, tx, need)
	tx.OldFiles = appendNew(tx.OldFiles, files...)
	if err != nil {
		e.reasonEvent(tx, tx.State, ReasonPackageManager, err)
	}
	for _, c := range needC {
		if e.oldFile(ctx, tx, c) == "" && (!tx.Request.AllowNoRollback || !inPlan(c, tx.Plan)) {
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

func (e *Engine) excludeRebootOnly(tx *Tx, units []string) []string {
	if svc, ok := e.Svc.(*systemd); ok {
		tx.RebootOnly = appendNew(tx.RebootOnly, svc.excluded()...)
		if len(tx.RebootOnly) > 0 {
			tx.RebootRequired = true
		}
	}
	return slices.DeleteFunc(units, func(u string) bool {
		return ownUnit(u) || slices.Contains(tx.RebootOnly, u) || slices.Contains(tx.RebootOnly, u+".service")
	})
}

// ownUnit: after an upgrade the agent and the manager continue as the new
// version in the same process, so needs-restarting lists them although they
// use no old file. Restarting the agent would end the running transaction.
func ownUnit(u string) bool {
	u = strings.TrimSuffix(u, ".service")
	return u == "scve-agent" || u == "scve-server"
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
func (e *Engine) journalFailure(ctx context.Context, tx *Tx, cause error) (Tx, error) {
	e.reasonEvent(tx, tx.State, ReasonJournal, cause)
	rb, err := e.fail(ctx, tx, ReasonJournal)
	return rb, errors.Join(cause, err)
}

func (e *Engine) fail(ctx context.Context, tx *Tx, reason string) (Tx, error) {
	tx.Reason = reason
	if tx.Request.Stateful {
		tx.State = StateFailedNeedsHuman
		e.message(tx, StateFailedNeedsHuman, "failed", "patch.state.failed-needs-human")
		return e.finish(tx)
	}
	if err := e.rollback(context.WithoutCancel(ctx), tx, "patch.event.auto"); err != nil {
		return *tx, err
	}
	return e.finish(tx)
}

// rollback restores every package of the diff to its snapshot state in one
// Restore call, verifies the result and, after a successful rollback,
// restarts the same units and runs the checks once more. It is idempotent:
// packages already back at the snapshot are left alone.
func (e *Engine) rollback(ctx context.Context, tx *Tx, why string) error {
	tx.State = StateRollingBack
	e.message(tx, StateRollingBack, "started", why)
	writeErr := e.save(tx)
	// Manual undo has no earlier non-terminal journal. Its scope must be
	// durable before touching the host. Automatic undo is emergency recovery.
	if writeErr != nil && tx.ManualRollback {
		tx.Reason = ReasonJournal
		e.reasonEvent(tx, StateRollingBack, ReasonJournal, writeErr)
		return writeErr
	}
	snap := stateOf(tx.Snapshot)
	list, readErr := e.installed(ctx)
	if readErr != nil {
		tx.RestoreReadFailed = tx.BeforeRestore != nil
		tx.State, tx.Reason = StateRollbackFailed, ReasonRollbackFailed
		e.errorEvent(tx, StateRollingBack, "patch.event.verify", readErr)
		return errors.Join(writeErr, e.save(tx))
	}
	cur := stateOf(list)
	if tx.BeforeRestore == nil {
		// On resumption retain the original baseline, including packages
		// introduced by later transactions before a manual rollback.
		tx.BeforeRestore = append([]Pkg{}, list...)
		if tx.ScopeUnknown && !tx.ManualRollback {
			tx.Diff = diffOf(tx.Snapshot, list)
			tx.ScopeUnknown = false
			e.fetchUnplanned(ctx, tx, nil)
		}
		if err := e.save(tx); err != nil {
			writeErr = errors.Join(writeErr, err)
			if tx.ManualRollback {
				return e.rollbackWriteFailed(tx, writeErr)
			}
			// The install may already have changed packages. Even if both
			// records fail, attempt emergency restore with the in-memory
			// baseline. Keep the error so verification cannot report success.
			// Recover always checks the rollback unit, even for older states.
			writeErr = errors.Join(writeErr, e.saveEmergency(tx))
		}
	}
	var files []string
	var remove []Pkg
	var missing []Change
	noRemove := false
	for _, c := range tx.Diff {
		// A new APT package outside the plan could belong to a concurrent
		// job. Keep it in the actual diff and report the mismatch, but
		// require an explicit manual decision before removing it.
		if !tx.ManualRollback && tx.InstallBackend == "apt" && c.From == "" && !inPlan(c, tx.Plan) && cur.has(c.Name, c.Arch, c.To) {
			noRemove = true
			continue
		}
		if restored(c, snap, cur) {
			continue
		}
		if c.To != "" && cur.has(c.Name, c.Arch, c.To) && e.protectedKernel(ctx, Pkg{c.Name, c.Arch, c.To}) {
			continue
		}
		if c.From != "" && !cur.has(c.Name, c.Arch, c.From) {
			f := e.oldFile(ctx, tx, c)
			switch {
			case f == "" || !fileExists(f):
				missing = append(missing, c)
			case !slices.Contains(files, f):
				files = append(files, f)
			}
		}
		if c.From == "" && c.To != "" && !snap.has(c.Name, c.Arch, c.To) && cur.has(c.Name, c.Arch, c.To) {
			if p := (Pkg{Name: c.Name, Arch: c.Arch, Version: c.To}); !slices.Contains(remove, p) {
				remove = append(remove, p)
			}
		}
	}
	if len(missing) > 0 {
		e.message(tx, StateRollingBack, "failed", ReasonNoRollback, changesText(missing))
	}

	if noRemove {
		// A planned dependency removal can also remove the unknown app.
		remove = nil
		ctx = context.WithValue(ctx, forbidRemoval{}, true)
	}
	if len(files)+len(remove) > 0 {
		pinned := make(map[string]string, len(files))
		for _, f := range files {
			if want := tx.Digests[f]; want != "" {
				pinned[f] = want
			} else if len(tx.Digests) == 0 {
				if sum, err := digest(f); err == nil {
					pinned[f] = sum
				}
			}
		}
		err := e.retryWrite(e.writerContext(ctx, tx, list), func(ctx context.Context) error {
			// A lock retry can be minutes later. Never reuse an old
			// pathname as evidence that its contents are unchanged.
			for _, f := range files {
				want := pinned[f]
				if want == "" {
					return detailError("patch.archiveChanged", filepath.Base(f))
				}
				if got, err := digest(f); err != nil || got != want {
					return detailError("patch.archiveChanged", filepath.Base(f))
				}
			}
			return e.PM.Restore(tx.policyContext(ctx), files, remove)
		})
		if err != nil {
			e.errorEvent(tx, StateRollingBack, "patch.event.restore", err)
			var pending *writerPending
			if errors.As(err, &pending) {
				return errors.Join(writeErr, err, e.save(tx))
			}
		}
	}

	// Verify: the installed list decides, not the exit status.
	var mism []Change
	list, verifyErr := e.installed(ctx)
	tx.RestoreReadFailed = verifyErr != nil
	if verifyErr != nil {
		mism = slices.Clone(tx.Diff)
	} else if tx.ScopeUnknown {
		mism = diffOf(tx.Snapshot, list)
		tx.Diff = mergeDiff(tx.Diff, mism)
	} else {
		scope := map[string]bool{}
		for _, c := range tx.Diff {
			scope[pkgKey(c.Name, c.Arch)] = true
		}
		for _, extra := range diffOf(tx.BeforeRestore, list) {
			if !scope[pkgKey(extra.Name, extra.Arch)] {
				mism = append(mism, extra)
			}
		}
		now := stateOf(list)
		for _, c := range tx.Diff {
			if !restored(c, snap, now) {
				m := Change{c.Name, c.Arch, snap.describe(c.Name, c.Arch), now.describe(c.Name, c.Arch)}
				if !slices.Contains(mism, m) {
					mism = append(mism, m)
				}
			}
		}
	}
	// A database error blocks success, but it is not proof that all
	// restored versions differ. Keep the actual out-of-scope changes too.
	if verifyErr == nil {
		verifyErr = databaseHealth(ctx, e.PM)
	}
	if verifyErr != nil {
		e.errorEvent(tx, StateRollingBack, "patch.event.verify", verifyErr)
	}
	tx.Mismatches = mism
	if verifyErr != nil || len(mism) > 0 || writeErr != nil {
		tx.State, tx.Reason = StateRollbackFailed, ReasonRollbackFailed
		if writeErr != nil {
			tx.Reason = ReasonJournal
		}
		e.reasonEvent(tx, StateRollingBack, ReasonRollbackFailed, changesText(mism))
		if err := errors.Join(writeErr, e.save(tx)); err != nil {
			return e.rollbackWriteFailed(tx, err)
		}
		return nil
	}
	e.message(tx, StateRollingBack, "passed", "patch.event.undone", strconv.Itoa(len(tx.Diff)))
	return e.resumeAfterRollback(ctx, tx, StateRestartAfter)
}

// Persist each phase before side effects. A crash can replay the current
// phase, but cannot skip it or repeat an already verified package restore.
func (e *Engine) resumeAfterRollback(ctx context.Context, tx *Tx, phase string) error {
	for _, state := range []string{StateRestartAfter, StateCheckAfter, StateHookAfter} {
		if phase != "" && phase != state {
			continue
		}
		phase = ""
		if err := e.step(tx, state); err != nil {
			return e.rollbackWriteFailed(tx, err)
		}
		switch state {
		case StateRestartAfter:
			tx.RestartFailures = e.afterRollbackRestart(ctx, tx)
		case StateCheckAfter:
			e.afterRollbackChecks(ctx, tx)
		case StateHookAfter:
			e.postRollbackHook(ctx, tx)
		}
	}
	tx.State = StateRolledBack
	e.event(tx, tx.State, "passed", "")
	return nil
}

func (e *Engine) rollbackWriteFailed(tx *Tx, err error) error {
	tx.State, tx.Reason = StateRollbackFailed, ReasonJournal
	e.reasonEvent(tx, StateRollingBack, ReasonJournal, err)
	return errors.Join(err, e.save(tx))
}

func kernelName(n string) bool {
	n, _ = splitArch(n, "")
	return n == "kernel" || n == "kernel-core" || strings.HasPrefix(n, "kernel-modules") || strings.HasPrefix(n, "linux-image-") || strings.HasPrefix(n, "linux-modules-")
}

func (e *Engine) protectedKernel(ctx context.Context, p Pkg) bool {
	if !kernelName(p.Name) {
		return false
	}
	if e.RunningKernel == nil {
		// Backends constructed outside HostEngine still protect the live kernel.
		var runner Runner
		switch pm := e.PM.(type) {
		case *apt:
			runner = pm.run
		case *dnf:
			runner = pm.run
		default:
			return e.RequireRoot
		}
		out, err := run(ctx, runner, nil, "", "uname", "-r")
		return kernelMatches(p, string(out), err)
	}
	release, err := e.RunningKernel(ctx)
	return kernelMatches(p, release, err)
}
func kernelMatches(p Pkg, release string, err error) bool {
	release = strings.TrimSpace(release)
	if err != nil || release == "" {
		return true
	}
	v := stripEpoch(p.Version)
	return strings.HasSuffix(p.Name, "-"+release) || release == v || strings.HasPrefix(release, v+".") || strings.HasPrefix(release, v+"-")
}

// Load trusted command and remote checks from the host, never from the journal.
func (e *Engine) reloadChecks(tx *Tx) error {
	path := e.ConfigPath
	if path == "" {
		path = LocalConfigPath
	}
	cfg, err := LoadLocalConfig(path)
	if err != nil {
		return err
	}
	checks := slices.Clone(cfg.Checks)
	for _, c := range tx.Request.Checks {
		if runnableLater(c) && !slices.ContainsFunc(checks, func(other Check) bool {
			return other.Kind == c.Kind && other.Unit == c.Unit && other.Addr == c.Addr && other.URL == c.URL && other.Insecure == c.Insecure
		}) {
			checks = append(checks, c)
		}
	}
	tx.Request.Checks = checks
	return nil
}

// applyDiff reconstructs the versions left by a transaction.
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

func (e *Engine) afterRollbackRestart(ctx context.Context, tx *Tx) []string {
	units := slices.Clone(tx.Restarted)
	if len(units) == 0 && len(tx.Diff) > 0 {
		units, _ = e.unitsFor(ctx, reverseChanges(tx.Diff), tx.Request.Checks)
	}
	units = e.excludeRebootOnly(tx, units)
	var failed []string
	for _, u := range units {
		if err := e.Svc.Restart(ctx, u); err != nil {
			failed = append(failed, u)
		}
	}
	if len(units) > 0 {
		_ = e.sleep(ctx, e.grace())
	}
	return failed
}

func (e *Engine) afterRollbackChecks(ctx context.Context, tx *Tx) {
	failed := slices.Clone(tx.RestartFailures)
	var checks []Check
	for _, c := range tx.Request.Checks {
		if c.Kind != "error_rate" && runnableLater(c) {
			checks = append(checks, c)
		}
	}
	failed = append(failed, e.checkOnce(ctx, checks)...)
	switch {
	case len(failed) > 0:
		e.message(tx, StepAfterRollback, "failed", "patch.event.check", strings.Join(failed, ", "))
	case len(checks) == 0:
		e.message(tx, StepAfterRollback, "skipped", "patch.event.none")
	default:
		e.message(tx, StepAfterRollback, "passed", "patch.event.checked", strconv.Itoa(len(checks)))
	}
}

func (e *Engine) postRollbackHook(ctx context.Context, tx *Tx) {
	if len(e.Hooks.PostRollback) == 0 {
		return
	}
	if err := e.runHook(ctx, e.Hooks.PostRollback); err != nil {
		e.message(tx, StepHook, "failed", "patch.event.hookFailed", "post_rollback")
	} else {
		e.event(tx, StepHook, "passed", "post_rollback")
	}
}

// Rollback puts back the previous versions of a finished tx (scve rollback).
// It is refused, naming the package and both versions, when a package of the
// diff is no longer at the version the tx left.
func (e *Engine) Rollback(ctx context.Context, id string) (Tx, error) {
	if e.RequireRoot && os.Geteuid() != 0 {
		return Tx{ID: id, State: StateRefused, Reason: "patch.notRoot"}, ErrRefused
	}
	if _, err := e.load(id); err != nil {
		return Tx{}, err
	}
	release, err := e.lock()
	if err != nil {
		return Tx{ID: id}, err
	}
	defer release()
	if pending, err := e.Pending(); err != nil {
		return Tx{}, err
	} else if pending != "" {
		tx := Tx{ID: pending, State: StateRefused, Reason: ReasonUnfinished}
		e.reasonEvent(&tx, StateRollingBack, ReasonUnfinished, pending)
		return tx, ErrRefused
	}
	tx, err := e.load(id) // read again under the lock
	if err != nil {
		return Tx{}, err
	}
	refuse := func(reason, detail string) (Tx, error) {
		out := tx
		out.Events = slices.Clone(tx.Events)
		out.State, out.Reason = StateRefused, reason
		e.reasonEvent(&out, StateRollingBack, reason, detail)
		return out, fmt.Errorf("%w: %s", ErrRefused, detail)
	}
	switch tx.State {
	case StateDone, StateFailedNeedsHuman, StateRollbackFailed:
	default:
		return refuse(ReasonNotRollbackable, tx.ID+" ("+tx.State+")")
	}
	// An operator can retry from a clean environment. Do not replace the
	// finished journal with a rollback that cannot pass repository checks.
	if _, ok := e.PM.(*dnf); ok {
		if err := checkDNFVariables(); err != nil {
			tx.State, tx.Reason = StateRefused, ReasonPackageManager
			e.errorEvent(&tx, StateRollingBack, tx.Reason, err)
			return tx, err
		}
	}
	list, err := e.PM.Installed(ctx)
	if err != nil {
		return tx, err
	}
	if tx.ScopeUnknown {
		return refuse(ReasonRollbackFailed, tx.ID)
	}
	if err := e.reloadChecks(&tx); err != nil {
		return Tx{}, err
	}
	cur, snap := stateOf(list), stateOf(tx.Snapshot)
	left := stateOf(applyDiff(tx.Snapshot, tx.Diff))
	var changed []string
	for _, c := range tx.Diff {
		if restored(c, left, cur) || (tx.State == StateRollbackFailed && restored(c, snap, cur)) {
			continue
		}
		name := c.Name
		if c.Arch != "" {
			name += ":" + c.Arch
		}
		changed = append(changed, fmt.Sprintf("%s %s → %s", name, describeVersion(left.describe(c.Name, c.Arch)), describeVersion(cur.describe(c.Name, c.Arch))))
	}
	if len(changed) > 0 {
		return refuse(ReasonChangedSince, strings.Join(changed, "; "))
	}
	if tx.State != StateRollbackFailed {
		var gone []string
		for _, c := range tx.Diff {
			if c.From == "" {
				continue
			}
			if f := e.oldFile(ctx, &tx, c); f == "" || !fileExists(f) {
				gone = append(gone, c.Name+" "+c.From)
			}
		}
		if len(gone) > 0 {
			return refuse(ReasonOldFilesGone, strings.Join(gone, ", "))
		}
	}
	// A new attempt has its own baseline. Recover bypasses this entry point
	// and keeps the durable list from the interrupted attempt.
	if tx.State == StateRollbackFailed {
		// A fresh baseline may include later changes, but cannot erase
		// unresolved damage caused by the last restore. Compare complete
		// version sets for affected keys, even for multi-version packages.
		if tx.BeforeRestore != nil {
			prior := stateOf(tx.BeforeRestore)
			for _, c := range diffOf(tx.BeforeRestore, list) {
				sameKey := func(x Change) bool { return x.Name == c.Name && x.Arch == c.Arch }
				if !slices.ContainsFunc(tx.Diff, sameKey) && (tx.RestoreReadFailed || slices.ContainsFunc(tx.Mismatches, sameKey)) {
					return refuse(ReasonChangedSince, fmt.Sprintf("%s:%s %s -> %s", c.Name, c.Arch,
						describeVersion(prior.describe(c.Name, c.Arch)), describeVersion(cur.describe(c.Name, c.Arch))))
				}
			}
		}
		tx.BeforeRestore, tx.Mismatches, tx.Reason, tx.RestoreReadFailed = nil, nil, "", false
	}
	tx.ManualRollback = true
	if err := e.rollback(context.WithoutCancel(ctx), &tx, "patch.event.manual"); err != nil {
		return tx, err
	}
	return e.finish(&tx)
}

// Recover finishes what a crash or power loss interrupted (see the journal
// table in the spec). It returns the transactions it handled. When another
// tx holds the lock it does nothing and returns ErrBusy.
func (e *Engine) Recover(ctx context.Context) ([]Tx, error) {
	if e.RequireRoot {
		// An inventory-only agent has no patch state and needs no privileges.
		if _, err := os.Stat(e.txRoot()); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if os.Geteuid() != 0 || e.PM == nil {
			return nil, os.ErrPermission
		}
	}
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
			e.message(&tx, tx.State, "failed", ReasonCrash)
			tx.State, tx.Reason = StateAborted, ReasonCrash
			_ = os.RemoveAll(e.oldDir(tx.ID))
			tx.OldFiles = nil
			tx.RebuiltFiles = nil
		case StateRestartAfter, StateCheckAfter, StateHookAfter:
			if err := e.reloadChecks(&tx); err != nil {
				return out, err
			}
			if err := e.resumeAfterRollback(bg, &tx, tx.State); err != nil {
				return append(out, tx), err
			}
		case StateInstalling, StateRestarting, StateChecking, StateRollingBack:
			if err := e.waitRecoveryWriters(ctx, &tx); errors.Is(err, errMissingBaseline) {
				tx.State, tx.Reason, tx.ScopeUnknown = StateRollbackFailed, ReasonJournal, true
				e.errorEvent(&tx, StateRollingBack, ReasonJournal, err)
				break
			} else if err != nil {
				return out, err
			}
			if tx.State == StateInstalling && tx.PreparingInstall {
				e.message(&tx, tx.State, "failed", ReasonCrash)
				tx.State, tx.Reason = StateAborted, ReasonCrash
				break
			}
			if err := e.reloadChecks(&tx); err != nil {
				return out, err
			}
			if !tx.ManualRollback && tx.BeforeRestore == nil && (tx.State == StateInstalling || tx.ScopeUnknown || len(tx.Diff) == 0) {
				if now, err := e.installed(bg); err == nil {
					tx.Diff = mergeDiff(tx.Diff, diffOf(tx.Snapshot, now))
					tx.ScopeUnknown = false
				} else {
					tx.ScopeUnknown = true
					if len(tx.Diff) == 0 {
						tx.Diff = slices.Clone(tx.Plan)
					}
				}
			}
			if tx.Reason == "" {
				// The manager shows the first failed event as the cause.
				e.message(&tx, tx.State, "failed", ReasonCrash)
				tx.Reason = ReasonCrash
			}
			if tx.State != StateRollingBack && tx.Request.Stateful {
				tx.State = StateFailedNeedsHuman
				e.message(&tx, StateFailedNeedsHuman, "failed", "patch.state.failed-needs-human")
				break
			}
			// A different shell may be resuming an interrupted operation.
			// Keep the journal resumable if repository validation would
			// reject the environment before any restore command could run.
			src := tx.Request.Sources
			if _, ok := e.PM.(*dnf); ok && (src.InternalOnly || len(src.Repos) != 0) {
				if err := checkDNFVariables(); err != nil {
					return out, err
				}
			}
			e.fetchUnplanned(bg, &tx, nil)
			if err := e.rollback(bg, &tx, "patch.event.recovery"); err != nil {
				return append(out, tx), err
			}
		default:
			continue
		}
		if err := e.save(&tx); err != nil {
			if tx.State == StateRolledBack {
				err = e.rollbackWriteFailed(&tx, err)
			}
			return append(out, tx), err
		}
		out = append(out, tx)
	}
	e.retention()
	return out, nil
}
