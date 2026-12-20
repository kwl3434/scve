package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

func (j *Jobs) reportDir() string {
	return filepath.Join(filepath.Dir(j.SeenFile), "job-reports")
}

// M3a probes after installation, never after rollback. A no-op skips
// the probe and a failed probe leaves the bool at its zero value.
// A kernel change still establishes a positive result.
func (r Report) measuredReboot(required bool) *bool {
	if r.State != patch.StateDone {
		return nil
	}
	if !required {
		for _, e := range r.Events {
			if e.DetailKey == "patch.nothing" || e.DetailKey == "patch.event.rebootUnknown" {
				return nil
			}
		}
	}
	return &required
}

func (j *Jobs) hasReport(id string) bool {
	_, pending := j.pending[id]
	return pending || j.deferred[id]
}

func (j *Jobs) deferReport(id string) {
	delete(j.pending, id)
	if j.deferred == nil {
		j.deferred = make(map[string]bool)
	}
	j.deferred[id] = true
}

// Save the complete final report before sending any part of it. A restart
// can repeat acknowledged batches because event insertion is idempotent.
func (j *Jobs) send(ctx context.Context, id string, r Report) error {
	if j.pending == nil {
		j.pending = make(map[string]Report)
	}
	j.pending[id] = r
	if r.State != "" {
		b, err := json.Marshal(r)
		if err == nil {
			err = writeJobFile(filepath.Join(j.reportDir(), id+".json"), b)
		}
		if err == nil {
			err = syncJobDir(filepath.Dir(j.reportDir()))
		}
		if err != nil {
			j.logf("cannot persist final job report: %v", err)
		}
	}
	return j.deliver(ctx, id, r)
}

func (j *Jobs) deliver(ctx context.Context, id string, r Report) error {
	if err := j.batches(ctx, id, r); err != nil {
		if errors.Is(err, errPermanent) {
			// Stop retrying a client error this run. Keep the copy on
			// disk until the next start in case the server is repaired.
			j.deferReport(id)
		}
		return err
	}
	delete(j.pending, id)
	if r.State != "" {
		j.markReported(id)
		err := os.Remove(filepath.Join(j.reportDir(), id+".json"))
		if err == nil {
			err = syncJobDir(j.reportDir())
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			j.logf("cannot retire delivered report: %v", err)
		}
		// This also covers reports replayed from disk and recovered jobs.
		// An inventory failure must not replay a successful final report.
		if j.afterFinal != nil {
			if err := j.afterFinal(); err != nil {
				j.logf("post-job inventory: %v", err)
			}
		}
	}
	return nil
}

func (j *Jobs) flush(ctx context.Context) {
	if j.pending == nil {
		j.pending = make(map[string]Report)
		files, err := os.ReadDir(j.reportDir())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			j.logf("cannot read pending reports: %v", err)
			j.pending = nil
			return
		}
		for _, f := range files {
			id, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok || !jobsig.ValidID(id) || !f.Type().IsRegular() {
				continue
			}
			var r Report
			b, err := os.ReadFile(filepath.Join(j.reportDir(), f.Name()))
			if err != nil || json.Unmarshal(b, &r) != nil || r.State == "" {
				j.deferReport(id)
				j.logf("cannot read pending report for job %s", id)
				continue
			}
			// Older agents persisted a default false even on refusals.
			if r.RebootRequired != nil {
				r.RebootRequired = r.measuredReboot(*r.RebootRequired)
			}
			j.pending[id] = r
		}
	}
	for id, r := range j.pending {
		j.deliver(ctx, id, r)
	}
}

// Size the encoded body (including JSON escaping and final metadata).
// Only the last batch can close the job.
func (j *Jobs) batches(ctx context.Context, id string, r Report) error {
	for {
		n := min(len(r.Events), 200)
		batch := r
		for {
			batch.Events = r.Events[:n]
			if n < len(r.Events) {
				batch.State = ""
				batch.RebootRequired = nil
			}
			b, err := json.Marshal(batch)
			if err != nil {
				return err
			}
			if len(b) <= 512<<10 {
				break
			}
			if n <= 1 {
				if n == 0 {
					return errPermanent
				}
				batch.Events = []patch.Event{LimitEvent(r.Events[0])}
				break
			}
			n /= 2
		}
		if err := j.sendReport(ctx, id, batch, false); err != nil {
			return err
		}
		r.Events = r.Events[n:]
		if len(r.Events) == 0 {
			return nil
		}
	}
}

// LimitEvent applies the server's field limits, also used when a single
// engine event cannot fit in a request.
func LimitEvent(e patch.Event) patch.Event {
	cut := func(s string, n int) string {
		if len(s) <= n {
			return s
		}
		n -= len("…")
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		return s[:n] + "…"
	}
	e.Step = cut(e.Step, 64)
	e.Status = cut(e.Status, 32)
	e.DetailKey = cut(e.DetailKey, 128)
	e.CauseKey = cut(e.CauseKey, 128)
	e.Detail = cut(e.Detail, 4096)
	params := e.Params
	e.Params = nil
	for _, p := range params[:min(len(params), 16)] {
		e.Params = append(e.Params, cut(p, 512))
	}
	return e
}
