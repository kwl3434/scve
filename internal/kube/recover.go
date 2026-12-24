package kube

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

var (
	errUnconfirmed   = errors.New("cannot confirm the result of the patch")
	errUnknownChange = errors.New("unknown template after patch")
)

// withImage predicts the template of a rollback. Only its hash goes in
// the journal. This covers a crash between the patch and its answer.
func (w *workload) withImage(name, image string) string {
	var t map[string]any
	dec := json.NewDecoder(bytes.NewReader(w.Spec.Template))
	dec.UseNumber()
	if dec.Decode(&t) != nil {
		return ""
	}
	spec, _ := t["spec"].(map[string]any)
	list, _ := spec["containers"].([]any)
	for _, v := range list {
		c, _ := v.(map[string]any)
		if c["name"] == name {
			c["image"] = image
			b, _ := json.Marshal(t)
			sum := sha256.Sum256(b)
			return hex.EncodeToString(sum[:])
		}
	}
	return ""
}

// Recover finishes interrupted deployments without starting another one.
// A read error leaves the journal open for the next poll. With no Kubectl
// only close journals that no longer belong to the configured gateway.
func (e *Engine) Recover(ctx context.Context) ([]Tx, error) {
	list, err := e.List()
	if err != nil {
		return nil, err
	}
	var done []Tx
	for _, tx := range list {
		switch tx.State {
		case StateDone, StateRefused, StateRolledBack, StateRollbackFailed:
			continue
		}
		switch {
		case tx.Gateway != e.Gateway:
			err = e.end(&tx, StateRollbackFailed, problem(ReasonChanged))
		case e.Kubectl == nil:
			continue
		default:
			err = e.recoverOne(ctx, &tx)
		}
		if err != nil {
			return done, err
		}
		done = append(done, tx)
	}
	return done, nil
}

func (e *Engine) recoverOne(ctx context.Context, tx *Tx) error {
	w, err := e.get(ctx, tx.Request)
	if err != nil {
		if strings.Contains(err.Error(), "Error from server (NotFound)") {
			return e.end(tx, StateRollbackFailed, problem(ReasonChanged))
		}
		return err
	}
	c := w.container(tx.Request.Container)
	switch {
	case c == nil:
	case tx.State == StateRollingBack && c.Image == tx.target():
		if w.template != tx.Template && tx.BackTemplate != "" && w.withImage(c.Name, c.Image) != tx.BackTemplate {
			break
		}
		return e.rollback(ctx, tx, tx.PreviousPods, w, true)
	case w.template != tx.Template:
	case tx.State == StateStarted && !tx.Patched && c.Image == tx.Before:
		return e.end(tx, StateRefused, problem(ReasonInterrupt))
	case c.Image == tx.After:
		if tx.State != StateRollingBack {
			tx.Reason, tx.Params = ReasonInterrupt, nil
		}
		return e.rollback(ctx, tx, tx.PreviousPods, nil, true)
	}
	return e.end(tx, StateRollbackFailed, problem(ReasonChanged))
}

// A rollback already on its way only needs watching. Reuse the same
// checks, including the StatefulSet repair, after a restart.
func (e *Engine) rollback(ctx context.Context, tx *Tx, before map[string]bool, restored *workload, recovering bool) error {
	// The agent bounds each kubectl call separately. Let watch enforce
	// the requested timeout, which can exceed the CLI's rollback limit.
	if !recovering && e.Gateway == "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
	}
	failed := func(err error) error {
		if tx.State == StateDone {
			return err
		}
		var p *Problem
		switch {
		case err == errUnconfirmed:
			return err
		case err == errUnknownChange || strings.Contains(err.Error(), "Error from server (NotFound)"):
			err = problem(ReasonChanged)
		case recovering && (!errors.As(err, &p) || slices.Contains([]string{ReasonKubectl, ReasonForbidden, ReasonLogin, ReasonInterrupt}, p.Key)):
			return err
		}
		return e.end(tx, StateRollbackFailed, err)
	}
	// After a restart, the rollback may already have taken effect. The
	// pods we find then may have old restart counts, just as before a patch.
	known, err := e.uids(ctx, tx.Request)
	if err != nil {
		return failed(err)
	}
	if restored == nil {
		if tx.State != StateRollingBack && tx.State != StateDone {
			if err := e.step(tx, StateRollingBack, tx.Reason, tx.Params...); err != nil {
				return err
			}
		}
		restored, err = e.change(ctx, tx, tx.target(), tx.Template, false)
		if err != nil {
			return failed(err)
		}
	}
	tx.Template = restored.template
	if tx.target() != tx.Before && !slices.Contains(tx.Notes, NotePinned) {
		tx.Notes = append(tx.Notes, NotePinned)
	}
	if err := e.save(tx); err != nil {
		return err
	}
	if before != nil && tx.Request.Kind == "statefulset" {
		if err := e.removeStuck(ctx, tx, func(p pod) bool {
			return !before[p.Metadata.UID] && (len(p.Spec.Containers) == 0 || p.runs(tx.Request.Container, tx.After))
		}); err != nil {
			return failed(err)
		}
	}
	if err := e.watch(ctx, tx, known, 0); err != nil {
		return failed(err)
	}
	return e.step(tx, StateRolledBack, tx.Reason, tx.Params...)
}
