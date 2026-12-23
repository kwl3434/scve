package patch

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// Journal layout: StateDir/tx/<id>/tx.json (the Tx as JSON, replaced
// atomically before every step) and StateDir/tx/<id>/old/ (package files of
// the previous versions). StateDir/tx.lock serialises transactions.

const (
	retainCount = 5
	retainAge   = 30 * 24 * time.Hour
)

var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func (e *Engine) txRoot() string           { return filepath.Join(e.StateDir, "tx") }
func (e *Engine) txDir(id string) string   { return filepath.Join(e.txRoot(), id) }
func (e *Engine) oldDir(id string) string  { return filepath.Join(e.txDir(id), "old") }
func (e *Engine) journal(id string) string { return filepath.Join(e.txDir(id), "tx.json") }

func (e *Engine) newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return e.now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}

// save writes the journal atomically: temp file, fsync, rename, fsync of the
// directory (where the OS supports it).
func (e *Engine) save(tx *Tx) error {
	if !validID.MatchString(tx.ID) {
		return detailError("patch.invalidJournal", tx.ID)
	}
	dir := e.txDir(tx.ID)
	if err := durableDir(dir); err != nil {
		return err
	}
	tx.Schema = 1
	b, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(e.journal(tx.ID), append(b, '\n'), syncDir)
}

// If replacing tx.json fails during emergency rollback, record the
// intent, scope and complete baseline independently before launching.
// A corrupt primary journal still blocks recovery.
func (e *Engine) saveEmergency(tx *Tx) error {
	b, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(e.txDir(tx.ID), "emergency.json"), b, syncDir)
}

// Persist every newly created directory entry, including tx/<id> in tx.
func durableDir(dir string) error { return makeDurable(dir, syncDir) }
func makeDurable(dir string, flush func(string) error) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return detailError("patch.invalidDir", dir)
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		return fs.ErrNotExist
	}
	if err := makeDurable(parent, flush); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return flush(parent)
}

// WriteFile replaces a journal file of another engine as a whole. On Windows
// it tries again while a virus scanner holds the file.
func WriteFile(path string, data []byte) error { return writeAtomic(path, data, syncDir) }

func writeAtomic(path string, data []byte, flush func(string) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tx-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := renameFile(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return flush(dir)
}

func (e *Engine) load(id string) (Tx, error) {
	if !validID.MatchString(id) {
		return Tx{}, &diagnostic{key: "patch.notFound", params: []string{e.journal(id)}, cause: ErrNotFound}
	}
	b, err := readFile(e.journal(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Tx{}, &diagnostic{key: "patch.notFound", params: []string{e.journal(id)}, cause: ErrNotFound}
	}
	if err != nil {
		return Tx{}, err
	}
	var tx Tx
	if err := json.Unmarshal(b, &tx); err != nil {
		return Tx{}, detailError("patch.invalidJournal", e.journal(id))
	}
	if tx.ID != id {
		return Tx{}, detailError("patch.journalID", e.journal(id))
	}
	if tx.Schema != 1 || !validJournal(&tx) {
		return Tx{}, detailError("patch.invalidJournal", e.journal(id))
	}
	// A later primary write with the baseline supersedes the fallback.
	if !tx.ManualRollback && tx.BeforeRestore == nil && (tx.State == StateInstalling || tx.State == StateRestarting || tx.State == StateChecking || tx.State == StateRollingBack) {
		path := filepath.Join(e.txDir(id), "emergency.json")
		b, err := readFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return tx, nil
		}
		if err != nil {
			return Tx{}, err
		}
		var emergency Tx
		if json.Unmarshal(b, &emergency) != nil || emergency.ID != id || emergency.Schema != 1 ||
			emergency.State != StateRollingBack || emergency.ManualRollback || emergency.BeforeRestore == nil ||
			!validJournal(&emergency) || !slices.Equal(emergency.Snapshot, tx.Snapshot) ||
			!slices.Equal(emergency.Request.Targets, tx.Request.Targets) {
			return Tx{}, detailError("patch.invalidJournal", path)
		}
		return emergency, nil
	}
	return tx, nil
}

// A missing snapshot must never be interpreted as an empty machine.
func validJournal(tx *Tx) bool {
	switch tx.State {
	case StateRestartAfter, StateCheckAfter, StateHookAfter:
		// Require evidence from the latest attempt, not a prior rollback.
		i := len(tx.Events) - 1
		for i >= 0 && tx.Events[i].Step != StateRollingBack {
			i--
		}
		if tx.BeforeRestore == nil || tx.ScopeUnknown || tx.RestoreReadFailed || len(tx.Mismatches) != 0 ||
			i < 0 || tx.Events[i].Status != "passed" || tx.Events[i].DetailKey != "patch.event.undone" {
			return false
		}
	}
	switch tx.State {
	case StateCheckingBefore, StateSnapshot, StateRefused, StateUnhealthyBefore, StateAborted:
		return true
	case StateFetching, StateInstalling, StateRestarting, StateChecking, StateRollingBack,
		StateRestartAfter, StateCheckAfter, StateHookAfter, StateDone, StateFailedNeedsHuman, StateRollbackFailed, StateRolledBack:
		if !validSnapshot(tx.Snapshot) || len(tx.Request.Targets) == 0 {
			return false
		}
		for _, p := range tx.Request.Targets {
			if !validTarget(p) {
				return false
			}
		}
		return true
	}
	return false
}

func validSnapshot(list []Pkg) bool {
	if len(list) == 0 {
		return false
	}
	for _, p := range list {
		if p.Name == "" || p.Arch == "" || p.Version == "" {
			return false
		}
	}
	return true
}

// Get returns the journal of one tx.
func (e *Engine) Get(id string) (Tx, error) { return e.load(id) }

// List returns every journaled tx, newest first. A damaged journal blocks recovery and retention.
func (e *Engine) List() ([]Tx, error) {
	entries, err := os.ReadDir(e.txRoot())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Tx
	for _, en := range entries {
		if !en.IsDir() {
			continue
		}
		tx, err := e.load(en.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, tx)
	}
	slices.SortStableFunc(out, func(a, b Tx) int {
		return cmp.Or(startedAt(b).Compare(startedAt(a)), cmp.Compare(b.ID, a.ID))
	})
	return out, nil
}

func startedAt(tx Tx) time.Time {
	if len(tx.Events) > 0 {
		return tx.Events[0].Time
	}
	if t, err := time.Parse("20060102T150405Z", cutID(tx.ID)); err == nil {
		return t
	}
	return time.Time{}
}

func finishedAt(tx Tx) time.Time {
	if len(tx.Events) > 0 {
		return tx.Events[len(tx.Events)-1].Time
	}
	return startedAt(tx)
}

func cutID(id string) string {
	if len(id) >= 16 {
		return id[:16]
	}
	return id
}

// retention keeps the old package files of the last 5 finished tx or of the
// last 30 days, whichever keeps more, and never touches a tx that is not
// terminal.
func (e *Engine) retention() {
	list, err := e.List()
	if err != nil {
		return
	}
	type finished struct {
		id string
		at time.Time
	}
	var fins []finished
	for _, tx := range list {
		if !Terminal(tx.State) {
			continue
		}
		if info, err := os.Stat(e.oldDir(tx.ID)); err != nil || !info.IsDir() {
			continue
		}
		fins = append(fins, finished{tx.ID, finishedAt(tx)})
	}
	slices.SortStableFunc(fins, func(a, b finished) int {
		return cmp.Or(b.at.Compare(a.at), cmp.Compare(b.id, a.id))
	})
	cutoff := e.now().Add(-retainAge)
	for i, f := range fins {
		if i < retainCount || !f.at.Before(cutoff) {
			continue
		}
		_ = os.RemoveAll(e.oldDir(f.id))
	}
}

// lock takes StateDir/tx.lock. The OS releases it when the process ends, so a
// lock file left by a crash does not block later transactions.
func (e *Engine) lock() (func(), error) {
	if e.StateDir == "" {
		return nil, detailError("patch.invalidDir", "-")
	}
	if err := durableDir(e.StateDir); err != nil {
		return nil, err
	}
	f, err := lockFile(filepath.Join(e.StateDir, "tx.lock"))
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Busy reports whether a transaction runs right now, also in another process.
func (e *Engine) Busy() bool {
	release, err := e.lock()
	if err != nil {
		return errors.Is(err, ErrBusy)
	}
	release()
	return false
}

// Pending performs no recovery and creates no files.
func (e *Engine) Pending() (string, error) {
	list, err := e.List()
	if err != nil {
		return "", err
	}
	for _, tx := range list {
		if !Terminal(tx.State) {
			return tx.ID, nil
		}
	}
	return "", nil
}
