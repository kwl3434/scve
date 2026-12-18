package patch

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
		return fmt.Errorf("invalid tx id %q", tx.ID)
	}
	dir := e.txDir(tx.ID)
	if err := durableDir(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(e.journal(tx.ID), append(b, '\n'), syncDir)
}

// Persist every newly created directory entry, including tx/<id> in tx.
func durableDir(dir string) error { return makeDurable(dir, syncDir) }
func makeDurable(dir string, flush func(string) error) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s: not a directory", dir)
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
		return Tx{}, fmt.Errorf("%w: %s", ErrNotFound, e.journal(id))
	}
	b, err := readFile(e.journal(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Tx{}, fmt.Errorf("%w: %s", ErrNotFound, e.journal(id))
	}
	if err != nil {
		return Tx{}, err
	}
	var tx Tx
	if err := json.Unmarshal(b, &tx); err != nil {
		return Tx{}, fmt.Errorf("journal %s: %w", e.journal(id), err)
	}
	if tx.ID != id {
		return Tx{}, fmt.Errorf("%s: journal id mismatch", e.journal(id))
	}
	if !Terminal(tx.State) {
		switch tx.State {
		case StateCheckingBefore, StateSnapshot, StateFetching, StateInstalling, StateRestarting, StateChecking, StateRollingBack:
		default:
			return Tx{}, fmt.Errorf("%s: invalid journal state", e.journal(id))
		}
	}
	return tx, nil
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
		return nil, errors.New("no state directory")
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
