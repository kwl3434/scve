package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
)

func TestRecoverBeforeInventory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tx", "abc", "tx.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	e := &patch.Engine{StateDir: dir}
	if err := os.WriteFile(path, []byte(`{"schema":1,"id":"abc","state":"fetching","request":{"Targets":[{"Name":"foo","Version":"2","Arch":"amd64"}]},"snapshot":[{"Name":"foo","Version":"1","Arch":"amd64"}] }`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := recoverBeforeInventory(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if tx, err := e.Get("abc"); err != nil || tx.State != patch.StateAborted {
		t.Fatal(tx.State, err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := recoverBeforeInventory(t.Context(), e); err == nil {
		t.Fatal("agent ignored broken journal")
	}
}
