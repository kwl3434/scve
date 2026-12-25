package server_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/server"
)

func (e *env) backup() []byte {
	e.t.Helper()
	if _, _, err := e.srv.Certificate("", ""); err != nil {
		e.t.Fatal(err)
	}
	var b bytes.Buffer
	if err := server.Backup(e.dataDir, &b); err != nil {
		e.t.Fatal(err)
	}
	return b.Bytes()
}

func TestBackupAndRestore(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	cfg := e.enroll(admin, "web")
	admin.createUser("bob", "remediator")
	saved := e.backup()
	if left, _ := filepath.Glob(filepath.Join(e.dataDir, ".backup-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	admin.createUser("after-the-backup", "auditor")

	dir := filepath.Join(t.TempDir(), "restored")
	if err := server.Restore(dir, bytes.NewReader(saved)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"signing.key", "server.pem"} {
		a, err := os.ReadFile(filepath.Join(e.dataDir, name))
		b, err2 := os.ReadFile(filepath.Join(dir, name))
		if errors.Join(err, err2) != nil || !bytes.Equal(a, b) {
			t.Errorf("%s differs: %v, %v", name, err, err2)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != 3 {
		t.Errorf("restored folder has %v", left)
	}
	s, err := server.New(server.Config{DataDir: dir, Now: e.clock.Now, Notifier: e.rec})
	if err != nil {
		t.Fatal(err)
	}
	r := &env{t: t, srv: s, ts: httptest.NewTLSServer(s.Handler())}
	t.Cleanup(r.close)
	again := r.login("admin", e.adminPass)
	names := ""
	for _, u := range again.getItems("/users") {
		names += str(u, "name") + " "
	}
	if names != "admin bob " {
		t.Errorf("users %q", names)
	}
	r.withToken(cfg.Token).want("GET", "/agent/settings", nil, 200)
	if again.getMap("/emergency-stop")["on"] != true {
		t.Error("old plans could go on: the emergency stop is off")
	}
	r.close()

	if err := server.Restore(dir, bytes.NewReader(saved)); !errors.Is(err, server.ErrDataExists) {
		t.Errorf("restored over a manager: %v", err)
	}
}

func TestRestoreRefuses(t *testing.T) {
	e := newEnv(t)
	good := e.backup()
	type file struct {
		name string
		body []byte
		kind byte
	}
	var files []file
	z, err := gzip.NewReader(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Mode != 0600 {
			t.Errorf("%s has mode %o", h.Name, h.Mode)
		}
		b, _ := io.ReadAll(r)
		files = append(files, file{h.Name, b, tar.TypeReg})
	}
	if len(files) != 3 || files[0].name != "scve.db" || files[1].name != "signing.key" || files[2].name != "server.pem" {
		t.Fatalf("backup has %d files", len(files))
	}
	pack := func(list ...file) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		for _, f := range list {
			h := &tar.Header{Name: f.name, Typeflag: f.kind, Mode: 0600, Size: int64(len(f.body))}
			if f.kind == tar.TypeSymlink {
				h.Linkname, h.Size = "/etc/passwd", 0
			}
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if h.Size != 0 {
				w.Write(f.body)
			}
		}
		w.Close()
		z.Close()
		return b.Bytes()
	}
	damaged := bytes.Clone(files[0].body)
	clear(damaged[4096:12288])
	for name, b := range map[string][]byte{
		"empty":            {},
		"text":             []byte("no archive"),
		"cut off":          good[:len(good)*2/3],
		"no database":      pack(files[1], files[2]),
		"no signing key":   pack(files[0], files[2]),
		"database twice":   pack(files[0], files[1], files[0]),
		"outside":          pack(files[0], files[1], file{"../evil", []byte("x"), tar.TypeReg}),
		"another file":     pack(files[0], files[1], file{"authorized_keys", []byte("x"), tar.TypeReg}),
		"link":             pack(files[0], file{"signing.key", nil, tar.TypeSymlink}),
		"broken key":       pack(files[0], file{"signing.key", []byte("x"), tar.TypeReg}),
		"damaged database": pack(file{"scve.db", damaged, tar.TypeReg}, files[1]),
	} {
		dir := filepath.Join(t.TempDir(), "d")
		if err := server.Restore(dir, bytes.NewReader(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: left %v", name, left)
		}
	}
	// A manager with a certificate of its owner has no server.pem.
	if err := server.Restore(filepath.Join(t.TempDir(), "d"), bytes.NewReader(pack(files[0], files[1]))); err != nil {
		t.Errorf("without server.pem: %v", err)
	}
}

// A new key would make every enrolled agent refuse its jobs, without a word.
func TestLostSigningKey(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	e.close()
	key := filepath.Join(e.dataDir, "signing.key")
	start := func() error {
		s, err := server.New(server.Config{DataDir: e.dataDir, Now: func() time.Time { return T0 }})
		if err == nil {
			s.Close()
		}
		return err
	}
	if err := errors.Join(os.Remove(key), start()); err != nil {
		t.Errorf("nobody is enrolled yet: %v", err)
	}
	_ = admin

	e = newEnv(t)
	e.enroll(e.admin(), "web")
	e.close()
	key = filepath.Join(e.dataDir, "signing.key")
	b, err := os.ReadFile(key)
	if err := errors.Join(err, os.Remove(key)); err != nil {
		t.Fatal(err)
	}
	if err := start(); !errors.Is(err, server.ErrNoSigningKey) {
		t.Errorf("started without the key: %v", err)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("a new key was made")
	}
	if err := errors.Join(os.WriteFile(key, b, 0600)); err != nil {
		t.Fatal(err)
	}
}
