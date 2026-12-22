package handover

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func program(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path+".new", []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func TestReplaced(t *testing.T) {
	if (*Binary)(nil).Replaced(t.Context()) {
		t.Fatal("no binary")
	}
	if runtime.GOOS != "linux" {
		t.Skip("services continue as a new version on Linux only")
	}
	path := filepath.Join(t.TempDir(), "scve")
	program(t, path, "exit 0")
	b := newBinary(path)
	if b.Replaced(t.Context()) {
		t.Fatal("same file")
	}
	// Keep the running version when the new file does not run.
	keep, err := os.Open(path) // like the running program: its inode is not reused
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	program(t, path, "exit 1")
	if b.Replaced(t.Context()) || b.Replaced(t.Context()) {
		t.Fatal("broken file accepted")
	}
	broken, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer broken.Close()
	program(t, path, `[ "$1" = version ]`)
	if !b.Replaced(t.Context()) {
		t.Fatal("new file not noticed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if b.Replaced(t.Context()) {
		t.Fatal("removed file")
	}
}

// The parent hands a listening socket and a state file to a child that
// replaces itself; a connection made before the child listens is answered.
func TestExecKeepsSocketAndState(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	switch os.Getenv("SCVE_HANDOVER_TEST") {
	case "old":
		ln, err := Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout.WriteString("addr=" + ln.Addr().String() + "\n")
		buf := make([]byte, 1)
		if _, err := os.Stdin.Read(buf); err != nil { // a client is waiting
			t.Fatal(err)
		}
		socket, err := ln.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		state, err := os.CreateTemp(t.TempDir(), "")
		if err != nil {
			t.Fatal(err)
		}
		state.WriteString("kept")
		os.Setenv("SCVE_HANDOVER_TEST", "new")
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(newBinary(exe).Exec(socket, state))
	case "new":
		state := State()
		ln, err := Listen("256.0.0.1:0") // the address must not be used
		if err != nil || state == nil || os.Getenv(listenerEnv)+os.Getenv(stateEnv) != "" {
			t.Fatal(err, state)
		}
		if _, err := state.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(state)
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.Write(b)
		c.Close()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecKeepsSocketAndState$")
	cmd.Env = append(os.Environ(), "SCVE_HANDOVER_TEST=old")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 256)
	n, _ := out.Read(line)
	addr, _, _ := strings.Cut(strings.TrimPrefix(string(line[:n]), "addr="), "\n")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	in.Write([]byte("x"))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "kept" {
		t.Fatalf("%q %v", got, err)
	}
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
