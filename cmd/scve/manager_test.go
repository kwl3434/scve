package main_test

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/server"
)

// Each reason init-admin stops for has its own message. Reading the password
// needs a terminal, so these runs end before or at the password prompt.
func TestInitAdminMessages(t *testing.T) {
	run := func(dir, lang, input string) (string, int) {
		t.Helper()
		cmd := exec.Command(scveBin, "serve", "init-admin", "--data", dir, "--lang", lang)
		cmd.Env = cleanEnv(t)
		cmd.Stdin = strings.NewReader(input)
		var errb bytes.Buffer
		cmd.Stderr = &errb
		cmd.Run()
		return errb.String(), cmd.ProcessState.ExitCode()
	}
	used := t.TempDir()
	if err := server.InitAdmin(used, "admin", rand.Text()); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		namePrompt, passwordPrompt := i18n.T(lang, "adminName"), i18n.T(lang, "adminPassword")
		for _, c := range []struct {
			dir, input, key string
			name, password  bool // prompts shown
		}{
			{used, "admin\n", "adminExists", false, false},
			{t.TempDir(), "\xe3\x85admin\n", "adminBadName", true, false},
			{t.TempDir(), "\n", "adminBadName", true, false},
			{t.TempDir(), "", "adminTerminal", true, false},
			{t.TempDir(), "admin\r\n", "adminTerminal", true, true},
		} {
			out, code := run(c.dir, lang, c.input)
			if code != 3 || !strings.Contains(out, i18n.T(lang, c.key)) {
				t.Errorf("%s %q: exit %d, %q; want 3 and %s", lang, c.input, code, out, c.key)
			}
			if strings.Contains(out, namePrompt) != c.name || strings.Contains(out, passwordPrompt) != c.password {
				t.Errorf("%s %q: wrong prompts in %q", lang, c.input, out)
			}
		}
	}
}

func TestBackupCommands(t *testing.T) {
	run := func(args ...string) result { t.Helper(); return scve(t, cleanEnv(t), append(args, "--lang", "en")...) }
	data, dir := t.TempDir(), t.TempDir()
	if err := server.InitAdmin(data, "admin", rand.Text()); err != nil {
		t.Fatal(err)
	}
	file, restored := filepath.Join(dir, "backup.tar.gz"), filepath.Join(dir, "restored")
	want := func(what string, r result, code int, text string) {
		t.Helper()
		if r.code != code || !strings.Contains(r.stdout+r.stderr, text) {
			t.Errorf("%s: exit %d, %q %q; want %d and %q", what, r.code, r.stdout, r.stderr, code, text)
		}
	}
	want("no manager", run("serve", "backup", file, "--data", dir), 3, "There is no manager in "+dir)
	if _, err := os.Stat(file); err == nil {
		t.Error("a file was made without a manager")
	}
	want("reset without a manager", run("serve", "reset-password", "--data", dir), 3, "There is no manager in")
	if list, _ := os.ReadDir(dir); len(list) != 0 {
		t.Errorf("files were made: %v", list)
	}
	want("backup", run("serve", "backup", file, "--data", data), 0, "Backup saved in "+file)
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want("same name again", scve(t, cleanEnv(t), "serve", "backup", "--lang", "en", "--data", data, file), 3, "already exists")
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Error("the first backup was changed")
	}
	want("restore", run("serve", "restore", file, "--data", restored), 0, "emergency stop on")
	if used, err := server.HasUsers(restored); err != nil || !used {
		t.Errorf("restored folder: %v, %v", used, err)
	}
	want("restore again", run("serve", "restore", file, "--data", restored), 3, "already has the data")
	want("not a backup", run("serve", "restore", os.Args[0], "--data", filepath.Join(dir, "x")), 3, "Nothing was restored")
	want("no such file", run("serve", "restore", file+"x", "--data", filepath.Join(dir, "x")), 3, "Nothing was restored")
	want("no terminal", run("serve", "reset-password", "--data", data), 3, "Could not read from the terminal")
	for _, args := range [][]string{{"serve", "backup"}, {"serve", "backup", "a", "b"}, {"serve", "reset-password", "admin"}} {
		want("usage", run(args...), 2, "scve serve backup FILE")
	}
	env := slices.DeleteFunc(cleanEnv(t), func(s string) bool { return strings.HasPrefix(s, "SCVE_DATA=") })
	want("restore to where?", scve(t, env, "serve", "restore", file, "--lang", "en"), 2, "scve serve restore FILE")
}
