package main_test

import (
	"bytes"
	"crypto/rand"
	"os/exec"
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
	for _, lang := range []string{"en", "ko", "ja"} {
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
