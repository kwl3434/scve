package i18n_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"

	"github.com/kwl3434/scve/internal/i18n"
)

var langEnv = []string{"SCVE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range langEnv {
		t.Setenv(k, "")
	}
}

func TestLangFlagWins(t *testing.T) {
	clearEnv(t)
	t.Setenv("SCVE_LANG", "ja")
	t.Setenv("LANG", "ja_JP.UTF-8")
	if got := i18n.Lang("ko"); got != "ko" {
		t.Errorf("Lang(ko) = %q", got)
	}
	if got := i18n.Lang("en"); got != "en" {
		t.Errorf("Lang(en) = %q", got)
	}
}

func TestLangEnvironmentOrder(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"SCVE_LANG": "ja", "LC_ALL": "ko_KR.UTF-8", "LANG": "en_US.UTF-8"}, "ja"},
		{map[string]string{"LC_ALL": "ko_KR.UTF-8", "LC_MESSAGES": "ja_JP.UTF-8", "LANG": "en_US.UTF-8"}, "ko"},
		{map[string]string{"LC_MESSAGES": "ja_JP.UTF-8", "LANG": "ko_KR.UTF-8"}, "ja"},
		{map[string]string{"LANG": "ko_KR.UTF-8"}, "ko"},
		{map[string]string{"LANG": "ja_JP.eucJP"}, "ja"},
		{map[string]string{"LANG": "fr_FR.UTF-8"}, "en"},
		{map[string]string{"LANG": "zh_TW.UTF-8"}, "zh-TW"},
		{map[string]string{"LANG": "zh_HK.big5hkscs"}, "zh-TW"},
		{map[string]string{"SCVE_LANG": "zh-Hant"}, "zh-TW"},
		{map[string]string{"SCVE_LANG": "zh"}, "zh-TW"},
		{map[string]string{"LANG": "zh_CN.UTF-8"}, "en"},
		{map[string]string{"SCVE_LANG": "zh-Hans-HK"}, "en"},
		{map[string]string{"LANG": "C"}, "en"},
		{map[string]string{"LANG": "C.UTF-8"}, "en"},
		{map[string]string{}, "en"},
	}
	for _, c := range cases {
		clearEnv(t)
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		if got := i18n.Lang(""); got != c.want {
			t.Errorf("env %v: Lang(\"\") = %q, want %q", c.env, got, c.want)
		}
	}
}

func TestLangUnsupportedFlag(t *testing.T) {
	clearEnv(t)
	if got := i18n.Lang("fr"); got != "en" {
		t.Errorf("Lang(fr) = %q, want en", got)
	}
}

func TestTMissingKeyReturnsKey(t *testing.T) {
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		if got := i18n.T(lang, "no.such.key.scve-test"); got != "no.such.key.scve-test" {
			t.Errorf("T(%s, missing) = %q", lang, got)
		}
	}
}

func loadCatalog(t *testing.T, lang string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("locales", lang+".json"))
	if err != nil {
		t.Fatalf("catalog %s: %v", lang, err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("catalog %s is not a flat JSON object of strings: %v", lang, err)
	}
	return m
}

// fmt verbs, ignoring "%%". Explicit argument indexes ("%[2]s") are allowed for word order.
var verbRE = regexp.MustCompile(`%(\[\d+\])?[-+# 0]*(\d+|\*)?(\.(\d+|\*)?)?(\[\d+\])?[a-zA-Z]`)

func countVerbs(s string) int {
	s = regexp.MustCompile(`%%`).ReplaceAllString(s, "")
	return len(verbRE.FindAllString(s, -1))
}

func TestCatalogsConsistent(t *testing.T) {
	cats := map[string]map[string]string{}
	for _, l := range []string{"en", "ko", "ja", "zh-TW"} {
		cats[l] = loadCatalog(t, l)
		if len(cats[l]) == 0 {
			t.Errorf("catalog %s is empty", l)
		}
	}
	all := map[string]bool{}
	for _, c := range cats {
		for k := range c {
			all[k] = true
		}
	}
	var keys []string
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for l, c := range cats {
			v, ok := c[k]
			if !ok {
				t.Errorf("key %q missing in %s.json", k, l)
				continue
			}
			if v == "" {
				t.Errorf("key %q empty in %s.json", k, l)
			}
		}
		if t.Failed() {
			continue
		}
		en := countVerbs(cats["en"][k])
		for _, l := range []string{"ko", "ja", "zh-TW"} {
			if n := countVerbs(cats[l][k]); n != en {
				t.Errorf("key %q: %s has %d %% verbs, en has %d", k, l, n, en)
			}
		}
	}
}

func TestTUsesEmbeddedCatalogs(t *testing.T) {
	for _, l := range []string{"en", "ko", "ja", "zh-TW"} {
		for k, v := range loadCatalog(t, l) {
			if countVerbs(v) != 0 {
				continue
			}
			if got := i18n.T(l, k); got != v {
				t.Errorf("T(%s, %q) = %q, want %q", l, k, got, v)
			}
		}
	}
}

func TestTFormatsArguments(t *testing.T) {
	for k, v := range loadCatalog(t, "en") {
		if countVerbs(v) == 0 {
			continue
		}
		// Any key with verbs must not return the raw key when formatted.
		if got := i18n.T("en", k, "x", 1, 2, 3); got == k {
			t.Errorf("T(en, %q, ...) returned the key", k)
		}
		return
	}
}
