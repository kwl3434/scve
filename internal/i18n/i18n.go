// Package i18n embeds the command's message catalogs.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

//go:embed locales/*.json
var files embed.FS

// Languages are the codes of all catalogs. zh-TW is Traditional Chinese.
var Languages = []string{"en", "ko", "ja", "zh-TW"}

var catalogs = map[string]map[string]string{}

func init() {
	for _, lang := range Languages {
		b, err := files.ReadFile("locales/" + lang + ".json")
		if err != nil {
			panic(err)
		}
		var messages map[string]string
		if err = json.Unmarshal(b, &messages); err != nil {
			panic(err)
		}
		catalogs[lang] = messages
	}
}

func Lang(flag string) string {
	for _, name := range []string{"SCVE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if flag != "" {
			break
		}
		flag = os.Getenv(name)
	}
	flag, _, _ = strings.Cut(strings.ToLower(strings.ReplaceAll(flag, "_", "-")), ".")
	if chinese(flag) {
		return "zh-TW"
	}
	if len(flag) >= 2 && catalogs[flag[:2]] != nil {
		return flag[:2]
	}
	return "en"
}

// chinese reports whether a reader of this locale expects Traditional Chinese.
// Readers of Simplified Chinese (zh-CN, zh-SG) get English.
func chinese(locale string) bool {
	parts := strings.Split(locale, "-")
	if parts[0] != "zh" || slices.Contains(parts, "hans") {
		return false
	}
	return len(parts) == 1 || slices.ContainsFunc(parts, func(p string) bool {
		return p == "hant" || p == "tw" || p == "hk" || p == "mo"
	})
}

func T(lang, key string, args ...any) string {
	messages := catalogs[lang]
	if messages == nil {
		messages = catalogs["en"]
	}
	format, ok := messages[key]
	if !ok {
		return key
	}
	return fmt.Sprintf(format, args...)
}
