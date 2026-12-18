// Package i18n embeds the command's message catalogs.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

//go:embed locales/*.json
var files embed.FS

var catalogs = map[string]map[string]string{}

func init() {
	for _, lang := range []string{"en", "ko", "ja"} {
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
	if len(flag) >= 2 {
		lang := strings.ToLower(flag[:2])
		if catalogs[lang] != nil {
			return lang
		}
	}
	return "en"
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
