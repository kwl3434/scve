package notify_test

import (
	"testing"

	"github.com/kwl3434/scve/internal/notify"
)

// The M3b notification events have a subject in every language.
func TestRolloutEventTitles(t *testing.T) {
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		for _, kind := range []string{"plan-needs-approval", "rollout-halted", "host-rolled-back", "emergency-stop", "new_urgent"} {
			if notify.Title(lang, kind) == "" {
				t.Errorf("no %s title for %s", lang, kind)
			}
		}
	}
	if notify.Title("en", "no-such-event") != "" {
		t.Error("unknown event kind has a title")
	}
}
