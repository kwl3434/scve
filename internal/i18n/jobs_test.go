package i18n_test

import (
	"testing"

	"github.com/kwl3434/scve/internal/i18n"
)

// Every reason an M3b agent can report for a refused job is translated.
func TestJobReasonKeys(t *testing.T) {
	keys := []string{
		"job.reason.signature", "job.reason.machine-id", "job.reason.malformed", "job.reason.schema",
		"job.reason.id", "job.reason.replayed", "job.reason.not-yet-valid", "job.reason.expired",
		"job.reason.lifetime", "job.reason.sources", "job.reason.soak", "job.reason.allow-patch-off",
		"job.reason.no-engine", "job.reason.replay-list", "agent.allowPatchOn", "agent.allowPatchOff",
		"patch.reason.no-targets", "patch.reason.invalid-target", "patch.reason.check-not-allowed",
	}
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		for _, k := range keys {
			if i18n.T(lang, k) == k {
				t.Errorf("%s: no text for %s", lang, k)
			}
		}
	}
}
