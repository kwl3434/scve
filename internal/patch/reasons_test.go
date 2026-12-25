package patch

import (
	"testing"

	"github.com/kwl3434/scve/internal/i18n"
)

// Every Tx.Reason and state the engine can set has a message in en, ko and ja.
func TestReasonsAndStatesTranslated(t *testing.T) {
	keys := []string{
		ReasonInvalidTarget, ReasonNoTargets, ReasonCheckNotAllowed, ReasonTxRunning, ReasonDBLocked, ReasonTimeout,
		ReasonHeld, ReasonNotOffered, ReasonPackageManager, ReasonSpace, ReasonUnhealthy, ReasonNoRollback,
		ReasonPrePatch, ReasonJournal, ReasonInstallFailed, ReasonInterrupted, ReasonUnrestorable,
		ReasonRestartFailed, ReasonCheckFailed, ReasonRollbackFailed, ReasonCrash, ReasonChangedSince,
		ReasonOldFilesGone, ReasonNotRollbackable, ReasonLaunchFailed,
	}
	for _, s := range []string{StatePlanned, StateCheckingBefore, StateSnapshot, StateFetching, StateInstalling,
		StateRestarting, StateChecking, StateDone, StateRefused, StateUnhealthyBefore, StateAborted,
		StateRollingBack, StateRolledBack, StateRollbackFailed, StateFailedNeedsHuman} {
		keys = append(keys, "patch.state."+s)
	}
	for _, k := range keys {
		for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
			if got := i18n.T(lang, k); got == k || got == "" {
				t.Errorf("%s has no %s message", k, lang)
			}
		}
	}
}
