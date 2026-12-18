package patch_test

import (
	"errors"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// Found on a real Ubuntu 24.04 host: with --soak 20s and the default 10 s
// interval the soak had only 2 rounds, so a check that failed on every probe
// after the patch never reached 3 failures in a row and the tx ended "done".
func TestShortSoakStillRollsBackAFailingCheck(t *testing.T) {
	for _, soak := range []time.Duration{time.Second, 20 * time.Second} {
		e := newEnv(t)
		r := debianRequest()
		r.Soak = soak
		r.Checks = []patch.Check{{Kind: "command", Argv: []string{"/usr/local/sbin/check-app"}, Local: true}}
		e.probe.command = func(argv []string, phase string, n int) error {
			if phase == "after" {
				return errors.New("exit status 1")
			}
			return nil
		}
		tx, err := e.apply(r)
		expectState(t, tx, err, "rolled-back")
	}
}

// A check that recovers before the third failure still lets the tx pass.
func TestShortSoakPassesWhenCheckRecovers(t *testing.T) {
	e := newEnv(t)
	r := debianRequest()
	r.Soak = 20 * time.Second
	r.Checks = []patch.Check{{Kind: "command", Argv: []string{"/usr/local/sbin/check-app"}, Local: true}}
	e.probe.command = func(argv []string, phase string, n int) error {
		if phase == "after" && n == 2 {
			return errors.New("exit status 1")
		}
		return nil
	}
	tx, err := e.apply(r)
	expectState(t, tx, err, "done")
}
