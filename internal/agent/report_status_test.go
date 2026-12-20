package agent_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/kwl3434/scve/internal/patch"
)

func TestReportOnlyMeasuredReboot(t *testing.T) {
	for _, tc := range []struct {
		name, state, key string
		reboot, known    bool
	}{
		{"before claim", "", "", false, false},
		{"refused", patch.StateRefused, "", false, false},
		{"unhealthy", patch.StateUnhealthyBefore, "", false, false},
		{"aborted", patch.StateAborted, "", false, false},
		{"rollback", patch.StateRolledBack, "", false, false},
		{"no change", patch.StateDone, "patch.nothing", false, false},
		{"probe failed", patch.StateDone, "patch.event.rebootUnknown", false, false},
		{"kernel change", patch.StateDone, "patch.event.rebootUnknown", true, true},
		{"measured false", patch.StateDone, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newJobFixture(t)
			f.jobs.Config.AllowPatch = tc.state != ""
			f.jobs.Engine = &review2Engine{applyFn: func(context.Context, patch.Request, int) (patch.Tx, error) {
				events := make([]patch.Event, 201)
				for i := range events {
					events[i] = patch.Event{Time: jobNow, Step: patch.StateRestarting, Status: "passed"}
				}
				events[0].DetailKey = tc.key
				return patch.Tx{ID: "tx", State: tc.state, RebootRequired: tc.reboot, Events: events}, nil
			}}
			id := f.addJob(t, jobNow, nil)
			f.poll(t)
			reports := f.srv.got(id)
			if len(reports) == 0 || reports[len(reports)-1].State == "" {
				t.Fatal("missing final report")
			}
			for _, report := range reports {
				raw, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatal(err)
				}
				value, present := body["reboot_required"]
				if present != (tc.known && report.State != "") || present && value != tc.reboot {
					t.Errorf("state %q: reboot_required = %v, present = %v", report.State, value, present)
				}
			}
		})
	}
}

func TestPollIdleAfterRejectedReport(t *testing.T) {
	f := newJobFixture(t)
	f.srv.failCode, f.srv.fail = http.StatusBadRequest, 2
	id := f.addJob(t, jobNow, nil)
	f.poll(t)
	if f.poll(t) {
		t.Error("permanently rejected report kept idle agent on 60-second polling")
	}
	f.srv.setState(id, "sent")
	if f.poll(t) {
		t.Error("relisting a deferred report restarted fast polling")
	}
	f.srv.failCode, f.srv.fail = http.StatusServiceUnavailable, 2
	f.jobs.Attempts = 1
	f.addJob(t, jobNow, nil)
	f.poll(t)
	if !f.poll(t) {
		t.Error("retryable report should keep fast polling")
	}
	if f.poll(t) {
		t.Error("fast polling continued after retry succeeded")
	}
}

func TestLegacyRebootReportAfterRestart(t *testing.T) {
	f := newJobFixture(t)
	id := f.addJob(t, jobNow, nil)
	dir := filepath.Join(filepath.Dir(f.jobs.SeenFile), "job-reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := []byte(`{"events":[],"state":"refused","reboot_required":false}`)
	if err := os.WriteFile(filepath.Join(dir, id+".json"), old, 0600); err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	got := f.srv.got(id)
	if len(got) != 1 || got[0].State != patch.StateRefused || got[0].RebootRequired != nil {
		t.Fatal("expected just the refusal, without an unmeasured reboot value")
	}
}
