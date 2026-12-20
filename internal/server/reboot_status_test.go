package server_test

import (
	"net/http"
	"testing"
	"time"
)

func TestHostKeepsLastMeasuredReboot(t *testing.T) {
	for _, tc := range []struct {
		name, state, event string
		omit, want         bool
	}{
		{"refused", "refused", "", false, true},
		{"unhealthy", "unhealthy-before", "", false, true},
		{"aborted", "aborted", "", false, true},
		{"rollback", "rolled-back", "", false, true},
		{"rollback failed", "rollback-failed", "", false, true},
		{"manual intervention", "failed-needs-human", "", false, true},
		{"omitted", "done", "", true, true},
		{"unknown in earlier batch", "done", "patch.event.rebootUnknown", false, true},
		{"no change", "done", "patch.nothing", false, true},
		{"measured false", "done", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newReview2Env(t, 1, "web")
			h := r.hosts[0]
			ag := r.e.withToken(h.cfg.Token)
			start := func(pid string) string {
				t.Helper()
				r.admin.want("POST", "/plans/"+pid+"/approve", nil, http.StatusOK)
				path := "/agent/jobs/" + r.jobOf(t, pid, h.id)
				ag.want("GET", path, nil, http.StatusOK)
				return path + "/events"
			}
			check := func(want bool) {
				t.Helper()
				value := r.admin.getMap("/hosts/" + h.id)["reboot_required"]
				if value != want {
					t.Fatalf("reboot_required = %v, want %v", value, want)
				}
			}
			path := start(str(r.start(t), "id"))
			ag.want("POST", path, map[string]any{"events": []any{}, "state": "done", "reboot_required": true}, http.StatusOK)
			check(true)

			r.e.clock.Set(T0.Add(time.Minute))
			r.e.patchInventory(h.cfg, cleanDebian12(t), h.machine, h.name, true, false)
			p := findPlanByPackage(t, r.admin.getItems("/plans?state=needs-approval"), "web", "glibc")
			path = start(str(p, "id"))
			if tc.event != "" {
				ag.want("POST", path, map[string]any{"events": []any{map[string]any{
					"time": r.e.clock.Now(), "step": "restarting", "status": "skipped", "detail_key": tc.event,
				}}}, http.StatusOK)
			}
			body := map[string]any{"state": tc.state, "events": []any{}}
			if !tc.omit {
				// Older agents always included a boolean, even without a measurement.
				body["reboot_required"] = false
			}
			ag.want("POST", path, body, http.StatusOK)
			check(tc.want)
		})
	}
}
