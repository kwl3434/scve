package winhost

import (
	"cmp"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestThisHost(t *testing.T) {
	var h Local
	b, err := h.Build()
	boot, err2 := h.Boot()
	if err != nil || err2 != nil || b == "" || boot == "0" || boot == "" {
		t.Errorf("build %q, boot %q, %v, %v", b, boot, err, err2)
	}
	for name, want := range map[string]bool{"EventLog": true, "scve-no-such-service": false} {
		if got, err := (Services{}).Active(t.Context(), name); got != want || want && err != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

// Changes this machine: SCVE_CHANGE_WINDOWS=1 on a disposable Windows Server.
// It installs a real update and removes the cumulative update, up to the
// restart that a build machine cannot do.
func TestChangeWindows(t *testing.T) {
	if os.Getenv("SCVE_CHANGE_WINDOWS") != "1" {
		t.Skip("changes the machine")
	}
	var h Local
	u, err := h.Search(t.Context())
	if err != nil || u.Error != "" {
		t.Fatal(err, u.Error)
	}
	for _, o := range u.Offers {
		t.Logf("offered: %s, %d MB, %s", o.KB, o.Size>>20, o.Title)
	}
	t.Logf("restart pending: %v", u.RebootPending)
	if len(u.Offers) > 0 {
		o := slices.MinFunc(u.Offers, func(a, b Offer) int { return cmp.Compare(a.Size, b.Size) })
		start := time.Now()
		if err := h.Install(t.Context(), o); err != nil {
			t.Errorf("install %s: %v", o.KB, err)
		}
		t.Logf("installed %s in %s", o.KB, time.Since(start).Round(time.Second))
		after, err := h.Search(t.Context())
		if err != nil || slices.ContainsFunc(after.Offers, func(x Offer) bool { return x.ID == o.ID && x.Revision == o.Revision }) {
			t.Errorf("%s is still offered: %v", o.KB, err)
		}
	}
	if err := h.Install(t.Context(), Offer{KB: "KB1234567", ID: "11111111-2222-3333-4444-555555555555", Revision: 1}); err == nil {
		t.Error("an unknown update was installed")
	} else {
		t.Logf("unknown update: %v", err)
	}
	build, err := h.Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Remove(t.Context(), "10.0.20348.1"); err == nil {
		t.Error("a build that is not installed was removed")
	} else {
		t.Logf("other build: %v", err)
	}
	start := time.Now()
	err = h.Remove(t.Context(), build)
	t.Logf("remove %s in %s: %v", build, time.Since(start).Round(time.Second), err)
	if err != nil && strings.Contains(err.Error(), "Permanent") {
		// The images of GitHub were cleaned up with /ResetBase. This is the
		// failure that scve must report on such a server.
		t.Skip("the cumulative update of this machine is permanent; the removal itself is not tested")
	}
	if err != nil {
		t.Fatal("the cumulative update could not be removed")
	}
	if u, err = h.Search(t.Context()); err != nil || !u.RebootPending {
		t.Errorf("no restart is pending after the removal: %v", err)
	}
}
