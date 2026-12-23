package winhost

import (
	"strings"
	"testing"
)

func TestScripts(t *testing.T) {
	ok := Offer{KB: "KB5133464", ID: "11111111-2222-3333-4444-555555555555", Revision: 200}
	s, err := installScript(ok)
	if err != nil || !strings.Contains(s, "UpdateID='11111111-2222-3333-4444-555555555555' and RevisionNumber=200") {
		t.Errorf("%v\n%s", err, s)
	}
	for _, change := range []func(*Offer){
		func(o *Offer) { o.ID = `x'"; Remove-Item` },
		func(o *Offer) { o.ID = "" },
		func(o *Offer) { o.KB = "KB1'" },
		func(o *Offer) { o.Revision = -1 },
	} {
		o := ok
		change(&o)
		if _, err := installScript(o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
	s, err = removeScript("10.0.20348.6016")
	if err != nil || !strings.Contains(s, `^Package_for_RollupFix~.*~~20348\.6016\.`) || strings.Contains(s, "%!") {
		t.Errorf("%v\n%s", err, s)
	}
	for _, b := range []string{"", "10.0.20348", "10.0.20348.6016; x", "10.0.*.1"} {
		if _, err := removeScript(b); err == nil {
			t.Errorf("%q was accepted", b)
		}
	}
}
