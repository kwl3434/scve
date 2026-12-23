package winhost

import (
	"slices"
	"strings"
	"testing"

	"github.com/kwl3434/scve/internal/match"
)

func TestParseUpdates(t *testing.T) {
	u, err := ParseUpdates([]byte(`{"offers":[
 {"kb":"KB5133464","title":"2026-12 Cumulative Update (KB5133464)","downloaded":true,"size":5,"id":"a-b","revision":200},
 {"kb":"KB5140000","title":"2027-01 Cumulative Update for Windows (KB5140000) (20348.7000)"},
 {"kb":"KB890830","title":"Malicious Software Removal Tool"},
 {"kb":"KB1; calc","title":"x"}],"server":"http://wsus.corp.local:8530","automatic":false,"reboot_pending":true,"error":""}`))
	if err != nil || len(u.Offers) != 3 || !u.RebootPending || u.Automatic {
		t.Fatalf("%+v, %v", u, err)
	}
	if r := u.Repo(); r.Location != "internal" || r.URL != "http://wsus.corp.local:8530" {
		t.Errorf("WSUS: %+v", r)
	}
	if r := (Updates{}).Repo(); r.Location != "external" {
		t.Errorf("Microsoft: %+v", r)
	}
	builds := map[string]string{"KB5133464": "10.0.20348.6016"}
	var got []string
	for _, o := range u.Offers {
		got = append(got, o.Build(builds))
	}
	if !slices.Equal(got, []string{"10.0.20348.6016", "10.0.20348.7000", ""}) {
		t.Errorf("builds: %q", got)
	}
	for _, bad := range []string{"", "null text", "[1]"} {
		if _, err := ParseUpdates([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAvailability(t *testing.T) {
	const eco = "Windows:Server 2022"
	f := match.Finding{FixedVersion: "10.0.20348.6016"}
	for _, c := range []struct {
		fixed    string
		offered  []string
		location string
		want     string
	}{
		{f.FixedVersion, []string{"", "10.0.20348.6016"}, "internal", "fixable-internal"},
		{f.FixedVersion, []string{"10.0.20348.7000"}, "external", "fixable-external"},
		{f.FixedVersion, []string{"10.0.20348.5870"}, "external", "needs-import"},
		{f.FixedVersion, nil, "external", "needs-import"},
		{"", []string{"10.0.20348.7000"}, "external", "no-fix"},
	} {
		if got := Availability(match.Finding{FixedVersion: c.fixed}, eco, c.offered, c.location); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestPowerShellArguments(t *testing.T) {
	a := PowerShell("'한글' ; exit 1")
	if a[len(a)-2] != "-EncodedCommand" || strings.ContainsAny(a[len(a)-1], " '\";") {
		t.Errorf("%q", a)
	}
}
