package jobsig_test

// Extra tests for spec points not covered by jobsig_test.go
// (review-input/m3-patch.md, M3b "Jobs and signing").

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
	"github.com/kwl3434/scve/internal/patch"
)

// Server side: build, encode, sign, wrap; agent side: unwrap, verify the
// received bytes, parse, check.
func TestServerToAgentRoundTrip(t *testing.T) {
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := jobsig.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if !jobsig.ValidID(id) {
		t.Fatalf("NewID() = %q is not a valid id", id)
	}
	issued := specIssuedAt
	var job jobsig.Job
	job.Schema = jobsig.Schema
	job.ID = id
	job.MachineID = specMachineID
	job.Plan = 7
	job.IssuedAt = issued
	job.NotAfter = jobsig.NotAfterFor(issued, 15*time.Minute)
	job.Targets = []jobsig.Target{{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.16"}}
	job.Sources = jobsig.Sources{InternalOnly: true}
	job.Checks = []patch.Check{{Kind: "unit", Unit: "nginx.service"}}
	job.Soak = (15 * time.Minute).String()
	doc, err := jobsig.Encode(job)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(jobsig.Envelope{Job: doc, Sig: jobsig.Sign(priv, doc)})
	if err != nil {
		t.Fatal(err)
	}

	var env jobsig.Envelope
	if err := json.Unmarshal(wire, &env); err != nil {
		t.Fatal(err)
	}
	if err := jobsig.Verify(pub, env.Job, env.Sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	got, err := jobsig.Parse(env.Job)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := jobsig.Check(got, specMachineID, issued.Add(time.Minute), nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if pk := got.Pkgs(); len(pk) != 1 || pk[0] != (patch.Pkg{Name: "openssl", Arch: "amd64", Version: "3.0.2-0ubuntu1.16"}) {
		t.Fatalf("Pkgs() = %+v", pk)
	}
	if d, err := jobsig.SoakDuration(got.Soak); err != nil || d != 15*time.Minute {
		t.Fatalf("SoakDuration(%q) = %v, %v", got.Soak, d, err)
	}
}

func TestNotAfterFor(t *testing.T) {
	cases := []struct {
		soak time.Duration
		want time.Duration
	}{
		{0, time.Hour},
		{15 * time.Minute, time.Hour + 15*time.Minute},
		{23 * time.Hour, 24 * time.Hour},
		{30 * time.Hour, 24 * time.Hour},
		{-time.Hour, time.Hour},
	}
	for _, tc := range cases {
		if got := jobsig.NotAfterFor(specIssuedAt, tc.soak).Sub(specIssuedAt); got != tc.want {
			t.Errorf("NotAfterFor(soak %s) = issued + %s, want + %s", tc.soak, got, tc.want)
		}
	}
}

func TestSignWithMalformedKeyDoesNotPanic(t *testing.T) {
	if sig := jobsig.Sign(nil, []byte(specDoc)); sig != nil {
		t.Fatalf("Sign(nil key) = %x, want nil", sig)
	}
}

func TestParseRejectsCaseVariantsAndDuplicateKeys(t *testing.T) {
	cases := []struct{ name, doc string }{
		{"case variant key", strings.Replace(specDoc, `"machine_id"`, `"Machine_ID"`, 1)},
		{"case variant nested key", strings.Replace(specDoc, `"internal_only"`, `"Internal_Only"`, 1)},
		{"duplicate key", strings.Replace(specDoc, `"plan":42`, `"plan":42,"plan":43`, 1)},
		{"duplicate machine_id", strings.Replace(specDoc, `"plan":42`, `"plan":42,"machine_id":"other"`, 1)},
		{"duplicate differing case", strings.Replace(specDoc, `"plan":42`, `"plan":42,"PLAN":43`, 1)},
	}
	for _, tc := range cases {
		if _, err := jobsig.Parse([]byte(tc.doc)); err == nil {
			t.Errorf("Parse accepted %s", tc.name)
		}
	}
}

// A job document must be a JSON object; any other top-level value, null
// included, is malformed.
func TestParseRejectsNonObjectDocuments(t *testing.T) {
	for _, doc := range []string{"null", " null ", "\n\tnull", "[]", "[" + specDoc + "]", `"x"`, "42", "true", "false", "", "   "} {
		if _, err := jobsig.Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q) accepted a non-object document", doc)
		}
	}
	var v struct{}
	if err := jobsig.DecodeStrict([]byte("null"), &v, nil); err == nil {
		t.Error("DecodeStrict(null) = nil, want an error")
	}
	if err := jobsig.DecodeStrict([]byte(" \r\n{}"), &v, nil); err != nil {
		t.Errorf("DecodeStrict(object after whitespace) = %v, want nil", err)
	}
}

func TestCheckMoreRejections(t *testing.T) {
	const check = `{"kind":"http","url":"http://127.0.0.1/health"}`
	cases := []struct{ name, doc string }{
		{"uppercase hex id", strings.Replace(specDoc, specJobID, strings.ToUpper(specJobID), 1)},
		{"short id", strings.Replace(specDoc, specJobID, specJobID[:31], 1)},
		{"path in id", strings.Replace(specDoc, specJobID, "../../../../etc/passwd0123456789", 1)},
		{"lifetime above 24h", strings.Replace(specDoc, `"not_after":"2026-12-19T12:00:00Z"`, `"not_after":"2026-12-20T10:00:01Z"`, 1)},
		{"both source flags", strings.Replace(specDoc, `"sources":{"internal_only":true}`, `"sources":{"internal_only":true,"allow_external":true}`, 1)},
		{"empty soak", strings.Replace(specDoc, `"soak":"15m"`, `"soak":""`, 1)},
		{"unspecified address", strings.Replace(specDoc, check, `{"kind":"port","addr":"0.0.0.0:80"}`, 1)},
		{"port zero", strings.Replace(specDoc, check, `{"kind":"port","addr":"localhost:0"}`, 1)},
		{"url with user info", strings.Replace(specDoc, `"http://127.0.0.1/health"`, `"http://user:pw@127.0.0.1/health"`, 1)},
		{"ftp url", strings.Replace(specDoc, `"http://127.0.0.1/health"`, `"ftp://127.0.0.1/health"`, 1)},
		{"argv on a unit check", strings.Replace(specDoc, check, `{"kind":"unit","unit":"nginx.service","argv":["sh"]}`, 1)},
		{"unit with option", strings.Replace(specDoc, check, `{"kind":"unit","unit":"--now"}`, 1)},
		{"error_rate above 100", strings.Replace(specDoc, check, `{"kind":"error_rate","url":"http://127.0.0.1/health","max_pct":101}`, 1)},
		{"name arch suffix differs", strings.Replace(specDoc, `"name":"openssl"`, `"name":"openssl:i386"`, 1)},
		{"empty arch", strings.Replace(specDoc, `"arch":"amd64"`, `"arch":""`, 1)},
	}
	for _, tc := range cases {
		if tc.doc == specDoc {
			t.Fatalf("%s: test setup did not change the document", tc.name)
		}
		j, err := jobsig.Parse([]byte(tc.doc))
		if err == nil {
			err = jobsig.Check(j, specMachineID, specNow, nil)
		}
		if err == nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
}

func TestCheckAcceptsIPv6LoopbackAndArchSuffix(t *testing.T) {
	doc := strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`,
		`{"kind":"port","addr":"[::1]:8080"},{"kind":"http","url":"https://[::1]:8443/health","insecure":true}`, 1)
	doc = strings.Replace(doc, `"name":"openssl"`, `"name":"openssl:amd64"`, 1)
	j, err := jobsig.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := jobsig.Check(j, specMachineID, specNow, nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestReasonKeysAndSilentRefusals(t *testing.T) {
	pub, priv, _ := jobsig.GenerateKey()
	other, _, _ := jobsig.GenerateKey()
	sig := jobsig.Sign(priv, []byte(specDoc))
	if err := jobsig.Verify(pub, []byte(specDoc), sig); err != nil {
		t.Fatal(err)
	}
	err := jobsig.Verify(other, []byte(specDoc), sig)
	if !jobsig.Silent(err) || jobsig.Reason(err) != jobsig.ReasonSignature {
		t.Errorf("bad signature: Silent=%v Reason=%q, want silent %q", jobsig.Silent(err), jobsig.Reason(err), jobsig.ReasonSignature)
	}

	j := mustParse(t, specDoc)
	cases := []struct {
		name   string
		err    error
		key    string
		silent bool
	}{
		{"machine id", jobsig.Check(j, "other", specNow, nil), jobsig.ReasonMachine, true},
		{"replayed", jobsig.Check(j, specMachineID, specNow, map[string]bool{specJobID: true}), jobsig.ReasonReplayed, false},
		{"expired", jobsig.Check(j, specMachineID, specNotAfter, nil), jobsig.ReasonExpired, false},
		{"future", jobsig.Check(j, specMachineID, specIssuedAt.Add(-time.Hour), nil), jobsig.ReasonNotYet, false},
	}
	for _, tc := range cases {
		if tc.err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if got := jobsig.Reason(tc.err); got != tc.key {
			t.Errorf("%s: Reason = %q, want %q", tc.name, got, tc.key)
		}
		if jobsig.Silent(tc.err) != tc.silent {
			t.Errorf("%s: Silent = %v, want %v", tc.name, !tc.silent, tc.silent)
		}
		if !errors.Is(tc.err, &jobsig.Error{Key: tc.key}) {
			t.Errorf("%s: errors.Is(err, Error{Key: %q}) = false", tc.name, tc.key)
		}
	}

	cmd := mustParse(t, strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"command","argv":["id"]}`, 1))
	if got := jobsig.Reason(jobsig.Check(cmd, specMachineID, specNow, nil)); got != patch.ReasonCheckNotAllowed {
		t.Errorf("command check: Reason = %q, want %q", got, patch.ReasonCheckNotAllowed)
	}
	if _, err := jobsig.Parse([]byte("{")); jobsig.Reason(err) != jobsig.ReasonMalformed || jobsig.Silent(err) {
		t.Errorf("malformed: Reason = %q", jobsig.Reason(err))
	}
}
