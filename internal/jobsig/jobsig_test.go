package jobsig_test

// Unit tests for internal/jobsig (review-input/m3-patch.md, M3b).
//
// Expected package contract (simplest signatures matching the M3b Go layout):
//
//   package jobsig
//
//   type Job struct {
//       Schema    string    `json:"schema"`
//       ID        string    `json:"id"`
//       MachineID string    `json:"machine_id"`
//       Plan      int64     `json:"plan"`
//       IssuedAt  time.Time `json:"issued_at"`
//       NotAfter  time.Time `json:"not_after"`
//       Targets   []struct {
//           Name    string `json:"name"`
//           Arch    string `json:"arch"`
//           Version string `json:"version"`
//       } `json:"targets"` // (or named Target struct with the same json tags)
//       Sources struct {
//           InternalOnly  bool `json:"internal_only"`
//           AllowExternal bool `json:"allow_external,omitempty"`
//       } `json:"sources"` // (or named Sources struct with the same json tags)
//       Checks []patch.Check `json:"checks,omitempty"`
//       Soak   string        `json:"soak"`
//   }
//
//   func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error)
//   func Sign(priv ed25519.PrivateKey, doc []byte) []byte
//   func Verify(pub ed25519.PublicKey, doc, sig []byte) error
//   func Parse(doc []byte) (Job, error)
//   func Check(job Job, machineID string, now time.Time, seen map[string]bool) error
//
// Contract notes:
// - Verify checks len(pub) == ed25519.PublicKeySize and len(sig) == ed25519.SignatureSize
//   before calling ed25519.Verify so malformed keys/signatures return an error and never panic.
// - Verify operates on the exact received document bytes (no canonical re-encoding).
// - Parse decodes JSON strictly (DisallowUnknownFields, rejects malformed JSON and trailing data).
// - Check validates:
//     * Schema == "scve.job/v1"
//     * ID != "" and !seen[job.ID] (nil seen map is allowed)
//     * MachineID != "" and MachineID == machineID
//     * !IssuedAt.IsZero(), !NotAfter.IsZero(), IssuedAt.Before(NotAfter)
//     * IssuedAt <= now + 5m (clock skew inclusive) and now < NotAfter (strictly before)
//     * Targets non-empty, each with valid package name, arch and version (M3a rules)
//     * Checks: only unit, port (loopback/host-local), http (loopback/host-local),
//       error_rate (loopback/host-local, 0..100); never command
//     * Soak is a valid non-negative Go duration (e.g. "15m")

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/kwl3434/scve/internal/jobsig"
)

const (
	specMachineID = "machine-pay-web-02"
	specJobID     = "0123456789abcdef0123456789abcdef"

	// Example job document from review-input/m3-patch.md (M3b — Jobs and signing).
	specDoc = `{"schema":"scve.job/v1","id":"` + specJobID + `","machine_id":"` + specMachineID + `","plan":42,` +
		`"issued_at":"2026-12-19T10:00:00Z","not_after":"2026-12-19T12:00:00Z",` +
		`"targets":[{"name":"openssl","arch":"amd64","version":"3.0.2-0ubuntu1.16"}],` +
		`"sources":{"internal_only":true},` +
		`"checks":[{"kind":"http","url":"http://127.0.0.1/health"}],` +
		`"soak":"15m"}`
)

var (
	specIssuedAt = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	specNotAfter = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	specNow      = time.Date(2026, 12, 19, 10, 30, 0, 0, time.UTC)
)

func mustParse(t *testing.T, doc string) jobsig.Job {
	t.Helper()
	j, err := jobsig.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse failed unexpectedly: %v\ndoc: %s", err, doc)
	}
	return j
}

func TestGenerateKey(t *testing.T) {
	pub1, priv1, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	if len(pub1) != ed25519.PublicKeySize {
		t.Fatalf("len(pub) = %d, want %d", len(pub1), ed25519.PublicKeySize)
	}
	if len(priv1) != ed25519.PrivateKeySize {
		t.Fatalf("len(priv) = %d, want %d", len(priv1), ed25519.PrivateKeySize)
	}

	pub2, _, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatalf("second GenerateKey() error: %v", err)
	}
	if bytes.Equal(pub1, pub2) {
		t.Fatal("two GenerateKey calls produced identical public keys")
	}
}

func TestSignVerifyValidAndExactBytes(t *testing.T) {
	pub, priv, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}

	// Standard spec document.
	doc := []byte(specDoc)
	sig := jobsig.Sign(priv, doc)
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("len(sig) = %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if err := jobsig.Verify(pub, doc, sig); err != nil {
		t.Fatalf("Verify valid doc failed: %v", err)
	}

	// Non-canonical spacing and key order must verify over the exact received bytes
	// without requiring canonical re-encoding.
	oddDoc := []byte("{\n  \"soak\": \"15m\",\n  \"checks\": [ { \"url\": \"http://127.0.0.1/health\" , \"kind\": \"http\" } ],\n" +
		"  \"sources\": { \"internal_only\": true },\n" +
		"  \"targets\": [ { \"version\": \"3.0.2-0ubuntu1.16\", \"arch\": \"amd64\", \"name\": \"openssl\" } ],\n" +
		"  \"not_after\": \"2026-12-19T12:00:00Z\",\n  \"issued_at\": \"2026-12-19T10:00:00Z\",\n" +
		"  \"plan\": 42,\n  \"machine_id\": \"" + specMachineID + "\",\n" +
		"  \"id\": \"" + specJobID + "\",\n  \"schema\": \"scve.job/v1\"\n}")
	oddSig := jobsig.Sign(priv, oddDoc)
	if err := jobsig.Verify(pub, oddDoc, oddSig); err != nil {
		t.Fatalf("Verify non-canonical doc failed: %v", err)
	}

	j, err := jobsig.Parse(oddDoc)
	if err != nil {
		t.Fatalf("Parse non-canonical doc failed: %v", err)
	}
	if err := jobsig.Check(j, specMachineID, specNow, nil); err != nil {
		t.Fatalf("Check non-canonical doc failed: %v", err)
	}
}

func TestVerifyRejectsTamperingAndWrongKeys(t *testing.T) {
	pub1, priv1, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	pub2, _, err := jobsig.GenerateKey()
	if err != nil {
		t.Fatalf("second GenerateKey() error: %v", err)
	}

	doc := []byte(specDoc)
	sig := jobsig.Sign(priv1, doc)

	t.Run("tampered byte in payload", func(t *testing.T) {
		tampered := bytes.Replace(doc, []byte(`"plan":42`), []byte(`"plan":43`), 1)
		if bytes.Equal(tampered, doc) {
			t.Fatal("test setup error: payload was not modified")
		}
		if err := jobsig.Verify(pub1, tampered, sig); err == nil {
			t.Fatal("Verify accepted tampered document")
		}
	})

	t.Run("tampered whitespace byte", func(t *testing.T) {
		tampered := append(append([]byte{}, doc...), ' ')
		if err := jobsig.Verify(pub1, tampered, sig); err == nil {
			t.Fatal("Verify accepted document with appended whitespace")
		}
	})

	t.Run("tampered signature byte", func(t *testing.T) {
		badSig := append([]byte{}, sig...)
		badSig[0] ^= 0x01
		if err := jobsig.Verify(pub1, doc, badSig); err == nil {
			t.Fatal("Verify accepted tampered signature")
		}
	})

	t.Run("wrong public key", func(t *testing.T) {
		if err := jobsig.Verify(pub2, doc, sig); err == nil {
			t.Fatal("Verify accepted signature under wrong key")
		}
	})

	// Must return an error and never panic on invalid key or signature lengths.
	keyCases := []struct {
		name string
		pub  ed25519.PublicKey
	}{
		{"nil key", nil},
		{"empty key", ed25519.PublicKey{}},
		{"truncated 31-byte key", pub1[:ed25519.PublicKeySize-1]},
		{"oversized 33-byte key", append(append([]byte{}, pub1...), 0)},
	}
	for _, tc := range keyCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := jobsig.Verify(tc.pub, doc, sig); err == nil {
				t.Fatalf("Verify accepted %s", tc.name)
			}
		})
	}

	sigCases := []struct {
		name string
		sig  []byte
	}{
		{"nil sig", nil},
		{"empty sig", []byte{}},
		{"truncated 63-byte sig", sig[:ed25519.SignatureSize-1]},
		{"oversized 65-byte sig", append(append([]byte{}, sig...), 0)},
	}
	for _, tc := range sigCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := jobsig.Verify(pub1, doc, tc.sig); err == nil {
				t.Fatalf("Verify accepted %s", tc.name)
			}
		})
	}
}

func TestParseValidAndStrictJSON(t *testing.T) {
	j := mustParse(t, specDoc)
	if j.Schema != "scve.job/v1" {
		t.Errorf("Schema = %q, want %q", j.Schema, "scve.job/v1")
	}
	if j.ID != specJobID {
		t.Errorf("ID = %q, want %q", j.ID, specJobID)
	}
	if j.MachineID != specMachineID {
		t.Errorf("MachineID = %q, want %q", j.MachineID, specMachineID)
	}
	if j.Plan != 42 {
		t.Errorf("Plan = %d, want 42", j.Plan)
	}
	if !j.IssuedAt.Equal(specIssuedAt) {
		t.Errorf("IssuedAt = %v, want %v", j.IssuedAt, specIssuedAt)
	}
	if !j.NotAfter.Equal(specNotAfter) {
		t.Errorf("NotAfter = %v, want %v", j.NotAfter, specNotAfter)
	}
	if len(j.Targets) != 1 || j.Targets[0].Name != "openssl" || j.Targets[0].Arch != "amd64" || j.Targets[0].Version != "3.0.2-0ubuntu1.16" {
		t.Errorf("Targets = %+v, want single openssl/amd64/3.0.2-0ubuntu1.16", j.Targets)
	}
	if !j.Sources.InternalOnly || j.Sources.AllowExternal {
		t.Errorf("Sources = %+v, want InternalOnly=true AllowExternal=false", j.Sources)
	}
	if len(j.Checks) != 1 || j.Checks[0].Kind != "http" || j.Checks[0].URL != "http://127.0.0.1/health" {
		t.Errorf("Checks = %+v, want single http check", j.Checks)
	}
	if j.Soak != "15m" {
		t.Errorf("Soak = %q, want %q", j.Soak, "15m")
	}

	// allow_external is permitted in sources.
	extDoc := strings.Replace(specDoc, `"sources":{"internal_only":true}`, `"sources":{"internal_only":false,"allow_external":true}`, 1)
	extJob := mustParse(t, extDoc)
	if extJob.Sources.InternalOnly || !extJob.Sources.AllowExternal {
		t.Errorf("Sources = %+v, want InternalOnly=false AllowExternal=true", extJob.Sources)
	}

	rejectCases := []struct {
		name string
		doc  string
	}{
		{
			name: "empty input",
			doc:  "",
		},
		{
			name: "malformed json",
			doc:  `{"schema":"scve.job/v1"`,
		},
		{
			name: "unknown top-level field",
			doc:  strings.Replace(specDoc, `"plan":42`, `"plan":42,"extra":true`, 1),
		},
		{
			name: "unknown sources.repos field",
			doc:  strings.Replace(specDoc, `"sources":{"internal_only":true}`, `"sources":{"internal_only":true,"repos":["https://evil.example/apt"]}`, 1),
		},
		{
			name: "unknown check.local field",
			doc:  strings.Replace(specDoc, `"kind":"http"`, `"kind":"http","local":true`, 1),
		},
		{
			name: "unknown target field",
			doc:  strings.Replace(specDoc, `"arch":"amd64"`, `"arch":"amd64","repo":"evil"`, 1),
		},
		{
			name: "trailing garbage token",
			doc:  specDoc + " x",
		},
		{
			name: "trailing second json object",
			doc:  specDoc + `{}`,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := jobsig.Parse([]byte(tc.doc)); err == nil {
				t.Fatalf("Parse accepted %s", tc.name)
			}
		})
	}
}

func TestCheckValidCases(t *testing.T) {
	j := mustParse(t, specDoc)
	if err := jobsig.Check(j, specMachineID, specNow, nil); err != nil {
		t.Fatalf("Check valid job failed: %v", err)
	}
	if err := jobsig.Check(j, specMachineID, specNow, map[string]bool{"different-id": true}); err != nil {
		t.Fatalf("Check valid job with unrelated seen entry failed: %v", err)
	}

	// All allowed server check kinds (unit, loopback port, loopback http, loopback error_rate).
	allChecksDoc := strings.Replace(specDoc,
		`"checks":[{"kind":"http","url":"http://127.0.0.1/health"}]`,
		`"checks":[`+
			`{"kind":"unit","unit":"nginx.service"},`+
			`{"kind":"port","addr":"127.0.0.1:8080"},`+
			`{"kind":"port","addr":"localhost:443"},`+
			`{"kind":"http","url":"http://127.0.0.1/health"},`+
			`{"kind":"error_rate","url":"http://localhost:8080/ready","max_pct":5}`+
			`]`, 1)
	if err := jobsig.Check(mustParse(t, allChecksDoc), specMachineID, specNow, nil); err != nil {
		t.Fatalf("Check with valid server checks failed: %v", err)
	}
}

func TestCheckClockSkewAndExpiryBoundaries(t *testing.T) {
	// Spec example: issued_at = 2026-12-19T10:00:00Z, not_after = 2026-12-19T12:00:00Z.
	j := mustParse(t, specDoc)

	cases := []struct {
		name    string
		now     time.Time
		wantErr bool
	}{
		{
			name:    "issued_at == now + 5m00s (max skew accepted)",
			now:     specIssuedAt.Add(-5 * time.Minute), // 09:55:00Z
			wantErr: false,
		},
		{
			name:    "issued_at == now + 5m01s (beyond skew rejected)",
			now:     specIssuedAt.Add(-5*time.Minute - time.Second), // 09:54:59Z
			wantErr: true,
		},
		{
			name:    "now == issued_at",
			now:     specIssuedAt,
			wantErr: false,
		},
		{
			name:    "now == not_after - 1s (accepted)",
			now:     specNotAfter.Add(-time.Second), // 11:59:59Z
			wantErr: false,
		},
		{
			name:    "now == not_after exactly (expired, rejected)",
			now:     specNotAfter, // 12:00:00Z
			wantErr: true,
		},
		{
			name:    "now > not_after (expired, rejected)",
			now:     specNotAfter.Add(time.Second), // 12:00:01Z
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := jobsig.Check(j, specMachineID, tc.now, nil)
			if tc.wantErr && err == nil {
				t.Fatalf("Check(%s) = nil, want error", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Check(%s) = %v, want nil", tc.name, err)
			}
		})
	}
}

func TestCheckRejections(t *testing.T) {
	base := mustParse(t, specDoc)

	t.Run("wrong machine id", func(t *testing.T) {
		if err := jobsig.Check(base, "other-machine", specNow, nil); err == nil {
			t.Fatal("Check accepted wrong machine id")
		}
		if err := jobsig.Check(base, "", specNow, nil); err == nil {
			t.Fatal("Check accepted empty expected machine id")
		}
	})

	t.Run("replayed id", func(t *testing.T) {
		seen := map[string]bool{specJobID: true}
		if err := jobsig.Check(base, specMachineID, specNow, seen); err == nil {
			t.Fatal("Check accepted replayed job id")
		}
	})

	docCases := []struct {
		name string
		doc  string
	}{
		{
			name: "unknown schema",
			doc:  strings.Replace(specDoc, `"scve.job/v1"`, `"scve.job/v2"`, 1),
		},
		{
			name: "empty schema",
			doc:  strings.Replace(specDoc, `"scve.job/v1"`, `""`, 1),
		},
		{
			name: "empty job id",
			doc:  strings.Replace(specDoc, specJobID, "", 1),
		},
		{
			name: "not_after before issued_at",
			doc:  strings.Replace(specDoc, `"not_after":"2026-12-19T12:00:00Z"`, `"not_after":"2026-12-19T09:00:00Z"`, 1),
		},
		{
			name: "not_after equal to issued_at",
			doc:  strings.Replace(specDoc, `"not_after":"2026-12-19T12:00:00Z"`, `"not_after":"2026-12-19T10:00:00Z"`, 1),
		},
		{
			name: "command check present",
			doc:  strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"command","argv":["sh","-c","id"]}`, 1),
		},
		{
			name: "command check alongside valid check",
			doc:  strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"http","url":"http://127.0.0.1/health"},{"kind":"command","argv":["sh"]}`, 1),
		},
		{
			name: "unknown check kind",
			doc:  strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"exec","unit":"foo"}`, 1),
		},
		{
			name: "non-local port check",
			doc:  strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"port","addr":"192.0.2.5:80"}`, 1),
		},
		{
			name: "non-local http hostname check",
			doc:  strings.Replace(specDoc, `"http://127.0.0.1/health"`, `"http://example.com/health"`, 1),
		},
		{
			name: "non-local http ip check",
			doc:  strings.Replace(specDoc, `"http://127.0.0.1/health"`, `"http://192.0.2.5/health"`, 1),
		},
		{
			name: "non-local error_rate check",
			doc:  strings.Replace(specDoc, `{"kind":"http","url":"http://127.0.0.1/health"}`, `{"kind":"error_rate","url":"http://192.0.2.5/health","max_pct":1}`, 1),
		},
		{
			name: "empty targets",
			doc:  strings.Replace(specDoc, `[{"name":"openssl","arch":"amd64","version":"3.0.2-0ubuntu1.16"}]`, `[]`, 1),
		},
		{
			name: "target name with leading dash",
			doc:  strings.Replace(specDoc, `"name":"openssl"`, `"name":"-evil"`, 1),
		},
		{
			name: "target version with shell metacharacters",
			doc:  strings.Replace(specDoc, `"3.0.2-0ubuntu1.16"`, `"1.0;id"`, 1),
		},
		{
			name: "invalid soak duration",
			doc:  strings.Replace(specDoc, `"soak":"15m"`, `"soak":"forever"`, 1),
		},
		{
			name: "negative soak duration",
			doc:  strings.Replace(specDoc, `"soak":"15m"`, `"soak":"-5m"`, 1),
		},
	}

	for _, tc := range docCases {
		t.Run(tc.name, func(t *testing.T) {
			j, err := jobsig.Parse([]byte(tc.doc))
			if err == nil {
				err = jobsig.Check(j, specMachineID, specNow, nil)
			}
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
