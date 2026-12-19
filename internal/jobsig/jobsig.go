// Package jobsig signs and checks scve server jobs (review-input/m3-patch.md,
// M3b "Jobs and signing").
//
// The server signs the exact bytes of a job document with its Ed25519 key and
// sends those bytes with the signature. The agent verifies the received bytes
// with the pinned public key before parsing them; nothing is re-encoded.
// Parse decodes strictly and Check applies every acceptance rule except the
// signature and the local allow_patch switch.
//
// The package is pure logic: no files, no network, no clock of its own.
package jobsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/patch"
)

// Schema is the only job schema this version understands.
const Schema = "scve.job/v1"

const (
	// MaxSkew is how far issued_at may be in the agent's future.
	MaxSkew = 5 * time.Minute
	// MaxLifetime is the longest allowed not_after - issued_at.
	MaxLifetime = 24 * time.Hour
	// Grace is added to the soak time to get not_after.
	Grace = time.Hour
	// SeenKeep is how long a job id stays in the agent's replay list after
	// its not_after.
	SeenKeep = 7 * 24 * time.Hour
)

// Reason keys reported by the agent with a refused job. Target and check
// failures reuse the M3a keys, which already exist in the locales.
// ReasonSignature and ReasonMachine are never reported to the server (the
// agent only logs them, see Silent). ReasonAllowPatch is set by the agent
// itself when its local allow_patch is off; Check does not use it.
const (
	ReasonSignature  = "job.reason.signature"
	ReasonMachine    = "job.reason.machine-id"
	ReasonMalformed  = "job.reason.malformed"
	ReasonSchema     = "job.reason.schema"
	ReasonID         = "job.reason.id"
	ReasonReplayed   = "job.reason.replayed"
	ReasonNotYet     = "job.reason.not-yet-valid"
	ReasonExpired    = "job.reason.expired"
	ReasonLifetime   = "job.reason.lifetime"
	ReasonSources    = "job.reason.sources"
	ReasonSoak       = "job.reason.soak"
	ReasonNoTargets  = patch.ReasonNoTargets
	ReasonTarget     = patch.ReasonInvalidTarget
	ReasonCheck      = patch.ReasonCheckNotAllowed
	ReasonAllowPatch = "job.reason.allow-patch-off"
)

// Error is a refusal with an i18n reason key and a short detail that never
// contains secrets.
type Error struct {
	Key    string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Key
	}
	return e.Key + ": " + e.Detail
}

// Is lets errors.Is(err, &Error{Key: k}) match on the key alone.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Key == e.Key && (t.Detail == "" || t.Detail == e.Detail)
}

func fail(key, format string, args ...any) error {
	return &Error{Key: key, Detail: fmt.Sprintf(format, args...)}
}

// Reason returns the reason key of err, or ReasonMalformed when err is not an
// *Error.
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Key
	}
	return ReasonMalformed
}

// Silent reports whether a refusal must not be reported to the server
// (signature or machine id failure: only logged locally).
func Silent(err error) bool {
	k := Reason(err)
	return k == ReasonSignature || k == ReasonMachine
}

// Target is one exact package version of a job.
type Target struct {
	Name    string `json:"name"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
}

// Sources only selects among the host's own repositories; the server can
// never name a repository.
type Sources struct {
	InternalOnly  bool `json:"internal_only"`
	AllowExternal bool `json:"allow_external,omitempty"`
}

// Job is the signed instruction for one host of one plan.
type Job struct {
	Schema    string        `json:"schema"`
	ID        string        `json:"id"`
	MachineID string        `json:"machine_id"`
	Plan      int64         `json:"plan"`
	IssuedAt  time.Time     `json:"issued_at"`
	NotAfter  time.Time     `json:"not_after"`
	Targets   []Target      `json:"targets"`
	Sources   Sources       `json:"sources"`
	Checks    []patch.Check `json:"checks,omitempty"`
	Soak      string        `json:"soak"`
}

// Envelope is what the server sends: base64 of the document bytes and of
// the signature (encoding/json encodes []byte as standard base64).
type Envelope struct {
	Job []byte `json:"job"`
	Sig []byte `json:"sig"`
}

// jobKeys are the only object keys a job document may contain, compared
// exactly (encoding/json alone would accept "Machine_ID").
var jobKeys = map[string]bool{
	"schema": true, "id": true, "machine_id": true, "plan": true, "issued_at": true, "not_after": true,
	"targets": true, "sources": true, "checks": true, "soak": true,
	"name": true, "arch": true, "version": true,
	"internal_only": true, "allow_external": true,
	"kind": true, "unit": true, "addr": true, "url": true, "insecure": true, "max_pct": true, "argv": true,
}

// GenerateKey creates a new server signing key.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Sign signs the exact document bytes. It returns nil for a malformed key.
func Sign(priv ed25519.PrivateKey, doc []byte) []byte {
	if len(priv) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.Sign(priv, doc)
}

// Verify checks sig over the exact received bytes. Malformed keys and
// signatures are errors, never panics.
func Verify(pub ed25519.PublicKey, doc, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fail(ReasonSignature, "public key has %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	if len(sig) != ed25519.SignatureSize {
		return fail(ReasonSignature, "signature has %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, doc, sig) {
		return &Error{Key: ReasonSignature, Detail: "signature does not verify"}
	}
	return nil
}

// NewID returns a random 128-bit job id in lowercase hex.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NotAfterFor returns issue time + soak + 1 h, at most issue time + 24 h.
func NotAfterFor(issued time.Time, soak time.Duration) time.Time {
	if soak < 0 {
		soak = 0
	}
	life := soak + Grace
	if life > MaxLifetime || life < 0 {
		life = MaxLifetime
	}
	return issued.Add(life)
}

// Encode returns the document bytes the server signs and stores.
func Encode(j Job) ([]byte, error) {
	return json.Marshal(j)
}

// Parse decodes a job document strictly: unknown or differently-cased
// fields, duplicate keys, malformed JSON and trailing data are errors.
func Parse(doc []byte) (Job, error) {
	var j Job
	if err := DecodeStrict(doc, &j, jobKeys); err != nil {
		return Job{}, &Error{Key: ReasonMalformed, Detail: err.Error()}
	}
	return j, nil
}

// CheckMachine reads only the machine_id of a verified document, leniently
// (unknown fields, other schemas), and returns a silent ReasonMachine error
// unless it names machineID. The agent calls it before Parse and Check so a
// document for another machine is never reported, even when it is malformed
// or of an unknown schema.
func CheckMachine(doc []byte, machineID string) error {
	if machineID == "" {
		return &Error{Key: ReasonMachine, Detail: "machine id does not match"}
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(doc, &obj) != nil {
		return &Error{Key: ReasonMachine, Detail: "machine id does not match"}
	}
	raw, ok := obj["machine_id"]
	var mid string
	if !ok || json.Unmarshal(raw, &mid) != nil || mid != machineID {
		return &Error{Key: ReasonMachine, Detail: "machine id does not match"}
	}
	return nil
}

// Check applies the acceptance rules of M3b to a parsed (and already
// verified) job. seen is the agent's replay list; nil means empty.
//
// The machine id is checked first: a job for another machine is never
// reported, whatever else is wrong with it (rule added after the first M3b
// review).
func Check(job Job, machineID string, now time.Time, seen map[string]bool) error {
	if machineID == "" || job.MachineID != machineID {
		return &Error{Key: ReasonMachine, Detail: "machine id does not match"}
	}
	if job.Schema != Schema {
		return fail(ReasonSchema, "unknown schema %q", job.Schema)
	}
	if !ValidID(job.ID) {
		return fail(ReasonID, "job id must be 32 lowercase hex characters")
	}
	if seen[job.ID] {
		return fail(ReasonReplayed, "job %s was already received", job.ID)
	}
	if job.IssuedAt.IsZero() || job.NotAfter.IsZero() || !job.IssuedAt.Before(job.NotAfter) {
		return fail(ReasonLifetime, "issued_at must be before not_after")
	}
	if job.NotAfter.Sub(job.IssuedAt) > MaxLifetime {
		return fail(ReasonLifetime, "job is valid for %s, at most %s", job.NotAfter.Sub(job.IssuedAt), MaxLifetime)
	}
	if job.IssuedAt.After(now.Add(MaxSkew)) {
		return fail(ReasonNotYet, "issued_at %s is more than %s ahead", job.IssuedAt.UTC().Format(time.RFC3339), MaxSkew)
	}
	if !now.Before(job.NotAfter) {
		return fail(ReasonExpired, "not_after %s has passed", job.NotAfter.UTC().Format(time.RFC3339))
	}
	if job.Sources.InternalOnly && job.Sources.AllowExternal {
		return fail(ReasonSources, "internal_only and allow_external are both set")
	}
	if _, err := SoakDuration(job.Soak); err != nil {
		return err
	}
	if len(job.Targets) == 0 {
		return &Error{Key: ReasonNoTargets}
	}
	for _, t := range job.Targets {
		if err := ValidateTarget(t); err != nil {
			return err
		}
	}
	for i, c := range job.Checks {
		if err := ValidateCheck(c); err != nil {
			var e *Error
			if errors.As(err, &e) {
				return &Error{Key: e.Key, Detail: fmt.Sprintf("check #%d: %s", i+1, e.Detail)}
			}
			return err
		}
	}
	return nil
}

// ValidID reports whether id is a random 128-bit id in lowercase hex.
func ValidID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SoakDuration parses a soak time: a non-negative Go duration such as "15m".
func SoakDuration(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || s == "" {
		return 0, fail(ReasonSoak, "invalid soak %q", s)
	}
	if d < 0 {
		return 0, fail(ReasonSoak, "negative soak %q", s)
	}
	return d, nil
}

// Pkgs returns the targets for patch.Request.
func (j Job) Pkgs() []patch.Pkg {
	out := make([]patch.Pkg, 0, len(j.Targets))
	for _, t := range j.Targets {
		out = append(out, patch.Pkg{Name: t.Name, Arch: t.Arch, Version: t.Version})
	}
	return out
}

// ValidateTarget applies the M3a target rule (name, arch and version safe
// for a command line; a name suffix ":arch" must equal arch).
func ValidateTarget(t Target) error {
	name, arch := t.Name, t.Arch
	if n, a, ok := strings.Cut(name, ":"); ok {
		if arch == "" {
			arch = a
		} else if a != arch {
			return fail(ReasonTarget, "%q=%q (%q)", t.Name, t.Version, t.Arch)
		}
		name = n
	}
	if !patch.ValidName(name) || !patch.ValidName(arch) || strings.Contains(arch, ":") || !patch.ValidName(t.Version) {
		return fail(ReasonTarget, "%q=%q (%q)", t.Name, t.Version, t.Arch)
	}
	return nil
}

// ValidateCheck accepts only server checks: unit, port, http and error_rate
// on loopback ("localhost" or a loopback address). A command check is never
// accepted from a server (policy save and agent).
//
// This is stricter than M3a, which also allows the host's own addresses: a
// policy applies to many hosts, so a host-specific address cannot be right,
// and this package does no I/O. The M3a engine validates again in Apply.
func ValidateCheck(c patch.Check) error {
	bad := func(format string, args ...any) error {
		return &Error{Key: ReasonCheck, Detail: fmt.Sprintf("%q: ", c.Kind) + fmt.Sprintf(format, args...)}
	}
	if len(c.Argv) > 0 && c.Kind != "command" {
		return bad("argv is only for local command checks")
	}
	switch c.Kind {
	case "unit":
		if !patch.ValidUnit(c.Unit) {
			return bad("invalid unit %q", c.Unit)
		}
	case "port":
		host, port, err := net.SplitHostPort(c.Addr)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) {
			return bad("invalid address %q", c.Addr)
		}
		if !loopback(host) {
			return bad("address %q is not local", c.Addr)
		}
	case "http", "error_rate":
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return bad("invalid URL %q", patch.PublicURL(c.URL))
		}
		if u.User != nil || !loopback(u.Hostname()) {
			return bad("URL %q is not local", patch.PublicURL(c.URL))
		}
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return bad("invalid URL %q", patch.PublicURL(c.URL))
			}
		}
		if c.Kind == "error_rate" && !(c.MaxPct >= 0 && c.MaxPct <= 100) {
			return bad("threshold %v%% is outside 0-100", c.MaxPct)
		}
	case "command":
		return bad("command checks come only from the host's local file")
	default:
		return bad("unknown check kind")
	}
	return nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().WithZone("").IsLoopback()
}

// DecodeStrict decodes exactly one JSON object into v. It rejects empty
// input, a top-level value that is not an object (null, arrays, strings,
// numbers, booleans), malformed JSON, unknown fields, trailing data, and
// object keys that repeat (also differing only in case). When allowed is not
// nil, every object key must be one of them, compared exactly.
func DecodeStrict(data []byte, v any, allowed map[string]bool) error {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return errors.New("empty document")
	}
	if trimmed[0] != '{' {
		return errors.New("the document must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if err == io.EOF {
			return errors.New("empty document")
		}
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return checkKeys(data, allowed)
}

// checkKeys walks the token stream and checks the keys of every object.
func checkKeys(data []byte, allowed map[string]bool) error {
	type frame struct {
		obj     bool
		wantKey bool
		keys    []string
	}
	var stack []*frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].obj {
			stack[n-1].wantKey = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].wantKey {
			top := stack[n-1]
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			k, ok := tok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if allowed != nil && !allowed[k] {
				return fmt.Errorf("unknown field %q", k)
			}
			for _, prev := range top.keys {
				if strings.EqualFold(prev, k) {
					return fmt.Errorf("duplicate field %q", k)
				}
			}
			top.keys = append(top.keys, k)
			top.wantKey = false
			continue
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{obj: true, wantKey: true})
			case '[':
				stack = append(stack, &frame{})
			case ']', '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				valueDone()
			}
			continue
		}
		valueDone()
	}
}
