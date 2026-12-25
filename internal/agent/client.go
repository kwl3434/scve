package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Server      string `json:"server"`
	Token       string `json:"token"`
	Fingerprint string `json:"fingerprint"`
	// ServerKey is the server's Ed25519 job signing key (base64), pinned at
	// enrollment. Without it the agent never accepts jobs.
	ServerKey string `json:"server_key,omitempty"`
	// AllowPatch is the local switch that enables jobs (default false). Only
	// this file can turn it on: scve agent enroll --allow-patch or
	// scve agent allow-patch on.
	AllowPatch bool `json:"allow_patch"`
	// AllowRestart is the second local switch on Windows, where an update
	// needs a restart: scve agent allow-restart on.
	AllowRestart bool   `json:"allow_restart,omitempty"`
	Kubeconfig   string `json:"kubeconfig,omitempty"`
	KubeContext  string `json:"kube_context,omitempty"`
	AllowDeploy  bool   `json:"allow_deploy,omitempty"`
	// ImageSources are the registries and repositories, separated by spaces,
	// from which the manager may deploy images besides the repository that a
	// container uses already.
	ImageSources string `json:"image_sources,omitempty"`
}

// PublicKey decodes the pinned server key; ok is false without a valid key.
func (c Config) PublicKey() (ed25519.PublicKey, bool) {
	b, err := base64.StdEncoding.DecodeString(c.ServerKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

var errPin = errors.New("certificate fingerprint mismatch")

type pinned struct {
	*http.Transport
	fingerprint string
}

func HTTPClient(fingerprint string) *http.Client {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if fingerprint != "" {
		// An invalid non-empty pin must never fall back to CA verification.
		digest, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(fingerprint), ":", ""))
		if err == nil && len(digest) == sha256.Size {
			fingerprint = hex.EncodeToString(digest)
		}
		tc.InsecureSkipVerify = true // the exact leaf replaces CA verification
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if err != nil || len(digest) != sha256.Size || len(cs.PeerCertificates) == 0 {
				return errPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !bytes.Equal(sum[:], digest) {
				return errPin
			}
			return nil
		}
	}
	return &http.Client{Transport: pinned{&http.Transport{TLSClientConfig: tc}, fingerprint}, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var errRequest = errors.New("agent request failed")

func validServer(base string) bool {
	u, err := url.Parse(base)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func post(ctx context.Context, c *http.Client, base, path, token string, b []byte) (*http.Response, error) {
	if !validServer(base) {
		return nil, errRequest
	}
	r, e := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/api/v1/agent/"+path, bytes.NewReader(b))
	if e != nil {
		return nil, errRequest
	}
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Encoding", "gzip")
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(r)
}

func Enroll(ctx context.Context, client *http.Client, server, enrollToken, group string) (Config, error) {
	b, _ := json.Marshal(map[string]string{"token": enrollToken, "group": group})
	res, e := post(ctx, client, server, "enroll", "", b)
	if e != nil {
		return Config{}, errRequest
	}
	defer res.Body.Close()
	var reply struct {
		Token     string `json:"token"`
		ServerKey string `json:"server_key"`
	}
	if res.StatusCode/100 != 2 || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply) != nil || reply.Token == "" {
		return Config{}, errRequest
	}
	tr, _ := client.Transport.(pinned)
	c := Config{Server: server, Token: reply.Token, Fingerprint: tr.fingerprint, ServerKey: reply.ServerKey}
	// A server before M3b sends no key (no jobs); a malformed key is an error.
	if _, ok := c.PublicKey(); reply.ServerKey != "" && !ok {
		return Config{}, errRequest
	}
	return c, nil
}

// call sends one JSON request to /api/v1/agent/<path> with the agent token.
// The body, if any, is plain JSON (no gzip).
func call(ctx context.Context, c *http.Client, cfg Config, method, path string, body []byte) (*http.Response, error) {
	if !validServer(cfg.Server) || cfg.Token == "" {
		return nil, errRequest
	}
	if c == nil {
		c = HTTPClient(cfg.Fingerprint)
	} else if cfg.Fingerprint != "" {
		if tr, ok := c.Transport.(pinned); !ok || tr.fingerprint != cfg.Fingerprint {
			c = HTTPClient(cfg.Fingerprint)
		}
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r, e := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.Server, "/")+"/api/v1/agent/"+path, rd)
	if e != nil {
		return nil, errRequest
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "Bearer "+cfg.Token)
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(r)
}

func Send(ctx context.Context, client *http.Client, cfg Config, p Payload) error {
	return send(ctx, client, cfg, p, func(string, ...any) {})
}

// NoVulnData is the error code of a manager that cannot take an inventory
// because it has no vulnerability data for the system of the host.
const NoVulnData = "no_vulnerability_data"

func problem(res *http.Response) string {
	var reply struct {
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply) == nil && reply.Error == NoVulnData {
		return "the manager has no vulnerability data for this system yet; add it under Administration > Vulnerability data"
	}
	return "the manager answered HTTP " + strconv.Itoa(res.StatusCode)
}

// send retries until the manager takes the inventory. It logs why it waits,
// once for each reason.
func send(ctx context.Context, client *http.Client, cfg Config, p Payload, logf func(string, ...any)) error {
	if cfg.Token == "" {
		return errRequest
	}
	if cfg.Fingerprint != "" {
		if tr, ok := client.Transport.(pinned); !ok || tr.fingerprint != cfg.Fingerprint {
			client = HTTPClient(cfg.Fingerprint)
		}
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(p); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	var logged string
	for delay := 250 * time.Millisecond; ; delay = min(delay*2, time.Minute) {
		reason := "cannot reach the manager"
		res, err := post(ctx, client, cfg.Server, "inventory", cfg.Token, buf.Bytes())
		var certErr *tls.CertificateVerificationError
		if err == nil {
			if res.StatusCode/100 != 2 {
				reason = problem(res)
			}
			res.Body.Close()
			if res.StatusCode/100 == 2 {
				if logged != "" {
					logf("inventory delivered")
				}
				return nil
			}
			if res.StatusCode < 500 && res.StatusCode != 429 {
				return errRequest
			}
		} else if errors.Is(err, errPin) || errors.Is(err, errRequest) || errors.As(err, &certErr) {
			return errRequest
		}
		if reason != logged && ctx.Err() == nil {
			logf("inventory not delivered, trying again: %s", reason)
			logged = reason
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}
