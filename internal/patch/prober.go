package patch

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os/exec"
	"time"
)

// netProber is the real Prober: net for port checks, net/http for http
// checks and os/exec (no shell) for local commands and hooks. The engine sets
// the per-kind time limits through ctx; the defaults here only apply when ctx
// has none.
type netProber struct{}
type localAuthority struct{}

// NewProber returns the real Prober.
func NewProber() Prober { return netProber{} }

func withDefault(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (netProber) Port(ctx context.Context, addr string) error {
	ctx, cancel := withDefault(ctx, portTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (netProber) HTTP(ctx context.Context, url string, insecure bool) (int, error) {
	ctx, cancel := withDefault(ctx, httpTimeout)
	defer cancel()
	authority, _ := ctx.Value(localAuthority{}).(string)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} // #nosec G402 -- explicit check option
	if authority != "" {
		tlsConfig.ServerName = "localhost"
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             nil, // checks target this host; never go through a proxy
			DisableKeepAlives: true,
			TLSClientConfig:   tlsConfig,
		},
		// A redirect is a response of the service itself (3xx passes); do
		// not follow it somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if authority != "" {
		req.Host = authority
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, nil
}

func (netProber) Command(ctx context.Context, argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return detailError("patch.invalidHook")
	}
	ctx, cancel := withDefault(ctx, commandTimeout)
	defer cancel()
	return exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
}
