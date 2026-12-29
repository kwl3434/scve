package server_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func gunzip(t *testing.T, r resp) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(r.body))
	if err != nil {
		t.Fatalf("not gzip: %v (%s)", err, r)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An explicit Accept-Encoding stops the client from decompressing on its own.
func encoding(v string) http.Header { return http.Header{"Accept-Encoding": {v}} }

func TestLargeAnswersAreCompressed(t *testing.T) {
	e := newEnv(t)
	admin := e.admin()
	for range 30 { // the audit log grows with every write
		admin.want("POST", "/teams", map[string]any{"name": secret(t)}, 201)
	}
	get := func(c *apiClient, path, accept string) resp {
		t.Helper()
		r := c.doRaw("GET", "/api/v1"+path, nil, encoding(accept))
		if r.status != 200 {
			t.Fatalf("GET %s: %s", path, r)
		}
		return r
	}
	plain := get(admin, "/audit", "identity")
	if plain.header.Get("Content-Encoding") != "" || plain.header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("identity: %v", plain.header)
	}
	for _, accept := range []string{"gzip", "gzip, deflate, br", "br;q=1.0, GZIP;q=0.5", "*"} {
		r := get(admin, "/audit", accept)
		if r.header.Get("Content-Encoding") != "gzip" || r.header.Get("Content-Type") != "application/json" {
			t.Fatalf("%q: %v", accept, r.header)
		}
		if !bytes.Equal(gunzip(t, r), plain.body) {
			t.Fatalf("%q: the content changed", accept)
		}
		if len(r.body) >= len(plain.body)/2 {
			t.Errorf("%q: %d of %d bytes", accept, len(r.body), len(plain.body))
		}
	}
	for _, accept := range []string{"br", "gzip;q=0", "gzip; q=0.0, br", "*, gzip;q=0", "xgzip"} {
		if r := get(admin, "/audit", accept); r.header.Get("Content-Encoding") != "" || !bytes.Equal(r.body, plain.body) {
			t.Errorf("%q: %v", accept, r.header)
		}
	}
	// Small answers stay as they are, and "me" has the CSRF token.
	for _, path := range []string{"/holds", "/me"} {
		if r := get(admin, path, "gzip"); r.header.Get("Content-Encoding") != "" {
			t.Errorf("GET %s is compressed", path)
		}
	}
	if r := get(admin, "/me", "gzip"); r.header.Get("Vary") != "" || str(asMap(t, r.body), "csrf_token") == "" {
		t.Errorf("GET /me: %v", r.header)
	}
	// Errors keep their status and stay readable.
	if r := e.anon().doRaw("GET", "/api/v1/audit", nil, encoding("gzip")); r.status != 401 || r.header.Get("Content-Encoding") != "" {
		t.Errorf("without a session: %s %v", r, r.header)
	}
}

func TestWebFilesAreCompressedAndCached(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	page := c.doRaw("GET", "/approvals", nil, http.Header{"Accept": {"text/html"}, "Accept-Encoding": {"gzip"}})
	if page.status != 200 || page.header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("page: %d %v", page.status, page.header)
	}
	names := regexp.MustCompile(`/assets/[^"]+\.(?:js|css)`).FindAllString(string(page.body), -1)
	if len(names) != 2 {
		t.Fatalf("assets in the page: %v", names)
	}
	for _, name := range names {
		plain := c.doRaw("GET", name, nil, encoding("identity"))
		packed := c.doRaw("GET", name, nil, encoding("gzip"))
		if plain.status != 200 || packed.status != 200 || packed.header.Get("Content-Encoding") != "gzip" || !bytes.Equal(gunzip(t, packed), plain.body) {
			t.Fatalf("%s: %d %v", name, packed.status, packed.header)
		}
		media := func(r resp) string { s, _, _ := strings.Cut(r.header.Get("Content-Type"), ";"); return s }
		if media(plain) != media(packed) || !strings.HasPrefix(media(packed), "text/") {
			t.Errorf("%s: type %q and %q", name, media(plain), media(packed))
		}
		for _, r := range []resp{plain, packed} {
			if !strings.Contains(r.header.Get("Cache-Control"), "immutable") || r.header.Get("Vary") != "Accept-Encoding" ||
				r.header.Get("X-Content-Type-Options") != "nosniff" || r.header.Get("Content-Security-Policy") == "" {
				t.Errorf("%s: %v", name, r.header)
			}
		}
		if r := c.doRaw("GET", name, nil, http.Header{"Accept-Encoding": {"gzip"}, "Range": {"bytes=0-9"}}); r.status != 206 || !bytes.Equal(r.body, plain.body[:10]) {
			t.Errorf("%s: range gave %d and %d bytes", name, r.status, len(r.body))
		}
	}
	// A missing file must not be remembered for a year.
	if r := c.doRaw("GET", "/assets/index-old.js", nil, encoding("gzip")); r.status != 404 || strings.Contains(r.header.Get("Cache-Control"), "immutable") || r.header.Get("Content-Encoding") != "" {
		t.Errorf("missing asset: %d %v", r.status, r.header)
	}
}
