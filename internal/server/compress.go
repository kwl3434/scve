package server

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

// Smaller answers fit in one network packet anyway.
const minCompress = 1400

func gzipped(b []byte, level int) []byte {
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, level)
	check(err)
	z.Write(b)
	z.Close()
	return out.Bytes()
}

func acceptsGzip(r *http.Request) bool {
	any := false
	for _, v := range strings.Split(strings.Join(r.Header.Values("Accept-Encoding"), ","), ",") {
		name, params, _ := strings.Cut(v, ";")
		q := 1.0
		if s, ok := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(params), " ", ""), "q="); ok {
			q, _ = strconv.ParseFloat(s, 64)
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip":
			return q > 0
		case "*":
			any = q > 0
		}
	}
	return any
}

// writeBody sends an API answer. Lists for people are compressed: the open
// findings of a fleet are megabytes, and the manager is also used on phones.
//
// Only reads are compressed, and never "me": the size of a compressed answer
// that has both a secret and foreign text can reveal the secret (BREACH).
func (q *request) writeBody(w http.ResponseWriter, status int, b []byte) {
	if q.Method == "GET" && q.path != "me" && !strings.HasPrefix(q.path, "agent/") {
		w.Header().Set("Vary", "Accept-Encoding")
		if len(b) >= minCompress && acceptsGzip(q.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			b = gzipped(b, gzip.BestSpeed)
		}
	}
	w.WriteHeader(status)
	w.Write(b)
}

// webFiles serves the web manager. The build puts a hash of the content in the
// names under assets/, so a browser may keep these files. index.html names the
// current ones and is asked for every time.
func webFiles(files fs.FS) http.Handler {
	plain := http.FileServerFS(files)
	packed := sync.OnceValue(func() map[string][]byte {
		m := map[string][]byte{}
		for _, pattern := range []string{"assets/*.js", "assets/*.css"} {
			names, _ := fs.Glob(files, pattern)
			for _, name := range names {
				b, err := fs.ReadFile(files, name)
				check(err)
				m["/"+name] = gzipped(b, gzip.BestCompression)
			}
		}
		return m
	})
	types := map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if !strings.HasPrefix(r.URL.Path, "/assets/") {
			h.Set("Cache-Control", "no-cache")
			plain.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		h.Set("Vary", "Accept-Encoding")
		if b := packed()[r.URL.Path]; b != nil && r.Method == "GET" && r.Header.Get("Range") == "" && acceptsGzip(r) {
			h.Set("Content-Type", types[path.Ext(r.URL.Path)])
			h.Set("Content-Encoding", "gzip")
			h.Set("Content-Length", strconv.Itoa(len(b)))
			w.Write(b)
			return
		}
		plain.ServeHTTP(w, r)
	})
}
