package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/match"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/store"
	"github.com/kwl3434/scve/internal/vulndb"
	"github.com/kwl3434/scve/internal/webui"
)

type Config struct {
	DataDir, VulnDB, PublicURL string
	Now                        func() time.Time
	Notifier                   notify.Sender
}

type Server struct {
	Config
	db           *sql.DB
	feeds        vulndb.Store
	sessions     map[string]session
	attempts     map[string]limit
	noData       map[string]waitingHost       // by machine ID, guarded by serial
	extraResults map[[32]byte][]match.Finding // matched images and library lists, guarded by serial
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	serial       sync.Mutex
	importMu     sync.RWMutex
	matching     sync.Mutex
	jobs, send   chan struct{}
	signer       ed25519.PrivateKey
}

func New(cfg Config) (*Server, error) {
	s, err := open(cfg)
	if err != nil {
		return nil, err
	}
	s.wg.Go(s.scheduler)
	s.wg.Go(s.worker)
	s.wg.Go(s.deliver)
	s.wg.Go(s.rolloutLoop)
	return s, nil
}

// InitAdmin opens the store without starting downloads or sending pending
// notifications, even if the command points at an existing installation.
func InitAdmin(dir, name, password string) error {
	s, err := open(Config{DataDir: dir})
	if err != nil {
		return err
	}
	defer s.Close()
	return s.CreateAdmin(name, password)
}

// HasUsers reports whether dir already has an account, in which case
// InitAdmin cannot create another one.
func HasUsers(dir string) (found bool, err error) {
	s, err := open(Config{DataDir: dir})
	if err != nil {
		return false, err
	}
	defer s.Close()
	err = s.transaction(context.Background(), func(q *request) { found = q.hasUsers() })
	return found, err
}

func (q *request) hasUsers() bool { return q.one("SELECT id FROM users LIMIT 1") != nil }

// Reasons CreateAdmin refuses its input.
var (
	ErrUserName      = errors.New("invalid user name")
	ErrEmptyPassword = errors.New("empty password")
	ErrAdminExists   = errors.New("an administrator already exists")
)

// ValidUserName reports whether a name can be shown and typed again to sign
// in: not blank, valid UTF-8 and only printable characters. U+FFFD stands for
// bytes that were already lost. The wide space is common in Japanese names.
func ValidUserName(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return r == utf8.RuneError || r != '\u3000' && !unicode.IsPrint(r)
	})
}

func open(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Notifier == nil {
		cfg.Notifier = notify.Delivery{}
	}
	if cfg.VulnDB == "" {
		cfg.VulnDB = filepath.Join(cfg.DataDir, "vulndb")
	}
	db, err := store.Open(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	key, err := signingKey(cfg.DataDir, func() bool {
		var n int
		return db.QueryRow("SELECT count(*) FROM (SELECT 1 FROM tokens WHERE kind='agent' LIMIT 1)").Scan(&n) != nil || n != 0
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Server{
		Config: cfg, db: db, extraResults: map[[32]byte][]match.Finding{}, feeds: vulndb.Store{Dir: cfg.VulnDB},
		sessions: map[string]session{}, attempts: map[string]limit{}, noData: map[string]waitingHost{},
		jobs: make(chan struct{}, 1), send: make(chan struct{}, 1),
		signer: key,
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

func (s *Server) Close() error { s.cancel(); s.wg.Wait(); return s.db.Close() }

func (s *Server) CreateAdmin(name, password string) error {
	if !ValidUserName(name) {
		return ErrUserName
	}
	if password == "" {
		return ErrEmptyPassword
	}
	if !strongPassword(name, password) {
		return ErrWeakPassword
	}
	exists := false
	err := s.transaction(context.Background(), func(q *request) {
		if exists = q.hasUsers(); exists {
			fail(409)
		}
		q.exec("INSERT INTO users(name,password_hash,role,language) VALUES(?,?,'admin','')", name, auth.Password(password))
		q.audit("system", "api", "init-admin", "users")
	})
	if exists {
		return ErrAdminExists
	}
	return err
}

type object = map[string]any
type row map[string]string
type request struct {
	*Server
	*http.Request
	tx                                      *sql.Tx
	now                                     time.Time
	actor, via, role, scope, csrf, path, id string
	uid, token                              int64
	status                                  int
	cookies                                 []*http.Cookie
	rematch, queued                         bool
	afterCommit                             func()
	importRequired                          []string
	importEcosystems                        []string
	auditDetail                             object
	duplicateReport                         bool
	errorCode                               string
	pendingMail                             *enrollmentMail
	newUrgent                               []urgentKey
	assigned                                bool             // newUrgent comes from a new owner team, not from matching
	batches                                 map[string]int64 // finding mails of this transaction, by target and kind
	rolledBack                              map[string]int64 // host-rolled-back messages of this transaction
}

// onCommit adds something to do when the transaction is saved.
func (q *request) onCommit(fn func()) {
	before := q.afterCommit
	q.afterCommit = func() {
		if before != nil {
			before()
		}
		fn()
	}
}

type failure int

func (f failure) Error() string { return http.StatusText(int(f)) }
func fail(code int)             { panic(failure(code)) }
func check(err error) {
	if err != nil {
		panic(err)
	}
}

func number(v string) int64    { n, _ := strconv.ParseInt(v, 10, 64); return n }
func jsonText(v any) string    { b, e := json.Marshal(v); check(e); return string(b) }
func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func when(v string) time.Time  { t, _ := time.Parse(time.RFC3339Nano, v); return t }
func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// A single database connection serializes authorization and writes, including
// first-use token binding. Errors abort the entire request before any response.
func (s *Server) transaction(ctx context.Context, fn func(*request)) (err error) {
	// A canceled request may release a database connection before the handler
	// stops using the session maps. Keep their lifetime tied to the handler.
	s.serial.Lock()
	defer s.serial.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	tx, err := s.db.Begin()
	if err != nil {
		logf("cannot open the database: %v", err)
		return err
	}
	defer tx.Rollback()
	q := &request{Server: s, tx: tx, now: s.Now().UTC(), status: 200}
	defer func() {
		if v := recover(); v != nil {
			if f, ok := v.(failure); ok {
				err = f
				return
			}
			logf("%s: %v (%s)", q.about(), v, panicPlace())
			err = errInternal
		}
	}()
	fn(q)
	if len(q.newUrgent) != 0 {
		q.queueOwnerMail()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = tx.Commit(); err != nil {
		logf("%s: cannot save: %v", q.about(), err)
	} else {
		if q.afterCommit != nil {
			q.afterCommit()
		}
		if q.rematch {
			signal(s.jobs)
		}
		if q.queued {
			signal(s.send)
		}
	}
	return err
}

func (q *request) exec(sqlText string, args ...any) int64 {
	r, e := q.tx.Exec(sqlText, args...)
	check(e)
	id, e := r.LastInsertId()
	check(e)
	return id
}

func (q *request) rows(query string, args ...any) []row {
	rs, e := q.tx.Query(query, args...)
	check(e)
	defer rs.Close()
	cols, e := rs.Columns()
	check(e)
	out := []row{}
	for rs.Next() {
		a := make([]sql.NullString, len(cols))
		ptr := make([]any, len(cols))
		for i := range a {
			ptr[i] = &a[i]
		}
		check(rs.Scan(ptr...))
		r := row{}
		for i, c := range cols {
			if a[i].Valid {
				r[c] = a[i].String
			}
		}
		out = append(out, r)
	}
	check(rs.Err())
	return out
}

func (q *request) one(query string, args ...any) row {
	rows := q.rows(query, args...)
	if len(rows) > 0 {
		return rows[0]
	}
	return nil
}

// IDs returned by list endpoints must be usable as-is in JSON writes.
// Preserve null for unbound tokens and fleet-wide exceptions.
func objects(rows []row, integers ...string) []object {
	out := make([]object, 0, len(rows))
	for _, r := range rows {
		o := object{}
		for k, v := range r {
			o[k] = v
		}
		for _, k := range integers {
			if v, ok := r[k]; ok {
				o[k] = number(v)
			} else {
				o[k] = nil
			}
		}
		out = append(out, o)
	}
	return out
}

func (q *request) audit(actor, via, action, target string) {
	q.record(actor, via, action, target, "")
}

func (q *request) record(actor, via, action, target, detail string) {
	q.exec("INSERT INTO audit_events(time,actor,via,action,target,detail) VALUES(?,?,?,?,?,?)", stamp(q.now), actor, via, action, target, detail)
}

func (q *request) auditWrite(result any) {
	fields := q.auditDetail
	if fields == nil {
		// Never copy arbitrary request/response values into the audit log. Record
		// allocated resource IDs so a creation can be traced after its deletion.
		fields = object{}
		if o, ok := result.(object); ok {
			for _, key := range []string{"id", "host_id", "owner_team_id"} {
				if n, ok := o[key].(int64); ok {
					fields[key] = n
				}
			}
		}
	}
	if q.rematch {
		fields["rematch"] = true
	}
	q.record(q.actor, q.via, q.Method, q.path, jsonText(fields))
}

func (q *request) decode(v any) {
	// Require a single object, exact field names, unique keys and valid UTF-8.
	if err := jsonv2.UnmarshalRead(q.Body, &v, jsonv2.RejectUnknownMembers(true)); err != nil {
		fail(bodyError(err))
	}
	if v == nil {
		fail(400)
	}
}

func bodyError(err error) int {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func statusCode(err error) int {
	if f, ok := err.(failure); ok {
		return int(f)
	}
	return http.StatusInternalServerError
}

func apiError(w http.ResponseWriter, code int) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(object{"error": http.StatusText(code)})
}

func (s *Server) Handler() http.Handler {
	assets, _ := fs.Sub(webui.Files, "dist")
	ui := webFiles(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/api" && !strings.HasPrefix(r.URL.Path, "/api/") {
			// Serve the React entry point for browser navigation to client routes.
			// Missing assets and unknown API paths must still return 404.
			if r.Method == "GET" && path.Ext(r.URL.Path) == "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
				r = r.Clone(r.Context())
				r.URL.Path, r.URL.RawPath = "/", ""
			}
			ui.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "application/json")
		path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/")
		if !ok {
			apiError(w, 404)
			return
		}
		upload, code := s.readBody(w, r, path)
		if upload != "" {
			defer os.Remove(upload)
		}
		if code != 0 {
			apiError(w, code)
			return
		}
		req, result, err := s.dispatch(r, path, upload)
		if err != nil {
			if req != nil && req.errorCode != "" {
				w.WriteHeader(statusCode(err))
				json.NewEncoder(w).Encode(object{"error": req.errorCode})
				return
			}
			apiError(w, statusCode(err))
			return
		}
		for _, c := range req.cookies {
			http.SetCookie(w, c)
		}
		if b, ok := result.([]byte); ok {
			h.Set("Content-Type", "text/csv; charset=utf-8")
			req.writeBody(w, 200, b)
			return
		}
		if req.status == 204 {
			w.WriteHeader(204)
			return
		}
		var body bytes.Buffer
		json.NewEncoder(&body).Encode(result)
		req.writeBody(w, req.status, body.Bytes())
	})
}

func (s *Server) dispatch(r *http.Request, path, upload string) (*request, any, error) {
	// Acquire this lock before entering a transaction. Only feed consumers and
	// competing updates need to wait for an import, never unrelated requests.
	if upload != "" {
		s.importMu.Lock()
		defer s.importMu.Unlock()
	} else if path == "agent/inventory" || path == "vulndb" || path == "vulndb/update" {
		s.importMu.RLock()
		defer s.importMu.RUnlock()
	}
	var req *request
	var result any
	err := s.transaction(r.Context(), func(q *request) {
		req = q
		q.Request, q.path = r, path
		result = q.route()
		if q.token != 0 {
			q.exec("UPDATE tokens SET last_used=? WHERE id=?", stamp(q.now), q.token)
		}
		if upload != "" {
			q.audit(q.actor, q.via, "import-start", path)
		} else if r.Method != "GET" && !q.duplicateReport {
			q.auditWrite(result)
		}
	})
	if err == nil && upload != "" {
		err = req.importArchive(upload)
	}
	if err == nil && req.pendingMail != nil {
		err = req.sendEnrollment()
	}
	return req, result, err
}

// Never hold the database lock while waiting for a client to upload a body.
// Check credentials before accepting large bodies, then authorize again in
// the write transaction in case credentials expired or were revoked meanwhile.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, path string) (string, int) {
	if r.Method != "POST" && r.Method != "PATCH" && r.Method != "PUT" {
		return "", 0
	}
	limit := int64(1 << 20)
	if r.Method == "POST" {
		switch {
		case path == "session" || path == "agent/enroll":
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/json" {
				return "", 415
			}
		case path == "agent/inventory" || path == "agent/workloads" || path == "vulndb/import" ||
			strings.HasPrefix(path, "agent/deploys/") && strings.HasSuffix(path, "/events"):
			err := s.transaction(r.Context(), func(q *request) {
				q.Request, q.path = r, path
				q.authenticate()
				if strings.HasPrefix(path, "agent/deploys/") {
					q.agentDeployment()
				}
				if path == "vulndb/import" && (q.role != "admin" || q.scope != "") {
					fail(403)
				}
			})
			if err != nil {
				return "", statusCode(err)
			}
			if path == "vulndb/import" {
				r.Body = http.MaxBytesReader(w, r.Body, 1<<30)
				return s.stageImport(r)
			}
			switch path {
			case "agent/inventory":
				limit = 34 << 20
			case "agent/workloads":
				limit = 9 << 20
			default:
				// ReadToken buffers a whole string before it can be shortened.
				r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
				return "", readDeploymentReport(r)
			}
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return "", bodyError(err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return "", 0
}

func (q *request) route() any {
	method := q.Method
	if method == "POST" {
		switch q.path {
		case "session":
			return q.login()
		case "agent/enroll":
			return q.enroll()
		}
	}
	q.authenticate()
	if q.path == "agent/inventory" && method == "POST" {
		return q.ingest()
	}
	if q.scope == "agent" {
		if q.path == "agent/workloads" {
			return q.workloads()
		}
		if q.path == "agent/deploys" || strings.HasPrefix(q.path, "agent/deploys/") {
			return q.agentDeploys()
		}
		if q.path == "agent/settings" && method == "GET" {
			return object{"discovery": q.settings().Discovery}
		}
		return q.agentJobs()
	}
	if q.path == "session" && method == "DELETE" && q.via == "ui" {
		return q.logout()
	}
	if path, ok := strings.CutPrefix(q.path, "me/"); ok && q.via == "ui" {
		return q.account(path)
	}
	if method != "GET" && (q.role == "auditor" || q.scope == "read") {
		fail(403)
	}
	base, id, has := strings.Cut(q.path, "/")
	var action string
	if base == "plans" || base == "deployments" {
		var hasAction bool
		id, action, hasAction = strings.Cut(id, "/")
		if hasAction && action == "" {
			fail(404)
		}
	}
	// Respect the exact exception deadline even between periodic ticks.
	if method == "GET" || base == "exceptions" {
		next := q.one("SELECT value FROM settings WHERE key='next_expiry'")["value"]
		if next != "" && !q.now.Before(when(next)) {
			q.refresh("", 0)
		}
	}
	q.id = id
	if has && base != "vulndb" && base != "cves" && (number(id) <= 0 || fmt.Sprint(number(id)) != id) {
		fail(404)
	}
	switch base {
	case "users", "teams", "tokens", "settings":
		if q.role == "remediator" || q.scope != "" || method != "GET" && q.role != "admin" {
			fail(403)
		}
		return q.admin(base)
	case "vulndb":
		if method == "GET" && !has {
			return q.feedStatus()
		}
		if q.role != "admin" || q.scope != "" {
			fail(403)
		}
		if method == "POST" {
			return q.update()
		}
	case "hosts":
		return q.hosts()
	case "clusters":
		if !has && method == "GET" {
			return q.clusters()
		}
	case "deployments":
		return q.deployments(action)
	case "policy":
		if !has {
			return q.policyAPI()
		}
	case "plans":
		return q.plans(action)
	case "holds":
		return q.holds()
	case "emergency-stop":
		if !has {
			return q.emergency()
		}
	case "exceptions":
		return q.exceptions()
	case "cves":
		if method == "GET" && has {
			return q.reports()
		}
	default:
		if method == "GET" && !has {
			switch base {
			case "me":
				u := q.one("SELECT name,language,totp_secret FROM users WHERE id=?", q.uid)
				return object{"id": q.uid, "name": u["name"], "role": q.role, "csrf_token": q.csrf, "language": u["language"], "two_factor": u["totp_secret"] != ""}
			case "audit":
				if q.role == "remediator" {
					fail(403)
				}
				return objects(q.rows("SELECT * FROM audit_events ORDER BY id DESC"), "id")
			default:
				return q.reports()
			}
		}
	}
	fail(404)
	return nil
}
