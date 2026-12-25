package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/agent"
	"github.com/kwl3434/scve/internal/notify"
	"github.com/kwl3434/scve/internal/risk"
	"github.com/kwl3434/scve/internal/vulndb"
)

type policy struct {
	HighEPSS float64 `json:"high_epss"`
	Urgent   int     `json:"urgent_hours"`
	High     int     `json:"high_hours"`
	Normal   int     `json:"normal_hours"`
}

func (p policy) risk() risk.Policy {
	return risk.Policy{HighEPSS: p.HighEPSS, UrgentDue: time.Duration(p.Urgent) * time.Hour, HighDue: time.Duration(p.High) * time.Hour, NormalDue: time.Duration(p.Normal) * time.Hour}
}

type settings struct {
	Targets []notify.Target `json:"notification_targets"`
	Policy  policy          `json:"policy"`
	// Discovery is off until an administrator turns it on: searching the files
	// of a server for the first time can take minutes.
	Discovery agent.Discovery `json:"discovery"`
}

func (q *request) settings() settings {
	cfg := settings{Targets: []notify.Target{}, Policy: policy{0.1, 24, 168, 720}}
	if r := q.one("SELECT value FROM settings WHERE key='config'"); r != nil {
		check(json.Unmarshal([]byte(r["value"]), &cfg))
	}
	return cfg
}

func (q *request) set(k, v string) {
	q.exec("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", k, v)
}

func (q *request) preferences() any {
	cfg := q.settings()
	if q.Method == "PATCH" {
		prev, found := cfg.Policy, cfg.Discovery
		// Decode into a fresh target slice so omitted credentials cannot carry over.
		old := cfg.Targets
		cfg.Targets = nil
		q.decode(&cfg)
		if cfg.Targets == nil {
			cfg.Targets = old
		} else {
			for _, t := range cfg.Targets {
				if !t.Valid() {
					fail(400)
				}
			}
			q.exec("DELETE FROM deliveries")
			q.exec("DELETE FROM settings WHERE key LIKE 'daily-%'")
		}
		p := cfg.Policy
		if p.HighEPSS < 0 || p.HighEPSS > 1 || min(p.Urgent, p.High, p.Normal) < 1 || max(p.Urgent, p.High, p.Normal) > 876000 {
			fail(400)
		}
		q.set("config", jsonText(cfg))
		q.rematch = prev != p || found != cfg.Discovery
	} else if q.Method != "GET" {
		fail(405)
	}
	for i := range cfg.Targets {
		cfg.Targets[i].URL = ""
		cfg.Targets[i].Password = ""
		cfg.Targets[i].Username = ""
	}
	return object{
		"notification_targets": cfg.Targets,
		"policy":               cfg.Policy,
		"discovery":            cfg.Discovery,
		"delivery_failures":    objects(q.rows("SELECT target,attempts,retry_at FROM deliveries WHERE attempts>0"), "target", "attempts", "retry_at"),
		"rematch_error":        q.one("SELECT value FROM settings WHERE key='rematch_error'")["value"],
		"update_status":        q.one("SELECT value FROM settings WHERE key='update_status'")["value"],
	}
}

func (q *request) admin(base string) any {
	id := q.id
	switch q.Method {
	case "GET":
		if id != "" {
			fail(404)
		}
		switch base {
		case "settings":
			return q.preferences()
		case "teams":
			return objects(q.rows("SELECT id,name,email FROM teams ORDER BY id"), "id")
		case "tokens":
			return objects(q.rows("SELECT id,kind,scope,group_name AS 'group',host_id,created_by,expires_at,last_used FROM tokens ORDER BY id"), "id", "host_id", "created_by")
		case "users":
			out := []object{}
			for _, u := range q.rows("SELECT id,name,role,language,disabled,totp_secret FROM users ORDER BY id") {
				ids := []int64{}
				for _, r := range q.rows("SELECT team_id FROM team_members WHERE user_id=?", u["id"]) {
					ids = append(ids, number(r["team_id"]))
				}
				out = append(out, object{"id": number(u["id"]), "name": u["name"], "team_ids": ids, "role": u["role"], "language": u["language"], "disabled": u["disabled"] == "1", "two_factor": u["totp_secret"] != ""})
			}
			return out
		}
	case "DELETE":
		if id == "" {
			fail(404)
		}
		switch base {
		case "tokens":
			q.exec("DELETE FROM tokens WHERE id=?", id)
		case "teams":
			q.exec("DELETE FROM teams WHERE id=?", id)
		case "users":
			if number(id) == q.uid {
				fail(403)
			}
			q.revokeUserAccess(number(id))
			q.exec("DELETE FROM users WHERE id=?", id)
		default:
			fail(405)
		}
		q.status = 204
		return nil
	case "PATCH", "POST":
		if base == "settings" && id == "" {
			return q.preferences()
		}
		if (id == "") != (q.Method == "POST") {
			fail(405)
		}
		if id == "" {
			q.status = 201
		}
		switch base {
		case "tokens":
			if id != "" {
				fail(405)
			}
			var b struct {
				Kind    string     `json:"kind"`
				Scope   string     `json:"scope"`
				Group   string     `json:"group"`
				Email   string     `json:"email"`
				Expires *time.Time `json:"expires_at"`
			}
			q.decode(&b)
			if b.Kind == "enroll" {
				return q.newEnrollment(b.Group, q.ownerAddress(b.Email))
			}
			if b.Email != "" || b.Kind != "api" || !slices.Contains([]string{"read", "act"}, b.Scope) {
				fail(400)
			}
			var exp any
			if b.Expires != nil {
				if !b.Expires.After(q.now) {
					fail(400)
				}
				exp = stamp(*b.Expires)
			}
			return q.issue("api", b.Scope, "", exp)
		case "teams":
			var b struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			}
			var old row
			if id != "" {
				old = q.one("SELECT name,email FROM teams WHERE id=?", id)
				if old == nil {
					fail(404)
				}
				b.Name, b.Email = old["name"], old["email"]
			}
			q.decode(&b)
			b.Email = q.ownerAddress(b.Email)
			if strings.TrimSpace(b.Name) == "" {
				fail(400)
			}
			if q.one("SELECT id FROM teams WHERE name=? AND id<>?", b.Name, id) != nil {
				fail(409)
			}
			teamID := number(id)
			if id == "" {
				teamID = q.exec("INSERT INTO teams(name,email) VALUES(?,?)", b.Name, b.Email)
			} else {
				q.exec("UPDATE teams SET name=?,email=? WHERE id=?", b.Name, b.Email, id)
			}
			// A first address makes this team reachable: tell it about the
			// urgent work already waiting on its hosts.
			if id != "" && old["email"] == "" && b.Email != "" {
				for _, h := range q.rows("SELECT id FROM hosts WHERE owner_team_id=?", id) {
					q.handOver(h["id"])
				}
			}
			if old["email"] != b.Email {
				q.auditDetail = object{"id": teamID, "email": b.Email}
			}
			return object{"id": teamID, "name": b.Name, "email": b.Email}
		case "users":
			return q.user()
		}
	}
	fail(405)
	return nil
}

func (s *Server) stageImport(r *http.Request) (string, int) {
	var src io.Reader = r.Body
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		f, _, err := r.FormFile("file")
		if err != nil {
			return "", bodyError(err)
		}
		defer f.Close()
		src = f
	}
	f, err := os.CreateTemp(s.DataDir, "upload-*")
	if err != nil {
		logf("cannot store an upload: %v", err)
		return "", 500
	}
	_, err = io.Copy(f, src)
	closeErr := f.Close()
	if err != nil {
		logf("cannot store an upload: %v", err)
		return f.Name(), bodyError(err)
	}
	if closeErr != nil {
		logf("cannot store an upload: %v", closeErr)
		return f.Name(), 500
	}
	return f.Name(), 0
}

// sameFiles adds the releases in use whose data shares a file with the
// requested ones. Replacing the file would lose their data otherwise.
func (q *request) sameFiles(ecos []string) []string {
	file := func(eco string) string { f, _, _ := strings.Cut(eco, ":"); return f }
	known := q.extraEcosystems("extra_ecosystems")
	for _, h := range q.rows("SELECT DISTINCT ecosystem FROM hosts ORDER BY ecosystem") {
		known = append(known, h["ecosystem"])
	}
	out := slices.Clone(ecos)
	for _, eco := range known {
		if !slices.Contains(out, eco) && slices.ContainsFunc(ecos, func(e string) bool { return file(e) == file(eco) }) {
			out = append(out, eco)
		}
	}
	return out
}

func (q *request) update() any {
	ecos := q.URL.Query()["ecosystem"]
	switch q.id {
	case "update":
		if q.ContentLength != 0 {
			var b struct {
				Ecosystems []string `json:"ecosystems"`
			}
			q.decode(&b)
			ecos = append(ecos, b.Ecosystems...)
		}
		if len(ecos) == 0 {
			for _, h := range q.rows("SELECT DISTINCT ecosystem FROM hosts") {
				ecos = append(ecos, h["ecosystem"])
			}
			for _, eco := range q.extraEcosystems("extra_ecosystems") {
				if !slices.Contains(ecos, eco) {
					ecos = append(ecos, eco)
				}
			}
			for _, w := range q.waitingHosts() {
				if !slices.Contains(ecos, w.Ecosystem) {
					ecos = append(ecos, w.Ecosystem)
				}
			}
		}
		if len(ecos) == 0 {
			fail(400)
		}
		for _, eco := range ecos {
			if !vulndb.Supported(eco) {
				fail(400)
			}
		}
		if q.one("SELECT value FROM settings WHERE key='pending_update'") != nil {
			fail(409)
		}
		ecos = q.sameFiles(ecos)
		q.set("pending_update", jsonText(ecos))
		q.set("update_status", "queued")
		q.rematch = true
	case "import":
		if q.one("SELECT value FROM settings WHERE key='pending_update'") != nil {
			fail(409)
		}
		ecos = append(ecos, q.PostForm["ecosystem"]...)
		if len(ecos) == 0 {
			fail(400)
		}
		q.importRequired = ecos
		q.importEcosystems = q.sameFiles(ecos)
	default:
		fail(404)
	}
	q.status = 202
	return object{"rematch": "queued"}
}

// M1 validates and replaces the archive outside the SQLite transaction. Once
// it succeeds, record and schedule the change even if the client disconnected.
func (q *request) importArchive(path string) error {
	var optional []string
	for _, eco := range q.importEcosystems {
		if !slices.Contains(q.importRequired, eco) {
			optional = append(optional, eco)
		}
	}
	importErr := q.feeds.Import(path, q.importEcosystems, optional...)
	if importErr != nil {
		logf("cannot import the uploaded vulnerability data: %v", importErr)
	}
	err := q.transaction(q.ctx, func(done *request) {
		if importErr != nil {
			done.audit(q.actor, q.via, "import-failed", q.path)
			return
		}
		done.audit(q.actor, q.via, q.Method, q.path)
		done.dataArrived(q.importEcosystems)
		done.rematch = true
	})
	if err != nil {
		return err
	}
	if importErr != nil {
		return failure(400)
	}
	return nil
}
