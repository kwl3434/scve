package server

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/auth"
)

type session struct {
	uid     int64
	csrf    string
	expires time.Time
}

type limit struct {
	n     int
	until time.Time
}

const cookieName = "__Host-scve"

func cookie(v string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: v, Path: "/", MaxAge: age, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

func (q *request) login() any {
	var b struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	q.decode(&b)
	ip, _, _ := net.SplitHostPort(q.RemoteAddr)
	keys := []string{"name:" + auth.Hash(b.Name), "ip:" + ip}
	for i, k := range keys {
		l := q.attempts[k]
		if !q.now.Before(l.until) {
			delete(q.attempts, k)
		} else if l.n >= 5+25*i {
			fail(429)
		}
	}
	u := q.one("SELECT * FROM users WHERE name=?", b.Name)
	if !auth.Verify(b.Password, u["password_hash"]) || u["disabled"] != "0" {
		for _, k := range keys {
			l := q.attempts[k]
			l.n++
			l.until = q.now.Add(15 * time.Minute)
			q.attempts[k] = l
		}
		fail(401)
	}
	q.actor = b.Name
	q.via = "ui"
	token := auth.Token()
	csrf := auth.Token()
	q.afterCommit = func() {
		delete(q.attempts, keys[0])
		q.sessions[auth.Hash(token)] = session{number(u["id"]), csrf, q.now.Add(7 * 24 * time.Hour)}
	}
	q.cookie = cookie(token, 7*86400)
	return object{"csrf_token": csrf, "name": b.Name, "role": u["role"], "language": u["language"]}
}

func (q *request) logout() any {
	c, _ := q.Cookie(cookieName)
	q.afterCommit = func() { delete(q.sessions, auth.Hash(c.Value)) }
	q.cookie = cookie("", -1)
	q.status = 204
	return nil
}

func (q *request) authenticate() {
	if a := q.Header.Get("Authorization"); a != "" {
		tok, ok := strings.CutPrefix(a, "Bearer ")
		if !ok || tok == "" {
			fail(401)
		}
		t := q.one("SELECT * FROM tokens WHERE hash=?", auth.Hash(tok))
		if t == nil || t["kind"] == "enroll" || t["expires_at"] != "" && !q.now.Before(when(t["expires_at"])) {
			fail(401)
		}
		q.via = "api"
		q.scope = t["scope"]
		q.token = number(t["id"])
		q.actor = "token-" + t["id"]
		if q.Header.Get("X-SCVE-Via") == "ai" {
			q.via = "ai"
		}
		if t["kind"] == "agent" {
			// Only the agent's own host can receive instructions and report results.
			switch {
			case (q.path == "agent/inventory" || q.path == "agent/workloads") && q.Method == "POST",
				q.path == "agent/settings" && q.Method == "GET",
				q.path == "agent/jobs" || strings.HasPrefix(q.path, "agent/jobs/"),
				q.path == "agent/deploys" || strings.HasPrefix(q.path, "agent/deploys/"):
				return
			default:
				fail(403)
			}
		}
		q.uid = number(t["created_by"])
	} else {
		c, e := q.Cookie(cookieName)
		if e != nil {
			fail(401)
		}
		s := q.sessions[auth.Hash(c.Value)]
		if !q.now.Before(s.expires) {
			fail(401)
		}
		q.via = "ui"
		q.uid = s.uid
		q.csrf = s.csrf
		if q.Method != "GET" && subtle.ConstantTimeCompare([]byte(q.csrf), []byte(q.Header.Get("X-CSRF-Token"))) != 1 {
			fail(403)
		}
	}
	if strings.HasPrefix(q.path, "agent/") {
		fail(403)
	}
	u := q.one("SELECT name,role FROM users WHERE id=? AND disabled=0", q.uid)
	if u == nil {
		fail(401)
	}
	q.role = u["role"]
	if q.via == "ui" {
		q.actor = u["name"]
	}
}

func (q *request) issue(kind, scope, group string, expiry any) object {
	v := auth.Token()
	id := q.exec("INSERT INTO tokens(kind,scope,group_name,hash,created_by,expires_at) VALUES(?,?,?,?,?,?)", kind, scope, group, auth.Hash(v), q.uid, expiry)
	q.status = 201
	return object{"id": id, "token": v, "expires_at": expiry}
}

func (q *request) enroll() any {
	var b struct {
		Token string `json:"token"`
		Group string `json:"group"`
	}
	q.decode(&b)
	t := q.one(`SELECT t.* FROM tokens t JOIN users u ON u.id=t.created_by
		WHERE t.kind='enroll' AND t.hash=? AND u.disabled=0 AND u.role='admin'`, auth.Hash(b.Token))
	if t == nil || !q.now.Before(when(t["expires_at"])) {
		fail(401)
	}
	q.uid = number(t["created_by"])
	q.via = "api"
	q.actor = fmt.Sprint("enroll-", t["id"])
	if t["group_name"] != "" {
		b.Group = t["group_name"]
	}
	q.exec("DELETE FROM tokens WHERE id=?", t["id"])
	issued := q.issue("agent", "agent", b.Group, nil)
	// The agent pins this key and accepts only jobs signed with it.
	issued["server_key"] = q.PublicKey()
	return issued
}
