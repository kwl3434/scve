package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/auth"
)

type session struct {
	uid     int64
	csrf    string
	expires time.Time
	account string // accountState at the sign-in
	secret  string // for an app that is being set up
}

type limit struct {
	n     int
	until time.Time
}

const (
	cookieName  = "__Host-scve"
	browserName = "__Host-scve-browser"
	browserLife = 180 * 24 * time.Hour
)

func cookie(name, v string, age time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: v, Path: "/", MaxAge: int(age / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	if age <= 0 {
		c.MaxAge = -1
	}
	return c
}

// Wrong passwords stop further attempts for 15 minutes. Attempts are counted
// per address and name, so nobody can lock a user out from another address.
// The two larger limits slow down somebody who tries many names, or one name
// from many addresses.
//
// These could still keep a user out: behind a proxy everybody has the same
// address. A browser that has signed in as this user before is therefore
// counted on its own and never waits for the mistakes of others.
const (
	lockTime     = 15 * time.Minute
	limitUser    = 5
	limitAddress = 30
	limitName    = 50
)

type counter struct {
	key string
	max int
}

func (q *request) counters(name string, u row) []counter {
	if c, err := q.Cookie(browserName); err == nil && q.knownBrowser(c.Value, u) {
		return []counter{{"browser:" + auth.Hash(c.Value), limitUser}}
	}
	ip := clientNetwork(q.RemoteAddr)
	return []counter{{"user:" + ip + " " + auth.Hash(name), limitUser}, {"ip:" + ip, limitAddress}, {"name:" + auth.Hash(name), limitName}}
}

// clientNetwork is the address that attempts are counted for. One host can use
// all addresses of its IPv6 /64.
func clientNetwork(remote string) string {
	host, _, _ := net.SplitHostPort(remote)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// A browser cookie is "EXPIRY.RANDOM.MAC". The MAC covers the user and the
// stored password hash: it is worth nothing for another user or after the
// password was changed. It never replaces the password.
func (q *request) newBrowser(u row) string {
	v := strconv.FormatInt(q.now.Add(browserLife).Unix(), 10) + "." + auth.Token()
	return v + "." + q.browserMAC(v, u)
}

func (q *request) browserMAC(v string, u row) string {
	key := hmac.New(sha256.New, q.signer.Seed())
	key.Write([]byte("scve browser cookie v1"))
	m := hmac.New(sha256.New, key.Sum(nil))
	fmt.Fprintf(m, "%s\x00%s\x00%s", v, u["id"], u["password_hash"])
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (q *request) knownBrowser(v string, u row) bool {
	i := strings.LastIndexByte(v, '.')
	if u == nil || i < 0 || !hmac.Equal([]byte(v[i+1:]), []byte(q.browserMAC(v[:i], u))) {
		return false
	}
	expiry, _, _ := strings.Cut(v, ".")
	return q.now.Unix() < number(expiry)
}

func (q *request) login() any {
	var b struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	q.decode(&b)
	u := q.one("SELECT * FROM users WHERE name=?", b.Name)
	counters := q.checkPassword(b.Name, b.Password, u, 401)
	q.checkCode(u, b.Code, counters, 401)
	return q.signIn(u)
}

func (q *request) signIn(u row) object {
	q.actor = u["name"]
	q.via = "ui"
	token := auth.Token()
	csrf := auth.Token()
	q.onCommit(func() {
		q.sessions[auth.Hash(token)] = session{uid: number(u["id"]), csrf: csrf, expires: q.now.Add(7 * 24 * time.Hour), account: accountState(u)}
	})
	q.cookies = []*http.Cookie{cookie(cookieName, token, 7*24*time.Hour), cookie(browserName, q.newBrowser(u), browserLife)}
	return object{"csrf_token": csrf, "name": u["name"], "role": u["role"], "language": u["language"], "two_factor": u["totp_secret"] != ""}
}

func (q *request) logout() any {
	c, _ := q.Cookie(cookieName)
	q.afterCommit = func() { delete(q.sessions, auth.Hash(c.Value)) }
	q.cookies = []*http.Cookie{cookie(cookieName, "", -1)} // the browser stays known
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
	u := q.one("SELECT name,role,password_hash,totp_secret FROM users WHERE id=? AND disabled=0", q.uid)
	if u == nil {
		fail(401)
	}
	if q.via == "ui" && !q.sameAccount(u) {
		fail(401)
	}
	q.role = u["role"]
	if q.via == "ui" {
		q.actor = u["name"]
	}
}

func (q *request) sameAccount(u row) bool {
	c, _ := q.Cookie(cookieName)
	key := auth.Hash(c.Value)
	s := q.sessions[key]
	if s.account == "" { // taken over from a version that did not save it
		s.account = accountState(u)
		q.sessions[key] = s
	}
	return s.account == accountState(u)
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
