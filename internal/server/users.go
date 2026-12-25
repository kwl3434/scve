package server

import (
	"slices"
	"strings"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/i18n"
)

func (q *request) user() any {
	var b struct {
		Name     string  `json:"name"`
		Password string  `json:"password"`
		Role     string  `json:"role"`
		Language string  `json:"language"`
		Disabled bool    `json:"disabled"`
		Teams    []int64 `json:"team_ids"`
		// Only false, for somebody who lost the phone and the recovery codes.
		TwoFactor *bool `json:"two_factor"`
	}
	id := number(q.id)
	var hash, previousName, previousRole string
	if id != 0 {
		u := q.one("SELECT * FROM users WHERE id=?", id)
		if u == nil {
			fail(404)
		}
		b.Name = u["name"]
		previousName = b.Name
		b.Role = u["role"]
		previousRole = b.Role
		b.Language = u["language"]
		b.Disabled = u["disabled"] == "1"
		hash = u["password_hash"]
	}
	q.decode(&b)
	// An account stored with a bad name can still be disabled or renamed.
	if b.Name != previousName && !ValidUserName(b.Name) || strings.TrimSpace(b.Name) == "" || !slices.Contains([]string{"admin", "remediator", "auditor"}, b.Role) || b.Language != "" && !slices.Contains(i18n.Languages, b.Language) {
		fail(400)
	}
	if q.one("SELECT id FROM users WHERE name=? AND id<>?", b.Name, id) != nil {
		fail(409)
	}
	if b.TwoFactor != nil {
		if *b.TwoFactor || id == 0 {
			fail(400)
		}
		if id == q.uid { // needs the own password and code: me/two-factor/off
			fail(403)
		}
		q.clearTwoFactor(id)
	}
	if b.Password != "" {
		if !strongPassword(b.Name, b.Password) {
			q.errorCode = "weak_password"
			fail(400)
		}
		hash = auth.Password(b.Password)
	}
	if hash == "" {
		fail(400)
	}
	if id == 0 {
		id = q.exec("INSERT INTO users(name,password_hash,role,language,disabled) VALUES(?,?,?,?,?)", b.Name, hash, b.Role, b.Language, b.Disabled)
	} else {
		if id == q.uid && (b.Disabled || b.Role != "admin") {
			fail(403)
		}
		q.exec("UPDATE users SET name=?,password_hash=?,role=?,language=?,disabled=? WHERE id=?", b.Name, hash, b.Role, b.Language, b.Disabled, id)
	}
	if b.Teams != nil {
		q.exec("DELETE FROM team_members WHERE user_id=?", id)
		for _, tid := range b.Teams {
			if q.one("SELECT id FROM teams WHERE id=?", tid) == nil {
				fail(400)
			}
			q.exec("INSERT OR IGNORE INTO team_members VALUES(?,?)", id, tid)
		}
	}
	if previousRole != "" && (b.Disabled || b.Password != "" || previousRole != b.Role) {
		q.revokeUserAccess(id)
	}
	return object{"id": id, "name": b.Name}
}

func (q *request) revokeUserAccess(id int64) {
	// Record the affected token IDs in the same transaction as the user
	// change. Agent credentials are independent of the issuing account.
	for _, token := range q.rows("DELETE FROM tokens WHERE created_by=? AND kind!='agent' RETURNING id", id) {
		q.audit(q.actor, q.via, "revoke", "tokens/"+token["id"])
	}
	q.onCommit(func() {
		for key, s := range q.sessions {
			if s.uid == id {
				delete(q.sessions, key)
			}
		}
	})
}
