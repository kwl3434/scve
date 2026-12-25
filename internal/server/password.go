package server

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/kwl3434/scve/internal/auth"
)

const minPassword = 12

var (
	ErrWeakPassword = errors.New("the password is too easy to guess")
	ErrNoUser       = errors.New("there is no such user")
)

// strongPassword is what a new password needs: length, which matters most, and
// not only a few characters or the name. Passwords from before still work.
func strongPassword(name, password string) bool {
	different := map[rune]bool{}
	for _, r := range password {
		different[r] = true
	}
	rest := strings.ToLower(password)
	if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
		rest = strings.ReplaceAll(rest, name, "")
	}
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= minPassword && len(password) <= 1024 &&
		len(different) >= 5 && utf8.RuneCountInString(rest) >= 8
}

// checkPassword counts mistakes like a sign-in does and ends the request with
// the given status after a wrong password, or with 429 after too many.
func (q *request) checkPassword(name, password string, u row, wrong int) []counter {
	counters := q.counters(name, u)
	q.checkLimits(counters)
	if !auth.Verify(password, u["password_hash"]) || u["disabled"] != "0" {
		q.countMistake(counters)
		fail(wrong)
	}
	q.onCommit(func() { delete(q.attempts, counters[0].key) })
	return counters
}

func (q *request) checkLimits(counters []counter) {
	for _, c := range counters {
		l := q.attempts[c.key]
		if !q.now.Before(l.until) {
			delete(q.attempts, c.key)
		} else if l.n >= c.max {
			fail(429)
		}
	}
}

func (q *request) countMistake(counters []counter) {
	for _, c := range counters {
		l := q.attempts[c.key]
		l.n++
		l.until = q.now.Add(lockTime)
		q.attempts[c.key] = l
	}
}

// confirmPassword asks a signed-in person for the password again.
func (q *request) confirmPassword(u row, password string) []counter {
	q.errorCode = "wrong_password"
	counters := q.checkPassword(u["name"], password, u, 403)
	q.errorCode = ""
	return counters
}

// changePassword is POST /me/password, for the signed-in person only. All
// other sign-ins and the API tokens of the account end, as after a change by
// an administrator.
func (q *request) changePassword() any {
	var b struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	q.decode(&b)
	u := q.one("SELECT * FROM users WHERE id=?", q.uid)
	q.confirmPassword(u, b.Current)
	if b.New == b.Current || !strongPassword(u["name"], b.New) {
		q.errorCode = "weak_password"
		fail(400)
	}
	u["password_hash"] = auth.Password(b.New)
	q.exec("UPDATE users SET password_hash=? WHERE id=?", u["password_hash"], q.uid)
	q.revokeUserAccess(q.uid)
	return q.signIn(u)
}

// ResetPassword is for the person who runs the host of the manager, when
// nobody can sign in any more. It also works while the manager runs. It enables
// the account again and turns two-factor sign-in off, because the phone may be
// lost too. All sign-ins of the account end, see accountState.
func ResetPassword(dir, name, password string) error {
	s, err := open(Config{DataDir: dir})
	if err != nil {
		return err
	}
	defer s.Close()
	if !strongPassword(name, password) {
		return ErrWeakPassword
	}
	found := false
	err = s.transaction(context.Background(), func(q *request) {
		u := q.one("SELECT id FROM users WHERE name=?", name)
		if found = u != nil; !found {
			return
		}
		q.exec("UPDATE users SET password_hash=?,disabled=0 WHERE id=?", auth.Password(password), u["id"])
		q.exec("DELETE FROM tokens WHERE created_by=? AND kind!='agent'", u["id"])
		q.clearTwoFactor(number(u["id"]))
		q.audit("system", "api", "reset-password", "users/"+u["id"])
	})
	if err == nil && !found {
		err = ErrNoUser
	}
	return err
}
