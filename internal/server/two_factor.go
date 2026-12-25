package server

import (
	"crypto/rand"
	"net/url"
	"strings"

	"github.com/kwl3434/scve/internal/auth"
	"rsc.io/qr"
)

// Two-factor sign-in: the password and a code from an app on the phone of the
// user. Everybody turns it on for the own account.
//
// limitCode is for one account and all addresses together. It keeps somebody
// who knows the password from trying codes from many addresses.
const (
	limitCode     = 10
	recoveryCodes = 10
)

// account handles what people change about their own account: me/...
func (q *request) account(path string) any {
	switch q.Method + " " + path {
	case "POST password":
		return q.changePassword()
	case "POST two-factor":
		return q.startTwoFactor()
	case "PUT two-factor":
		return q.enableTwoFactor()
	case "POST two-factor/off":
		return q.disableTwoFactor()
	}
	fail(404)
	return nil
}

// checkCode is the second step after checkPassword.
func (q *request) checkCode(u row, code string, counters []counter, wrong int) {
	if u["totp_secret"] == "" {
		return
	}
	if strings.TrimSpace(code) == "" {
		q.errorCode = "code_required"
		fail(wrong)
	}
	if len(counters) > 1 { // not a browser that signed in before
		counters = append(counters, counter{"code:" + u["id"], limitCode})
	}
	q.checkLimits(counters)
	if step, ok := auth.CheckTOTP(u["totp_secret"], code, q.now, number(u["totp_step"])); ok {
		q.exec("UPDATE users SET totp_step=? WHERE id=?", step, u["id"])
		return
	}
	if len(q.rows("DELETE FROM recovery_codes WHERE user_id=? AND hash=? RETURNING user_id", u["id"], recoveryHash(code))) == 1 {
		q.auditDetail = object{"recovery_code": true}
		return
	}
	q.countMistake(counters)
	q.errorCode = "wrong_code"
	fail(wrong)
}

// A recovery code has 50 random bits, so a plain hash is enough.
func newRecoveryCode() string {
	s := strings.ToLower(rand.Text()[:10])
	return s[:5] + "-" + s[5:]
}

// recoveryHash ignores spaces, dashes and case. The codes have no 0 and 1, so
// these are a misread o and l.
func recoveryHash(code string) string {
	return auth.Hash(strings.NewReplacer("-", "", " ", "", "0", "o", "1", "l").Replace(strings.ToLower(strings.TrimSpace(code))))
}

// startTwoFactor makes a secret for the app. It counts only after the first
// code from the app: a mistake while scanning must not lock anybody out.
func (q *request) startTwoFactor() any {
	var b struct {
		Current string `json:"current"`
	}
	q.decode(&b)
	u := q.one("SELECT * FROM users WHERE id=?", q.uid)
	q.confirmPassword(u, b.Current)
	if u["totp_secret"] != "" {
		fail(409)
	}
	secret := auth.TOTPSecret()
	q.changeSession(func(s *session) { s.secret = secret })
	issuer := "scve"
	if server, err := url.Parse(q.PublicURL); err == nil && server.Hostname() != "" {
		issuer += " " + server.Hostname()
	}
	uri := "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(u["name"]) +
		"?secret=" + secret + "&issuer=" + url.PathEscape(issuer)
	code, err := qr.Encode(uri, qr.M)
	check(err)
	picture := make([]string, code.Size)
	for y := range picture {
		line := make([]byte, code.Size)
		for x := range line {
			line[x] = '0'
			if code.Black(x, y) {
				line[x] = '1'
			}
		}
		picture[y] = string(line)
	}
	return object{"secret": secret, "uri": uri, "qr": picture}
}

func (q *request) enableTwoFactor() any {
	var b struct {
		Code string `json:"code"`
	}
	q.decode(&b)
	u := q.one("SELECT * FROM users WHERE id=?", q.uid)
	secret := q.session().secret
	if secret == "" || u["totp_secret"] != "" {
		fail(409)
	}
	step, ok := auth.CheckTOTP(secret, b.Code, q.now, 0)
	if !ok {
		q.errorCode = "wrong_code"
		fail(400)
	}
	u["totp_secret"] = secret
	q.exec("UPDATE users SET totp_secret=?,totp_step=? WHERE id=?", secret, step, q.uid)
	q.exec("DELETE FROM recovery_codes WHERE user_id=?", q.uid)
	codes := make([]string, recoveryCodes)
	for i := range codes {
		codes[i] = newRecoveryCode()
		q.exec("INSERT INTO recovery_codes(user_id,hash) VALUES(?,?)", q.uid, recoveryHash(codes[i]))
	}
	// The other sign-ins of the account end: they had no second step.
	q.changeSession(func(s *session) { s.secret, s.account = "", accountState(u) })
	return object{"recovery_codes": codes}
}

func (q *request) disableTwoFactor() any {
	var b struct {
		Current string `json:"current"`
		Code    string `json:"code"`
	}
	q.decode(&b)
	u := q.one("SELECT * FROM users WHERE id=?", q.uid)
	counters := q.confirmPassword(u, b.Current)
	if u["totp_secret"] == "" {
		fail(409)
	}
	q.checkCode(u, b.Code, counters, 403)
	q.clearTwoFactor(q.uid)
	u["totp_secret"] = ""
	q.changeSession(func(s *session) { s.account = accountState(u) })
	q.status = 204
	return nil
}

// clearTwoFactor also ends the sign-ins of the account, see accountState.
func (q *request) clearTwoFactor(uid int64) {
	q.exec("UPDATE users SET totp_secret='',totp_step=0 WHERE id=?", uid)
	q.exec("DELETE FROM recovery_codes WHERE user_id=?", uid)
}

// session is the sign-in of this request.
func (q *request) session() session {
	c, _ := q.Cookie(cookieName)
	return q.sessions[auth.Hash(c.Value)]
}

func (q *request) changeSession(change func(*session)) {
	c, _ := q.Cookie(cookieName)
	key := auth.Hash(c.Value)
	q.onCommit(func() {
		s := q.sessions[key]
		change(&s)
		q.sessions[key] = s
	})
}

// accountState ties a sign-in to the password and the second step it was made
// with. It ends when one of them changes, also when that happens outside this
// process ("scve serve reset-password").
func accountState(u row) string { return auth.Hash(u["password_hash"] + u["totp_secret"]) }
