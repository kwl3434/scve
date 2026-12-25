package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// Time-based one-time codes (RFC 6238) with the values that every
// authenticator app supports: SHA-1, 6 digits, 30 seconds. They need no
// connection, so they also work in a closed network.

const codeSeconds = 30

var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTPSecret makes a new shared secret in the form that people type into an app.
func TOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return base32Text.EncodeToString(b)
}

// TOTPCode is the code of a 30-second step.
func TOTPCode(secret string, step int64) string {
	key, _ := base32Text.DecodeString(secret)
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[at:])&0x7fffffff%1000000)
}

// CheckTOTP accepts the code of now, of the step before and of the one after,
// because clocks differ. Codes up to the step used last are refused: each
// works once. It returns the step to remember.
func CheckTOTP(secret, code string, now time.Time, used int64) (int64, bool) {
	code = strings.Join(strings.Fields(code), "")
	if secret == "" || len(code) != 6 {
		return 0, false
	}
	current, found := now.Unix()/codeSeconds, int64(0)
	for step := current - 1; step <= current+1; step++ {
		if subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code)) == 1 && step > used {
			found = step
		}
	}
	return found, found != 0
}
