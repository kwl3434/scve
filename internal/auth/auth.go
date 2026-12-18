package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"

	"golang.org/x/crypto/argon2"
)

func Token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Hash(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func Password(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	return hex.EncodeToString(append(salt, argon2.IDKey([]byte(password), salt, 2, 19456, 1, 32)...))
}

func Verify(password, encoded string) bool {
	b, err := hex.DecodeString(encoded)
	valid := err == nil && len(b) == 48
	if !valid {
		b = make([]byte, 48)
	}
	key := argon2.IDKey([]byte(password), b[:16], 2, 19456, 1, 32)
	return subtle.ConstantTimeCompare(key, b[16:]) == 1 && valid
}
