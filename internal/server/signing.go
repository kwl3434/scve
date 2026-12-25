package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/kwl3434/scve/internal/auth"
	"github.com/kwl3434/scve/internal/i18n"
	"github.com/kwl3434/scve/internal/jobsig"
)

// SigningKeyFile is the server's Ed25519 job signing key inside the data
// directory (M3b "Jobs and signing"). It holds the base64 seed, mode 0600.
const SigningKeyFile = "signing.key"

var errSigningKey = errors.New("signing key is unreadable")

// signingKey loads DATA/signing.key or creates it on first start. A new key
// is written to a private temporary file and linked into place, so a crash
// never leaves a half-written key and a concurrent start never replaces one.
// Agents only accept jobs of the key they were enrolled with, so a new key
// must not silently replace a lost one.
func signingKey(dir string, enrolled func() bool) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, SigningKeyFile)
	if key, err := readSigningKey(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if enrolled() {
		return nil, ErrNoSigningKey
	}
	_, priv, err := jobsig.GenerateKey()
	if err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, ".signing-"+rand.Text())
	f, err := auth.CreatePrivate(tmp)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return nil, err
	}
	if err := os.Link(tmp, path); err != nil && !os.IsExist(err) {
		return nil, err
	}
	return readSigningKey(path)
}

func readSigningKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !privateSigningKey(f, info.Mode()) {
		return nil, errors.New(i18n.T(i18n.Lang(""), permissionHint))
	}
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errSigningKey
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKey returns the server's job signing public key (base64), the value
// POST /agent/enroll returns as server_key.
func (s *Server) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.signer.Public().(ed25519.PublicKey))
}
