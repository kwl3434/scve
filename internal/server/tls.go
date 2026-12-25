package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/kwl3434/scve/internal/auth"
)

const certificateFile = "server.pem"

// Certificate returns the leaf fingerprint over DER. Keep a generated key and
// certificate in one owner-only PEM file so subsequent starts use the same pin.
func (s *Server) Certificate(cert, key string) (tls.Certificate, string, error) {
	var empty tls.Certificate
	if (cert == "") != (key == "") {
		return empty, "", os.ErrInvalid
	}
	if cert == "" {
		cert = filepath.Join(s.DataDir, certificateFile)
		key = cert
		if _, err := os.Stat(cert); os.IsNotExist(err) {
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return empty, "", err
			}
			serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
			if err != nil {
				return empty, "", err
			}
			now := s.Now()
			tpl := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
			if u, e := url.Parse(s.PublicURL); e == nil && u.Hostname() != "" {
				if ip := net.ParseIP(u.Hostname()); ip != nil {
					tpl.IPAddresses = append(tpl.IPAddresses, ip)
				} else {
					tpl.DNSNames = append(tpl.DNSNames, u.Hostname())
				}
			}
			der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
			if err != nil {
				return empty, "", err
			}
			priv, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				return empty, "", err
			}
			data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})...)
			f, err := auth.CreatePrivate(cert)
			if err != nil {
				return empty, "", err
			}
			_, err = f.Write(data)
			ce := f.Close()
			if err != nil {
				return empty, "", err
			}
			if ce != nil {
				return empty, "", ce
			}
		}
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return empty, "", err
	}
	sum := sha256.Sum256(pair.Certificate[0])
	return pair, hex.EncodeToString(sum[:]), nil
}
