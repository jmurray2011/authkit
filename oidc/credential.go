package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // x5t is defined as a SHA-1 thumbprint (RFC 7515 4.1.7)
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

const (
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// assertionTTL bounds a client assertion's life: long enough for one
	// token request, short enough that a captured one is soon useless.
	assertionTTL = 5 * time.Minute
)

// certCredential signs client assertions with a certificate's key.
type certCredential struct {
	key     *rsa.PrivateKey
	x5t     string
	x5tS256 string
}

func newCertCredential(cfg Config) (*certCredential, error) {
	cert, key := cfg.ClientCertificate, cfg.ClientKey
	switch {
	case cert == nil && key == nil:
		return nil, nil //nolint:nilnil // no certificate credential configured
	case cert == nil || key == nil:
		return nil, errors.New("oidc: ClientCertificate and ClientKey go together")
	case cfg.ClientSecret != "":
		return nil, errors.New("oidc: set ClientSecret or a certificate, not both")
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("oidc: ClientKey is not the key of ClientCertificate")
	}
	s1 := sha1.Sum(cert.Raw) //nolint:gosec // see import
	s256 := sha256.Sum256(cert.Raw)
	enc := base64.RawURLEncoding
	return &certCredential{key: key, x5t: enc.EncodeToString(s1[:]), x5tS256: enc.EncodeToString(s256[:])}, nil
}

// assertion returns a signed RFC 7523 client assertion for the token
// endpoint aud. The header names the certificate by both thumbprints, which
// Entra ID uses to find the registered certificate.
func (c *certCredential) assertion(aud, clientID string, now time.Time) (string, error) {
	header, err := json.Marshal(map[string]string{
		"alg": "RS256", "typ": "JWT", "x5t": c.x5t, "x5t#S256": c.x5tS256,
	})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"aud": aud, "iss": clientID, "sub": clientID, "jti": rand.Text(),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(assertionTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + enc.EncodeToString(sig), nil
}
