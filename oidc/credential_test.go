package oidc_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/jmurray2011/authkit/oidc"
)

func selfSigned(t *testing.T, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client-1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestCertificateCredential signs in as a client that proves itself with a
// certificate, as Entra ID allows, instead of a shared secret.
func TestCertificateCredential(t *testing.T) {
	key := newKey(t)
	cert := selfSigned(t, key)
	p := newProvider(t, withClientCert(cert))
	c := connector(t, p, func(cfg *oidc.Config) {
		cfg.ClientSecret = ""
		cfg.ClientCertificate = cert
		cfg.ClientKey = key
	})
	pending, q := authorize(t, c, p)
	got, err := c.Finish(t.Context(), pending, q)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got.Subject != "u-123" {
		t.Errorf("Finish = %+v", got)
	}

	// The provider refuses a secret where it expects an assertion.
	secret := connector(t, p)
	pending, q = authorize(t, secret, p)
	if _, err := secret.Finish(t.Context(), pending, q); err == nil {
		t.Error("secret accepted by a provider that expects a certificate")
	}
}

func TestCredentialConfig(t *testing.T) {
	p := newProvider(t)
	key := newKey(t)
	cert := selfSigned(t, key)
	base := oidc.Config{ConnectionID: conn, Issuer: p.URL, ClientID: clientID, RedirectURL: "https://app.example/callback"}
	tests := []struct {
		name string
		edit func(*oidc.Config)
	}{
		{"secret and certificate", func(c *oidc.Config) { c.ClientSecret = "s"; c.ClientCertificate = cert; c.ClientKey = key }},
		{"certificate without key", func(c *oidc.Config) { c.ClientCertificate = cert }},
		{"key without certificate", func(c *oidc.Config) { c.ClientKey = key }},
		{"key that does not match the certificate", func(c *oidc.Config) { c.ClientCertificate = cert; c.ClientKey = newKey(t) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.edit(&cfg)
			if _, err := oidc.New(t.Context(), cfg); err == nil {
				t.Fatal("New accepted an invalid credential")
			}
		})
	}
}

// TestEndSessionURL signs the user out at the provider too, returning them
// to the app afterwards.
func TestEndSessionURL(t *testing.T) {
	p := newProvider(t, withEndSession("/logout"))
	c := connector(t, p, func(cfg *oidc.Config) { cfg.PostLogoutRedirectURL = "http://127.0.0.1/" })
	raw, err := c.EndSessionURL(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != p.URL+"/logout" ||
		u.Query().Get("client_id") != clientID || u.Query().Get("post_logout_redirect_uri") != "http://127.0.0.1/" {
		t.Errorf("EndSessionURL = %s", raw)
	}

	// A provider without an end-session endpoint has nothing to sign out of.
	plain := connector(t, newProvider(t))
	if raw, err := plain.EndSessionURL(t.Context()); err != nil || raw != "" {
		t.Errorf("EndSessionURL without endpoint = %q, %v", raw, err)
	}

	bad := oidc.Config{
		ConnectionID: conn, Issuer: p.URL, ClientID: clientID, RedirectURL: "https://app.example/callback",
		PostLogoutRedirectURL: "http://app.example/",
	}
	if _, err := oidc.New(t.Context(), bad); err == nil {
		t.Error("New accepted a plain http post-logout URL")
	}
}
