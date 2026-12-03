package oidc_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // x5t is a SHA-1 thumbprint (RFC 7515 4.1.7)
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	clientID     = "client-1"
	clientSecret = "s3cret"
)

var b64 = base64.RawURLEncoding

// fakeProvider is a minimal OpenID provider: discovery, JWKS, and a token
// endpoint that enforces single-use codes and PKCE.
type fakeProvider struct {
	*httptest.Server
	key *rsa.PrivateKey

	// Set before the first request; read-only afterwards.
	claims  func(map[string]any) // edits the default ID token claims
	header  func(map[string]any) // edits the default JOSE header
	signKey *rsa.PrivateKey      // signs with this key instead of key
	// clientCert, if set, authenticates the client by a JWT assertion
	// signed with its key instead of by the secret.
	clientCert *x509.Certificate
	// endSession, if set, is advertised as end_session_endpoint.
	endSession string

	mu     sync.Mutex
	grants map[string]grant
}

type grant struct {
	challenge string
	nonce     string
}

type option func(*fakeProvider)

func withClaims(f func(map[string]any)) option { return func(p *fakeProvider) { p.claims = f } }
func withHeader(f func(map[string]any)) option { return func(p *fakeProvider) { p.header = f } }
func withSignKey(k *rsa.PrivateKey) option     { return func(p *fakeProvider) { p.signKey = k } }
func withClientCert(c *x509.Certificate) option { return func(p *fakeProvider) { p.clientCert = c } }
func withEndSession(path string) option         { return func(p *fakeProvider) { p.endSession = path } }

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newProvider(t *testing.T, opts ...option) *fakeProvider {
	t.Helper()
	p := &fakeProvider{key: newKey(t), grants: make(map[string]grant)}
	for _, o := range opts {
		o(p)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("POST /token", p.token)
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

// issue records an authorization and returns its code, as the provider's
// authorization endpoint would after the user signs in.
func (p *fakeProvider) issue(challenge, nonce string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	code := rand.Text()
	p.grants[code] = grant{challenge: challenge, nonce: nonce}
	return code
}

func (p *fakeProvider) discovery(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"issuer":                                p.URL,
		"authorization_endpoint":                p.URL + "/auth",
		"token_endpoint":                        p.URL + "/token",
		"jwks_uri":                              p.URL + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	if p.endSession != "" {
		doc["end_session_endpoint"] = p.URL + p.endSession
	}
	writeJSON(w, doc)
}

func (p *fakeProvider) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := p.key.PublicKey
	writeJSON(w, map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
		"n": b64.EncodeToString(pub.N.Bytes()),
		"e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func (p *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if p.clientCert != nil {
		if err := p.checkAssertion(r); err != nil {
			oauthError(w, http.StatusUnauthorized, "invalid_client")
			return
		}
	} else {
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		if id != clientID || secret != clientSecret {
			oauthError(w, http.StatusUnauthorized, "invalid_client")
			return
		}
	}
	p.mu.Lock()
	g, ok := p.grants[r.PostForm.Get("code")]
	delete(p.grants, r.PostForm.Get("code")) // single use
	p.mu.Unlock()
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if b64.EncodeToString(sum[:]) != g.challenge {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	now := time.Now()
	claims := map[string]any{
		"iss": p.URL, "aud": clientID, "sub": "u-123",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"nonce": g.nonce, "email": "ann@acme.com", "email_verified": true,
		"groups": []string{"eng", "admins"},
	}
	if p.claims != nil {
		p.claims(claims)
	}
	header := map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}
	if p.header != nil {
		p.header(header)
	}
	key := p.key
	if p.signKey != nil {
		key = p.signKey
	}
	idToken, err := signJWT(header, claims, key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": idToken,
	})
}

func signJWT(header, claims map[string]any, key *rsa.PrivateKey) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	if header["alg"] == "none" {
		return input + ".", nil
	}
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// checkAssertion verifies an RFC 7523 client assertion as Entra ID does:
// RS256 over the certificate's key, thumbprints that name the certificate,
// the token endpoint as audience, and the client as issuer and subject.
func (p *fakeProvider) checkAssertion(r *http.Request) error {
	if _, _, basic := r.BasicAuth(); basic || r.PostForm.Has("client_secret") {
		return errors.New("secret sent with an assertion")
	}
	if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		return errors.New("wrong assertion type")
	}
	parts := strings.Split(r.PostForm.Get("client_assertion"), ".")
	if len(parts) != 3 {
		return errors.New("not a JWS")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	pub, ok := p.clientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("certificate key is not RSA")
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	var header map[string]string
	var claims struct {
		Aud, Iss, Sub, Jti string
		Exp, Nbf           int64
	}
	for i, v := range []any{&header, &claims} {
		raw, err := b64.DecodeString(parts[i])
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return err
		}
	}
	s1 := sha1.Sum(p.clientCert.Raw) //nolint:gosec // see import
	s256 := sha256.Sum256(p.clientCert.Raw)
	now := time.Now().Unix()
	switch {
	case header["alg"] != "RS256":
		return errors.New("alg is not RS256")
	case header["x5t"] != b64.EncodeToString(s1[:]) || header["x5t#S256"] != b64.EncodeToString(s256[:]):
		return errors.New("thumbprints do not name the certificate")
	case claims.Aud != p.URL+"/token" || claims.Iss != clientID || claims.Sub != clientID || claims.Jti == "":
		return errors.New("wrong audience, issuer, subject or no jti")
	case claims.Exp <= now || claims.Exp > now+600 || claims.Nbf > now+60:
		return errors.New("assertion not current")
	}
	return nil
}
