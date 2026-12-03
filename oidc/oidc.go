// Package oidc signs users in through an OpenID Connect provider. It runs
// the authorization code flow with PKCE and turns the verified ID token into
// an [authkit.Assertion] for package signin.
//
// The package is headless. [Connector.Begin] returns the URL to send the
// browser to and a [Pending] sign-in. The caller keeps the Pending value
// bound to that browser, typically in an HttpOnly, Secure, SameSite=Lax
// cookie or in server-side state keyed by one, and passes it to
// [Connector.Finish] when the provider redirects back. Binding it to the
// browser is what stops login cross-site request forgery.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/jmurray2011/authkit"
)

// Default values for zero [Config] fields.
const (
	DefaultPendingTTL = 10 * time.Minute
	DefaultTimeout    = 10 * time.Second
)

// Errors returned by [Connector.Finish]. Callers should treat them all as a
// failed sign-in and start over.
var (
	ErrWrongConnection = errors.New("oidc: pending sign-in is for another connection")
	ErrStateMismatch   = errors.New("oidc: state does not match pending sign-in")
	ErrExpired         = errors.New("oidc: pending sign-in expired")
	ErrIssuerMismatch  = errors.New("oidc: callback from unexpected issuer")
	ErrMissingCode     = errors.New("oidc: callback has no authorization code")
	ErrMissingIDToken  = errors.New("oidc: token response has no ID token")
	ErrInvalidIDToken  = errors.New("oidc: invalid ID token")
	ErrNonceMismatch   = errors.New("oidc: ID token nonce does not match pending sign-in")
	// ErrGroupsOverage reports a groups claim the provider left out of the
	// token for having too many values, pointing elsewhere instead.
	ErrGroupsOverage = errors.New("oidc: groups claim is not in the token (too many groups)")
)

// ProviderError is an error the provider reported on the callback, such as
// "access_denied".
type ProviderError struct {
	Code        string
	Description string
}

// Error returns the provider's error code and description.
func (e ProviderError) Error() string {
	if e.Description == "" {
		return "oidc: provider error: " + e.Code
	}
	return "oidc: provider error: " + e.Code + ": " + e.Description
}

// Config configures a [Connector] for one authkit connection.
type Config struct {
	ConnectionID authkit.ConnectionID
	// Issuer is the provider's issuer URL. Like RedirectURL, it must use
	// https unless its host is a loopback address.
	Issuer   string
	ClientID string
	// The client authenticates to the token endpoint with ClientSecret,
	// or with a certificate: ClientCertificate and its ClientKey sign an
	// RFC 7523 client assertion, the certificate credential Microsoft
	// Entra ID accepts. Set one or the other; neither makes a public
	// client.
	ClientSecret      string
	ClientCertificate *x509.Certificate
	ClientKey         *rsa.PrivateKey
	// RedirectURL is the callback URL registered with the provider.
	RedirectURL string
	// PostLogoutRedirectURL is where the provider sends the browser after
	// [Connector.EndSessionURL] signs the user out there. Empty leaves it
	// to the provider.
	PostLogoutRedirectURL string
	// Scopes are requested in addition to "openid". Nil means "email" and
	// "profile".
	Scopes []string
	// GroupsClaim names the ID token claim that lists the user's groups.
	// Empty means the provider sends no groups.
	GroupsClaim string
	// TrustEmail treats the email claim as verified when the provider
	// omits email_verified, as some do. Set it only for a provider the
	// connection's org controls and whose email claim cannot be set to an
	// address the user does not own. Microsoft Entra ID's can: use
	// EmailVerifiedClaim with it instead. An explicit false is never
	// overridden.
	TrustEmail bool
	// EmailVerifiedClaim names the claim that reports whether the email
	// is verified, for providers that do not send email_verified. Empty
	// means email_verified. For Entra ID, add the optional claim xms_edov
	// to the app and set this to "xms_edov".
	EmailVerifiedClaim string
	// HTTPClient makes discovery, key and token requests. Nil means a
	// client with a DefaultTimeout timeout.
	HTTPClient *http.Client
	// PendingTTL bounds how long a sign-in may take. Zero means
	// DefaultPendingTTL.
	PendingTTL time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// Connector runs sign-ins against one provider. Create one with [New]. A
// Connector is safe for concurrent use.
type Connector struct {
	cfg        Config
	oauth      oauth2.Config
	verifier   *gooidc.IDTokenVerifier
	client     *http.Client
	cred       *certCredential
	endSession string
}

// New fetches the provider's discovery document and returns a Connector
// for it.
func New(ctx context.Context, cfg Config) (*Connector, error) {
	if cfg.ConnectionID == "" || cfg.ClientID == "" {
		return nil, errors.New("oidc: ConnectionID and ClientID are required")
	}
	if err := checkURL("Issuer", cfg.Issuer); err != nil {
		return nil, err
	}
	if err := checkURL("RedirectURL", cfg.RedirectURL); err != nil {
		return nil, err
	}
	if cfg.PostLogoutRedirectURL != "" {
		if err := checkURL("PostLogoutRedirectURL", cfg.PostLogoutRedirectURL); err != nil {
			return nil, err
		}
	}
	cred, err := newCertCredential(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: DefaultTimeout}
	}
	if cfg.PendingTTL == 0 {
		cfg.PendingTTL = DefaultPendingTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	scopes := cfg.Scopes
	if scopes == nil {
		scopes = []string{"email", "profile"}
	}
	scopes = append([]string{gooidc.ScopeOpenID}, slices.DeleteFunc(slices.Clone(scopes), func(s string) bool {
		return s == gooidc.ScopeOpenID
	})...)

	p, err := gooidc.NewProvider(gooidc.ClientContext(ctx, cfg.HTTPClient), cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery for %s: %w", cfg.Issuer, err)
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidc: discovery for %s: %w", cfg.Issuer, err)
	}
	if meta.EndSession != "" {
		if err := checkURL("end_session_endpoint", meta.EndSession); err != nil {
			return nil, err
		}
	}
	endpoint := p.Endpoint()
	if cred != nil {
		// The assertion replaces the secret; client_id goes in the body.
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	return &Connector{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
		},
		verifier:   p.Verifier(&gooidc.Config{ClientID: cfg.ClientID, Now: cfg.Now}),
		client:     cfg.HTTPClient,
		cred:       cred,
		endSession: meta.EndSession,
	}, nil
}

// EndSessionURL is where to send the browser to sign the user out at the
// provider too (OpenID Connect RP-Initiated Logout), or "" when the
// provider advertises no end_session_endpoint.
func (c *Connector) EndSessionURL(context.Context) (string, error) {
	if c.endSession == "" {
		return "", nil
	}
	u, err := url.Parse(c.endSession)
	if err != nil {
		return "", fmt.Errorf("oidc: end_session_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("client_id", c.cfg.ClientID)
	if c.cfg.PostLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", c.cfg.PostLogoutRedirectURL)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// checkURL requires an absolute https URL, or http on a loopback host for
// local development.
func checkURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("oidc: %s %q is not an absolute URL", field, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "localhost" || net.ParseIP(host).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("oidc: %s %q must use https", field, raw)
}

// Pending is a sign-in in progress. It holds the PKCE verifier, a secret,
// so keep it where only the browser that started the sign-in, and this
// server, can reach it.
type Pending struct {
	ConnectionID authkit.ConnectionID
	State        string
	Nonce        string
	Verifier     string
	Expires      time.Time
}

// Begin starts a sign-in. It returns the provider URL to redirect the
// browser to and the Pending sign-in to keep until [Connector.Finish].
func (c *Connector) Begin() (string, Pending) {
	p := Pending{
		ConnectionID: c.cfg.ConnectionID,
		State:        rand.Text(),
		Nonce:        rand.Text(),
		Verifier:     oauth2.GenerateVerifier(),
		Expires:      c.cfg.Now().Add(c.cfg.PendingTTL),
	}
	u := c.oauth.AuthCodeURL(p.State, gooidc.Nonce(p.Nonce), oauth2.S256ChallengeOption(p.Verifier))
	return u, p
}

// Finish completes the sign-in p from the query parameters of the
// provider's redirect. It checks the state, exchanges the code with the
// PKCE verifier, and verifies the ID token's signature, issuer, audience,
// expiry and nonce before returning the assertion.
//
// A pending sign-in must complete one sign-in at most. Finish does not
// consume it: consume it atomically, either before calling Finish or
// after Finish succeeds and before acting on the result.
func (c *Connector) Finish(ctx context.Context, p Pending, q url.Values) (authkit.Assertion, error) {
	if p.ConnectionID != c.cfg.ConnectionID {
		return authkit.Assertion{}, ErrWrongConnection
	}
	if p.State == "" || !equal(q.Get("state"), p.State) {
		return authkit.Assertion{}, ErrStateMismatch
	}
	if !c.cfg.Now().Before(p.Expires) {
		return authkit.Assertion{}, ErrExpired
	}
	// RFC 9207: a provider that sends iss must send its own.
	if iss := q.Get("iss"); iss != "" && iss != c.cfg.Issuer {
		return authkit.Assertion{}, ErrIssuerMismatch
	}
	if code := q.Get("error"); code != "" {
		return authkit.Assertion{}, ProviderError{Code: code, Description: q.Get("error_description")}
	}
	code := q.Get("code")
	if code == "" {
		return authkit.Assertion{}, ErrMissingCode
	}

	ctx = gooidc.ClientContext(ctx, c.client)
	opts := []oauth2.AuthCodeOption{oauth2.VerifierOption(p.Verifier)}
	if c.cred != nil {
		jwt, err := c.cred.assertion(c.oauth.Endpoint.TokenURL, c.cfg.ClientID, c.cfg.Now())
		if err != nil {
			return authkit.Assertion{}, fmt.Errorf("oidc: client assertion: %w", err)
		}
		opts = append(opts,
			oauth2.SetAuthURLParam("client_assertion_type", clientAssertionType),
			oauth2.SetAuthURLParam("client_assertion", jwt))
	}
	tok, err := c.oauth.Exchange(ctx, code, opts...)
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("oidc: exchanging code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return authkit.Assertion{}, ErrMissingIDToken
	}
	idt, err := c.verifier.Verify(ctx, raw)
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidIDToken, err)
	}
	if !equal(idt.Nonce, p.Nonce) {
		return authkit.Assertion{}, ErrNonceMismatch
	}
	return c.assertion(idt)
}

func (c *Connector) assertion(idt *gooidc.IDToken) (authkit.Assertion, error) {
	var claims struct {
		Email string `json:"email"`
		AZP   string `json:"azp"`
	}
	var all map[string]json.RawMessage
	if err := idt.Claims(&claims); err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidIDToken, err)
	}
	if err := idt.Claims(&all); err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidIDToken, err)
	}
	if idt.Subject == "" {
		return authkit.Assertion{}, fmt.Errorf("%w: no subject", ErrInvalidIDToken)
	}
	// OIDC Core 3.1.3.7: with several audiences azp must name this
	// client, and when present it must anyway.
	if (len(idt.Audience) > 1 || claims.AZP != "") && claims.AZP != c.cfg.ClientID {
		return authkit.Assertion{}, fmt.Errorf("%w: azp %q is not this client", ErrInvalidIDToken, claims.AZP)
	}

	verifiedClaim := c.cfg.EmailVerifiedClaim
	if verifiedClaim == "" {
		verifiedClaim = "email_verified"
	}
	verified := c.cfg.TrustEmail
	if raw, ok := all[verifiedClaim]; ok && string(raw) != "null" {
		var b flexibleBool
		if err := json.Unmarshal(raw, &b); err != nil {
			return authkit.Assertion{}, fmt.Errorf("%w: claim %q: %w", ErrInvalidIDToken, verifiedClaim, err)
		}
		verified = bool(b)
	}
	a := authkit.Assertion{
		ConnectionID:  c.cfg.ConnectionID,
		Subject:       idt.Subject,
		Email:         claims.Email,
		EmailVerified: verified && claims.Email != "",
	}
	if c.cfg.GroupsClaim != "" {
		groups, err := groupsClaim(all, c.cfg.GroupsClaim)
		if err != nil {
			return authkit.Assertion{}, err
		}
		a.Groups = groups
	}
	return a, nil
}

// groupsClaim reads a claim holding a list of strings or a single string.
// A missing claim means no groups; a claim of any other shape, or one the
// provider moved out of the token (OIDC Core 5.6.2), is an error, because
// silently dropping groups would silently drop access.
func groupsClaim(all map[string]json.RawMessage, name string) ([]string, error) {
	raw, ok := all[name]
	if !ok || string(raw) == "null" {
		var distributed map[string]json.RawMessage
		if names, ok := all["_claim_names"]; ok && json.Unmarshal(names, &distributed) == nil {
			if _, moved := distributed[name]; moved {
				return nil, ErrGroupsOverage
			}
		}
		return nil, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, nil
	}
	return nil, fmt.Errorf("%w: claim %q is not a string or list of strings", ErrInvalidIDToken, name)
}

// flexibleBool accepts a JSON boolean, the strings "true" and "false",
// which some providers send for email_verified, or 1 and 0, as number or
// string.
type flexibleBool bool

func (b *flexibleBool) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true", `"true"`, "1", `"1"`:
		*b = true
	case "false", `"false"`, "0", `"0"`:
		*b = false
	default:
		return fmt.Errorf("oidc: %s is not a boolean", data)
	}
	return nil
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
