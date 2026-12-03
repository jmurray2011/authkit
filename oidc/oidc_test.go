package oidc_test

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/oidc"
)

const conn authkit.ConnectionID = "conn_okta"

func connector(t *testing.T, p *fakeProvider, edit ...func(*oidc.Config)) *oidc.Connector {
	t.Helper()
	cfg := oidc.Config{
		ConnectionID: conn,
		Issuer:       p.URL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  "http://127.0.0.1/callback",
		GroupsClaim:  "groups",
	}
	for _, e := range edit {
		e(&cfg)
	}
	c, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// authorize plays the browser and the provider's login page: it starts a
// sign-in and returns the pending value and the callback query.
func authorize(t *testing.T, c *oidc.Connector, p *fakeProvider) (oidc.Pending, url.Values) {
	t.Helper()
	raw, pending := c.Begin()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("state") != pending.State || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("auth URL %s lacks state or S256 challenge", raw)
	}
	code := p.issue(q.Get("code_challenge"), q.Get("nonce"))
	return pending, url.Values{"state": {pending.State}, "code": {code}}
}

func TestBeginURL(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p, func(cfg *oidc.Config) { cfg.Scopes = []string{"email", "openid", "offline_access"} })
	raw, pending := c.Begin()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	checks := map[string]string{
		"response_type":         "code",
		"client_id":             clientID,
		"redirect_uri":          "http://127.0.0.1/callback",
		"scope":                 "openid email offline_access",
		"state":                 pending.State,
		"nonce":                 pending.Nonce,
		"code_challenge_method": "S256",
	}
	for k, want := range checks {
		if got := q.Get(k); got != want {
			t.Errorf("auth URL %s = %q, want %q", k, got, want)
		}
	}
	if !strings.HasPrefix(raw, p.URL+"/auth?") {
		t.Errorf("auth URL %s is not the provider's authorization endpoint", raw)
	}
	if strings.Contains(raw, pending.Verifier) {
		t.Error("auth URL leaks the PKCE verifier")
	}
	if _, again := c.Begin(); again.State == pending.State || again.Nonce == pending.Nonce || again.Verifier == pending.Verifier {
		t.Error("Begin reused random values")
	}
}

func TestFinish(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p)
	pending, q := authorize(t, c, p)
	got, err := c.Finish(t.Context(), pending, q)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	want := authkit.Assertion{
		ConnectionID: conn, Subject: "u-123",
		Email: "ann@acme.com", EmailVerified: true,
		Groups: []string{"eng", "admins"},
	}
	if got.ConnectionID != want.ConnectionID || got.Subject != want.Subject || got.Email != want.Email ||
		got.EmailVerified != want.EmailVerified || !slices.Equal(got.Groups, want.Groups) {
		t.Errorf("Finish = %+v, want %+v", got, want)
	}

	// The code was single-use, so replaying the callback fails.
	if _, err := c.Finish(t.Context(), pending, q); err == nil {
		t.Error("replayed callback succeeded")
	}
}

func TestFinishCallbackChecks(t *testing.T) {
	tests := []struct {
		name string
		edit func(*oidc.Pending, url.Values)
		want error
	}{
		{"state mismatch", func(_ *oidc.Pending, q url.Values) { q.Set("state", "forged") }, oidc.ErrStateMismatch},
		{"missing state", func(_ *oidc.Pending, q url.Values) { q.Del("state") }, oidc.ErrStateMismatch},
		{"empty pending state", func(p *oidc.Pending, q url.Values) { p.State = ""; q.Set("state", "") }, oidc.ErrStateMismatch},
		{"other connection", func(p *oidc.Pending, _ url.Values) { p.ConnectionID = "conn_other" }, oidc.ErrWrongConnection},
		{"expired", func(p *oidc.Pending, _ url.Values) { p.Expires = time.Now().Add(-time.Second) }, oidc.ErrExpired},
		{"issuer mix-up", func(_ *oidc.Pending, q url.Values) { q.Set("iss", "https://evil.example") }, oidc.ErrIssuerMismatch},
		{"missing code", func(_ *oidc.Pending, q url.Values) { q.Del("code") }, oidc.ErrMissingCode},
		{"nonce mismatch", func(p *oidc.Pending, _ url.Values) { p.Nonce = "other" }, oidc.ErrNonceMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t)
			c := connector(t, p)
			pending, q := authorize(t, c, p)
			tt.edit(&pending, q)
			if _, err := c.Finish(t.Context(), pending, q); !errors.Is(err, tt.want) {
				t.Fatalf("Finish error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestFinishMatchingIssParam(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p)
	pending, q := authorize(t, c, p)
	q.Set("iss", p.URL)
	if _, err := c.Finish(t.Context(), pending, q); err != nil {
		t.Fatalf("Finish with matching iss: %v", err)
	}
}

func TestFinishProviderError(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p)
	pending, _ := authorize(t, c, p)
	q := url.Values{"state": {pending.State}, "error": {"access_denied"}, "error_description": {"user said no"}}
	_, err := c.Finish(t.Context(), pending, q)
	var pe oidc.ProviderError
	if !errors.As(err, &pe) || pe.Code != "access_denied" || pe.Description != "user said no" {
		t.Fatalf("Finish error = %v, want ProviderError access_denied", err)
	}
}

func TestFinishWrongVerifier(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p)
	pending, q := authorize(t, c, p)
	pending.Verifier = "not-the-verifier-" + strings.Repeat("x", 40)
	if _, err := c.Finish(t.Context(), pending, q); err == nil {
		t.Fatal("exchange with the wrong PKCE verifier succeeded")
	}
}

func TestFinishRejectsBadIDTokens(t *testing.T) {
	tests := []struct {
		name string
		opt  func(t *testing.T) option
	}{
		{"wrong audience", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["aud"] = "someone-else" })
		}},
		{"several audiences without azp", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["aud"] = []string{clientID, "other"} })
		}},
		{"several audiences, azp names another client", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["aud"] = []string{clientID, "other"}; c["azp"] = "other" })
		}},
		{"wrong issuer", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["iss"] = "https://evil.example" })
		}},
		{"expired", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })
		}},
		{"no subject", func(*testing.T) option {
			return withClaims(func(c map[string]any) { delete(c, "sub") })
		}},
		{"unsigned", func(*testing.T) option {
			return withHeader(func(h map[string]any) { h["alg"] = "none" })
		}},
		{"signed by unknown key", func(t *testing.T) option { return withSignKey(newKey(t)) }},
		{"groups claim of wrong shape", func(*testing.T) option {
			return withClaims(func(c map[string]any) { c["groups"] = map[string]any{"eng": true} })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t, tt.opt(t))
			c := connector(t, p)
			pending, q := authorize(t, c, p)
			if _, err := c.Finish(t.Context(), pending, q); !errors.Is(err, oidc.ErrInvalidIDToken) {
				t.Fatalf("Finish error = %v, want %v", err, oidc.ErrInvalidIDToken)
			}
		})
	}
}

func TestFinishAcceptsAZP(t *testing.T) {
	p := newProvider(t, withClaims(func(c map[string]any) { c["aud"] = []string{clientID, "other"}; c["azp"] = clientID }))
	c := connector(t, p)
	pending, q := authorize(t, c, p)
	if _, err := c.Finish(t.Context(), pending, q); err != nil {
		t.Fatalf("Finish: %v", err)
	}
}

func TestEmailVerified(t *testing.T) {
	tests := []struct {
		name       string
		claim      any // nil removes email_verified
		email      string
		trustEmail bool
		want       bool
	}{
		{"verified", true, "ann@acme.com", false, true},
		{"verified as string", "true", "ann@acme.com", false, true},
		{"unverified", false, "ann@acme.com", false, false},
		{"unverified despite TrustEmail", false, "ann@acme.com", true, false},
		{"unverified as string despite TrustEmail", "false", "ann@acme.com", true, false},
		{"absent", nil, "ann@acme.com", false, false},
		{"absent with TrustEmail", nil, "ann@acme.com", true, true},
		{"verified but no email", true, "", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t, withClaims(func(c map[string]any) {
				c["email"] = tt.email
				if tt.claim == nil {
					delete(c, "email_verified")
				} else {
					c["email_verified"] = tt.claim
				}
			}))
			c := connector(t, p, func(cfg *oidc.Config) { cfg.TrustEmail = tt.trustEmail })
			pending, q := authorize(t, c, p)
			a, err := c.Finish(t.Context(), pending, q)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if a.EmailVerified != tt.want {
				t.Errorf("EmailVerified = %v, want %v", a.EmailVerified, tt.want)
			}
		})
	}
}

func TestGroupsClaimShapes(t *testing.T) {
	tests := []struct {
		name  string
		claim any // nil removes the claim
		want  []string
	}{
		{"single string", "eng", []string{"eng"}},
		{"absent", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t, withClaims(func(c map[string]any) {
				if tt.claim == nil {
					delete(c, "groups")
				} else {
					c["groups"] = tt.claim
				}
			}))
			c := connector(t, p)
			pending, q := authorize(t, c, p)
			a, err := c.Finish(t.Context(), pending, q)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if !slices.Equal(a.Groups, tt.want) {
				t.Errorf("Groups = %v, want %v", a.Groups, tt.want)
			}
		})
	}
}

func TestNewValidatesConfig(t *testing.T) {
	p := newProvider(t)
	base := oidc.Config{
		ConnectionID: conn, Issuer: p.URL, ClientID: clientID,
		RedirectURL: "https://app.example/callback",
	}
	tests := []struct {
		name string
		edit func(*oidc.Config)
	}{
		{"no connection", func(c *oidc.Config) { c.ConnectionID = "" }},
		{"no client", func(c *oidc.Config) { c.ClientID = "" }},
		{"plain http issuer", func(c *oidc.Config) { c.Issuer = "http://idp.example" }},
		{"plain http redirect", func(c *oidc.Config) { c.RedirectURL = "http://app.example/callback" }},
		{"relative redirect", func(c *oidc.Config) { c.RedirectURL = "/callback" }},
		{"issuer that serves another issuer's document", func(c *oidc.Config) { c.Issuer = p.URL + "/" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.edit(&cfg)
			if _, err := oidc.New(t.Context(), cfg); err == nil {
				t.Fatal("New accepted an invalid config")
			}
		})
	}
	if _, err := oidc.New(t.Context(), base); err != nil {
		t.Fatalf("New rejected a valid config: %v", err)
	}
}

// TestEmailVerifiedClaim covers providers that report email verification
// in a claim of their own, such as Entra ID's xms_edov, whose email claim
// is otherwise an unverified directory attribute.
func TestEmailVerifiedClaim(t *testing.T) {
	tests := []struct {
		name  string
		claim any // nil removes xms_edov
		want  bool
	}{
		{"verified", true, true},
		{"verified as string", "1", true},
		{"unverified", false, false},
		{"absent", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newProvider(t, withClaims(func(c map[string]any) {
				delete(c, "email_verified")
				if tt.claim != nil {
					c["xms_edov"] = tt.claim
				}
			}))
			c := connector(t, p, func(cfg *oidc.Config) { cfg.EmailVerifiedClaim = "xms_edov" })
			pending, q := authorize(t, c, p)
			a, err := c.Finish(t.Context(), pending, q)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if a.EmailVerified != tt.want {
				t.Errorf("EmailVerified = %v, want %v", a.EmailVerified, tt.want)
			}
		})
	}
	t.Run("email_verified is not consulted", func(t *testing.T) {
		p := newProvider(t, withClaims(func(c map[string]any) { c["email_verified"] = true }))
		c := connector(t, p, func(cfg *oidc.Config) { cfg.EmailVerifiedClaim = "xms_edov" })
		pending, q := authorize(t, c, p)
		a, err := c.Finish(t.Context(), pending, q)
		if err != nil || a.EmailVerified {
			t.Errorf("Finish = %+v, %v; want unverified without xms_edov", a, err)
		}
	})
}

// TestGroupsOverage covers a provider that moves the groups claim out of
// the token because the user has too many groups, as Entra ID does above
// about 200. Reading that as "no groups" would silently drop them all.
func TestGroupsOverage(t *testing.T) {
	p := newProvider(t, withClaims(func(c map[string]any) {
		delete(c, "groups")
		c["_claim_names"] = map[string]any{"groups": "src1"}
		c["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": "https://graph.example/v1.0/users/x/getMemberObjects"}}
	}))
	c := connector(t, p, func(cfg *oidc.Config) { cfg.GroupsClaim = "groups" })
	pending, q := authorize(t, c, p)
	if a, err := c.Finish(t.Context(), pending, q); !errors.Is(err, oidc.ErrGroupsOverage) {
		t.Fatalf("Finish = %+v, %v; want %v", a, err, oidc.ErrGroupsOverage)
	}
}

// TestAuthorizedParty checks azp whenever it is present, not only when the
// token has several audiences.
func TestAuthorizedParty(t *testing.T) {
	p := newProvider(t, withClaims(func(c map[string]any) { c["azp"] = "some-other-client" }))
	c := connector(t, p)
	pending, q := authorize(t, c, p)
	if a, err := c.Finish(t.Context(), pending, q); !errors.Is(err, oidc.ErrInvalidIDToken) {
		t.Fatalf("Finish = %+v, %v; want %v", a, err, oidc.ErrInvalidIDToken)
	}
}
