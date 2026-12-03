package httpauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/internal/passkeytest"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/signin"
)

const (
	acme authkit.OrgID        = "org_acme"
	okta authkit.ConnectionID = "conn_okta"
	saml authkit.ConnectionID = "conn_saml"
)

// fakeProvider is a scriptable identity provider. Start hands out
// numbered state; Complete accepts a callback that echoes it back.
type fakeProvider struct {
	conn    authkit.ConnectionID
	subject string
	email   string
	method  string // the callback method the provider uses
	answer  authkit.ConnectionID
	// endSession is the provider's sign-out URL; empty means it has none.
	endSession string

	mu sync.Mutex
	n  int
}

func (p *fakeProvider) Start(context.Context) (string, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	return "https://idp.example/authorize?n=" + fmt.Sprint(p.n), []byte(fmt.Sprint(p.n)), nil
}

func (p *fakeProvider) Complete(_ context.Context, state []byte, r *http.Request) (authkit.Assertion, error) {
	if r.Method != p.method {
		return authkit.Assertion{}, errors.New("wrong callback method")
	}
	if err := r.ParseForm(); err != nil {
		return authkit.Assertion{}, err
	}
	if r.Form.Get("state") != string(state) {
		return authkit.Assertion{}, errors.New("state mismatch")
	}
	conn := p.conn
	if p.answer != "" {
		conn = p.answer
	}
	return authkit.Assertion{ConnectionID: conn, Subject: p.subject, Email: p.email, EmailVerified: true}, nil
}

func (p *fakeProvider) EndSessionURL(context.Context) (string, error) {
	return p.endSession, nil
}

type providers map[authkit.ConnectionID]httpauth.Provider

func (ps providers) Provider(_ context.Context, c authkit.ConnectionID) (httpauth.Provider, error) {
	if p, ok := ps[c]; ok {
		return p, nil
	}
	return nil, errors.New("no such connection")
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type env struct {
	t     *testing.T
	st    *memstore.Store
	srv   *httptest.Server
	clock *clock
	okta  *fakeProvider
	saml  *fakeProvider
	errs  []error
	mu    sync.Mutex
	// failDelete makes deleting a session fail, as a store outage would.
	failDelete atomic.Bool
}

// sessions wraps the store's sessions, failing deletes while
// env.failDelete is set.
type sessions struct{ e *env }

func (s sessions) Session(ctx context.Context, h [sha256.Size]byte) (signin.Session, error) {
	return s.e.st.Session(ctx, h)
}

func (s sessions) TouchSession(ctx context.Context, h [sha256.Size]byte, at time.Time) error {
	return s.e.st.TouchSession(ctx, h, at)
}

func (s sessions) DeleteSession(ctx context.Context, h [sha256.Size]byte) error {
	if s.e.failDelete.Load() {
		return errors.New("session store unavailable")
	}
	return s.e.st.DeleteSession(ctx, h)
}

func setup(t *testing.T) *env {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith is setup with edit applied to the handler's config.
func setupWith(t *testing.T, edit func(*httpauth.Config)) *env {
	t.Helper()
	// The clock starts at the real time: the cookie jar expires cookies by
	// the wall clock, so a fixed date would leave the jar and the server
	// disagreeing about what has expired.
	e := &env{t: t, clock: &clock{now: time.Now().Truncate(time.Second)}}
	e.st = &memstore.Store{Now: e.clock.Now}
	e.st.PutOrg(authkit.Org{ID: acme, Domains: []string{"acme.com"}})
	e.st.PutConnection(authkit.Connection{ID: okta, OrgID: acme, JIT: authkit.JIT{Enabled: true}})
	e.st.PutConnection(authkit.Connection{ID: saml, OrgID: acme, JIT: authkit.JIT{Enabled: true}})
	e.okta = &fakeProvider{conn: okta, subject: "ann-okta", email: "ann@acme.com", method: http.MethodGet}
	e.saml = &fakeProvider{conn: saml, subject: "ann-saml", email: "ann@acme.com", method: http.MethodPost}

	mux := http.NewServeMux()
	e.srv = httptest.NewUnstartedServer(mux)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)

	rp, err := passkey.New(passkey.Config{
		RPID: "127.0.0.1", RPName: "Test", Origins: []string{e.srv.URL}, Now: e.clock.Now,
	}, e.st, e.st)
	if err != nil {
		t.Fatal(err)
	}
	cfg := httpauth.Config{
		SignIn:     &signin.Service{Store: e.st, Sessions: e.st, Members: e.st, Now: e.clock.Now},
		Sessions:   sessions{e},
		State:      e.st,
		Providers:  providers{okta: e.okta, saml: e.saml},
		Discovery:  e.st,
		Authorizer: e.st,
		Roles:      []authkit.Role{{ID: "billing-admin", Permissions: []authkit.Permission{"billing:read"}}},
		Passkeys:   rp,
		PasskeyOrg: func(r *http.Request) (authkit.OrgID, error) {
			if o := r.URL.Query().Get("org"); o != "" {
				return authkit.OrgID(o), nil
			}
			return "", errors.New("no org")
		},
		AfterSignIn: "/home",
		OnError: func(w http.ResponseWriter, _ *http.Request, err error) {
			e.mu.Lock()
			e.errs = append(e.errs, err)
			e.mu.Unlock()
			http.Error(w, "sign-in failed", http.StatusForbidden)
		},
		Now: e.clock.Now,
	}
	if edit != nil {
		edit(&cfg)
	}
	h, err := httpauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/auth/", http.StripPrefix("/auth", h))
	mux.Handle("/me", h.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := httpauth.SessionFrom(r.Context())
		if !ok {
			_, _ = fmt.Fprint(w, "anonymous")
			return
		}
		_, _ = fmt.Fprintf(w, "%s %s %s", s.UserID, s.OrgID, s.Method)
	})))
	mux.Handle("/private", h.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "secret")
	})))
	mux.Handle("/billing", h.RequirePermission("billing:read", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "invoices")
	})))
	return e
}

func (e *env) lastErr() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.errs) == 0 {
		return nil
	}
	return e.errs[len(e.errs)-1]
}

// browser is a cookie-keeping client that does not follow redirects.
type browser struct {
	e      *env
	client *http.Client
}

func (e *env) browser() *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	c := e.srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{e: e, client: c}
}

type result struct {
	status int
	header http.Header
	body   string
	res    *http.Response
}

func (b *browser) do(method, path string, body []byte, headers ...string) result {
	b.e.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(b.e.t.Context(), method, b.e.srv.URL+path, rd)
	if err != nil {
		b.e.t.Fatal(err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := b.client.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		b.e.t.Fatal(err)
	}
	if err := res.Body.Close(); err != nil {
		b.e.t.Fatal(err)
	}
	return result{status: res.StatusCode, header: res.Header, body: strings.TrimSpace(string(raw)), res: res}
}

func (r result) cookie(name string) *http.Cookie {
	for _, c := range r.res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (b *browser) cookieValue(name string) string {
	u, _ := url.Parse(b.e.srv.URL)
	for _, c := range b.client.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) setCookie(name, value string) {
	u, _ := url.Parse(b.e.srv.URL)
	b.client.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

// ssoStart begins SSO and returns the provider's state number.
func (b *browser) ssoStart(conn authkit.ConnectionID, next string) string {
	b.e.t.Helper()
	path := "/auth/sso/" + string(conn)
	if next != "" {
		path += "?next=" + url.QueryEscape(next)
	}
	r := b.do("GET", path, nil)
	if r.status != http.StatusFound {
		b.e.t.Fatalf("SSO start: %d %s", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil || loc.Host != "idp.example" {
		b.e.t.Fatalf("SSO start redirected to %q", r.header.Get("Location"))
	}
	return loc.Query().Get("n")
}

func (b *browser) oktaCallback(state string) result {
	return b.do("GET", "/auth/sso/conn_okta/callback?state="+state, nil)
}

// signIn signs the browser in through Okta.
func (b *browser) signIn() {
	b.e.t.Helper()
	if r := b.oktaCallback(b.ssoStart(okta, "")); r.status != http.StatusSeeOther {
		b.e.t.Fatalf("SSO callback: %d %s (%v)", r.status, r.body, b.e.lastErr())
	}
}

func TestSSO(t *testing.T) {
	e := setup(t)
	b := e.browser()
	if got := b.do("GET", "/me", nil).body; got != "anonymous" {
		t.Fatalf("/me before sign-in = %q", got)
	}
	b.do("GET", "/private", nil)

	start := b.do("GET", "/auth/sso/conn_okta?next=%2Fdashboard%3Ftab%3D2", nil)
	sc := start.cookie(httpauth.DefaultStateCookie)
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteNoneMode || sc.Path != "/" {
		t.Fatalf("state cookie = %+v", sc)
	}
	loc, _ := url.Parse(start.header.Get("Location"))

	r := b.oktaCallback(loc.Query().Get("n"))
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/dashboard?tab=2" {
		t.Fatalf("callback = %d, Location %q (%v)", r.status, r.header.Get("Location"), e.lastErr())
	}
	c := r.cookie(httpauth.DefaultSessionCookie)
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("session cookie = %+v", c)
	}
	if sc := r.cookie(httpauth.DefaultStateCookie); sc == nil || sc.MaxAge >= 0 {
		t.Errorf("state cookie not cleared: %+v", sc)
	}
	if got := b.do("GET", "/me", nil).body; !strings.HasSuffix(got, " org_acme sso") {
		t.Errorf("/me = %q", got)
	}
	if got := b.do("GET", "/private", nil); got.status != http.StatusOK || got.body != "secret" {
		t.Errorf("/private = %d %q", got.status, got.body)
	}
}

func TestRequireRefusesAnonymous(t *testing.T) {
	e := setup(t)
	if r := e.browser().do("GET", "/private", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("/private = %d", r.status)
	}
}

// TestSAMLCallbackIsCrossSite shows the SAML ACS accepts the provider's
// cross-site POST, which CrossOriginProtection would otherwise refuse.
func TestSAMLCallbackIsCrossSite(t *testing.T) {
	e := setup(t)
	b := e.browser()
	n := b.ssoStart(saml, "")
	r := b.do("POST", "/auth/sso/conn_saml/callback", []byte("state="+n),
		"Content-Type", "application/x-www-form-urlencoded",
		"Origin", "https://idp.example", "Sec-Fetch-Site", "cross-site")
	if r.status != http.StatusSeeOther {
		t.Fatalf("SAML callback = %d %s (%v)", r.status, r.body, e.lastErr())
	}
}

// TestSuspensionEndsSessions checks that a session stops working as soon
// as its user or membership is suspended, whether or not anything revoked
// it.
func TestSuspensionEndsSessions(t *testing.T) {
	tests := []struct {
		name    string
		suspend func(e *env, user authkit.UserID)
	}{
		{"membership suspended", func(e *env, user authkit.UserID) {
			e.st.PutMembership(authkit.Membership{UserID: user, OrgID: acme, Source: authkit.SourceJIT, Suspended: true})
		}},
		{"user suspended", func(e *env, user authkit.UserID) {
			if err := e.st.PutUser(authkit.User{ID: user, Email: "ann@acme.com", Suspended: true}); err != nil {
				e.t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := setup(t)
			b := e.browser()
			b.signIn()
			me := strings.Fields(b.do("GET", "/me", nil).body)
			if len(me) != 3 {
				t.Fatalf("/me = %v", me)
			}
			tt.suspend(e, authkit.UserID(me[0]))
			if r := b.do("GET", "/private", nil); r.status != http.StatusUnauthorized {
				t.Errorf("/private after suspension = %d, want 401", r.status)
			}
			if got := b.do("GET", "/me", nil).body; got != "anonymous" {
				t.Errorf("/me after suspension = %q, want anonymous", got)
			}
		})
	}
}

func TestNewNeedsMembers(t *testing.T) {
	st := &memstore.Store{}
	_, err := httpauth.New(httpauth.Config{SignIn: &signin.Service{Store: st, Sessions: st}, Sessions: st, State: st})
	if err == nil {
		t.Error("New without SignIn.Members succeeded; sessions could outlive suspension")
	}
}

// TestForgedCallbackKeepsSignIn covers a forged callback in a browser
// with a sign-in in progress, such as a cross-site form carrying junk: it
// is refused without destroying the sign-in, which then still completes.
func TestForgedCallbackKeepsSignIn(t *testing.T) {
	e := setup(t)
	t.Run("bad response", func(t *testing.T) {
		b := e.browser()
		n := b.ssoStart(okta, "")
		if r := b.do("GET", "/auth/sso/conn_okta/callback?state=forged", nil); r.status != http.StatusForbidden {
			t.Fatalf("forged callback = %d", r.status)
		}
		if r := b.oktaCallback(n); r.status != http.StatusSeeOther {
			t.Errorf("real callback after a forged one = %d (%v)", r.status, e.lastErr())
		}
	})
	t.Run("other connection", func(t *testing.T) {
		b := e.browser()
		n := b.ssoStart(okta, "")
		if r := b.do("POST", "/auth/sso/conn_saml/callback", []byte("state="+n),
			"Content-Type", "application/x-www-form-urlencoded", "Sec-Fetch-Site", "cross-site"); r.status != http.StatusForbidden {
			t.Fatalf("callback on another connection = %d", r.status)
		}
		if r := b.oktaCallback(n); r.status != http.StatusSeeOther {
			t.Errorf("real callback after one on another connection = %d (%v)", r.status, e.lastErr())
		}
	})
}

// TestUnsolicitedCallback covers an IdP-initiated sign-in: the provider
// posts to the callback in a browser that never started one. It is refused
// as unsolicited, and still reads as missing state to existing callers.
// A sign-in that began but expired is not unsolicited.
func TestUnsolicitedCallback(t *testing.T) {
	e := setup(t)
	b := e.browser()
	r := b.do("POST", "/auth/sso/conn_saml/callback", []byte("SAMLResponse=x"),
		"Content-Type", "application/x-www-form-urlencoded",
		"Origin", "https://idp.example", "Sec-Fetch-Site", "cross-site")
	if r.status != http.StatusForbidden {
		t.Fatalf("IdP-initiated callback = %d", r.status)
	}
	err := e.lastErr()
	if !errors.Is(err, httpauth.ErrUnsolicited) || !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("error = %v, want %v wrapping %v", err, httpauth.ErrUnsolicited, httpauth.ErrNoState)
	}
	if !strings.Contains(err.Error(), "unsolicited response refused") {
		t.Errorf("error text = %q, want it to say the response was unsolicited", err)
	}

	n := b.ssoStart(okta, "")
	e.clock.advance(httpauth.DefaultStateTTL)
	defer e.clock.advance(-httpauth.DefaultStateTTL)
	if r := b.oktaCallback(n); r.status != http.StatusForbidden {
		t.Fatalf("callback after expiry = %d", r.status)
	}
	if err := e.lastErr(); errors.Is(err, httpauth.ErrUnsolicited) {
		t.Errorf("expired sign-in reported as unsolicited: %v", err)
	}
}

// TestCallbackNeedsItsBrowsersState covers login CSRF and replay: a
// callback is honored once, in the browser that started the sign-in.
func TestCallbackNeedsItsBrowsersState(t *testing.T) {
	e := setup(t)

	t.Run("no state cookie", func(t *testing.T) {
		attacker := e.browser()
		n := attacker.ssoStart(okta, "")
		victim := e.browser()
		if r := victim.oktaCallback(n); r.status != http.StatusForbidden {
			t.Fatalf("callback without state = %d", r.status)
		}
		if !errors.Is(e.lastErr(), httpauth.ErrNoState) {
			t.Errorf("error = %v", e.lastErr())
		}
	})

	t.Run("replayed state", func(t *testing.T) {
		b := e.browser()
		n := b.ssoStart(okta, "")
		key := b.cookieValue(httpauth.DefaultStateCookie)
		if r := b.oktaCallback(n); r.status != http.StatusSeeOther {
			t.Fatalf("first callback = %d", r.status)
		}
		b.setCookie(httpauth.DefaultStateCookie, key)
		if r := b.oktaCallback(n); r.status != http.StatusForbidden {
			t.Fatalf("replayed callback = %d", r.status)
		}
	})

	t.Run("state from another connection", func(t *testing.T) {
		b := e.browser()
		n := b.ssoStart(saml, "")
		if r := b.oktaCallback(n); r.status != http.StatusForbidden {
			t.Fatalf("callback on the wrong connection = %d", r.status)
		}
	})

	t.Run("expired state", func(t *testing.T) {
		b := e.browser()
		n := b.ssoStart(okta, "")
		e.clock.advance(httpauth.DefaultStateTTL)
		defer e.clock.advance(-httpauth.DefaultStateTTL)
		if r := b.oktaCallback(n); r.status != http.StatusForbidden {
			t.Fatalf("callback after expiry = %d", r.status)
		}
		if !errors.Is(e.lastErr(), httpauth.ErrNoState) {
			t.Errorf("error = %v", e.lastErr())
		}
	})

	t.Run("provider answers for another connection", func(t *testing.T) {
		e.okta.answer = saml
		defer func() { e.okta.answer = "" }()
		b := e.browser()
		if r := b.oktaCallback(b.ssoStart(okta, "")); r.status != http.StatusForbidden {
			t.Fatalf("mismatched assertion = %d", r.status)
		}
	})
}

func TestOpenRedirect(t *testing.T) {
	e := setup(t)
	for _, next := range []string{
		"https://evil.example/", "//evil.example", "///evil.example", "/\\evil.example", "\\\\evil.example",
		"javascript:alert(1)", "/ok\r\nSet-Cookie: x=1", "evil.example", "",
	} {
		b := e.browser()
		r := b.oktaCallback(b.ssoStart(okta, next))
		if got := r.header.Get("Location"); got != "/home" {
			t.Errorf("next %q redirected to %q, want /home", next, got)
		}
	}
}

func TestRefusalReachesOnError(t *testing.T) {
	e := setup(t)
	e.st.PutConnection(authkit.Connection{ID: okta, OrgID: acme}) // JIT off
	b := e.browser()
	if r := b.oktaCallback(b.ssoStart(okta, "")); r.status != http.StatusForbidden {
		t.Fatalf("callback = %d", r.status)
	}
	if !errors.Is(e.lastErr(), authkit.ErrNotProvisioned) {
		t.Errorf("OnError got %v, want %v", e.lastErr(), authkit.ErrNotProvisioned)
	}
}

// TestSessionFixation: signing in replaces whatever session the browser
// already had, including one an attacker planted.
func TestSessionFixation(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	old := b.cookieValue(httpauth.DefaultSessionCookie)
	b.signIn()
	if b.cookieValue(httpauth.DefaultSessionCookie) == old {
		t.Fatal("signing in again kept the session token")
	}
	if _, err := e.st.Session(t.Context(), signin.HashToken(old)); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("previous session still live: %v", err)
	}
}

// TestSAMLSignInEndsPreviousSession covers a SAML sign-in in a browser
// that already has a session. The provider's cross-site POST does not
// carry the SameSite=Lax session cookie, so the previous session must be
// found another way.
func TestSAMLSignInEndsPreviousSession(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	old := b.cookieValue(httpauth.DefaultSessionCookie)
	n := b.ssoStart(saml, "")
	b.setCookie(httpauth.DefaultSessionCookie, "") // withheld from the cross-site POST
	r := b.do("POST", "/auth/sso/conn_saml/callback", []byte("state="+n),
		"Content-Type", "application/x-www-form-urlencoded",
		"Origin", "https://idp.example", "Sec-Fetch-Site", "cross-site")
	if r.status != http.StatusSeeOther {
		t.Fatalf("SAML callback = %d (%v)", r.status, e.lastErr())
	}
	if _, err := e.st.Session(t.Context(), signin.HashToken(old)); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("previous session still live: %v", err)
	}
}

// TestSignInFailsIfPreviousSessionSurvives checks that signing in again
// does not succeed while the previous session could not be ended.
func TestSignInFailsIfPreviousSessionSurvives(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	old := b.cookieValue(httpauth.DefaultSessionCookie)
	e.failDelete.Store(true)
	if r := b.oktaCallback(b.ssoStart(okta, "")); r.status != http.StatusForbidden {
		t.Errorf("sign-in with the previous session undeletable = %d, want 403", r.status)
	}
	if got := b.cookieValue(httpauth.DefaultSessionCookie); got != old {
		t.Error("sign-in replaced the cookie although the previous session survives")
	}
}

func TestAfterSignInMustBeLocal(t *testing.T) {
	st := &memstore.Store{}
	for _, dest := range []string{"https://evil.example/", "//evil.example/", "/\\evil.example"} {
		_, err := httpauth.New(httpauth.Config{
			SignIn: &signin.Service{Store: st, Sessions: st, Members: st}, Sessions: st, State: st,
			AfterSignIn: dest,
		})
		if err == nil {
			t.Errorf("New accepted AfterSignIn %q", dest)
		}
	}
}

// TestPasskeyOrgBodyIsLimited checks that a PasskeyOrg reading the body
// gets the same size limit as the routes that read it themselves.
func TestPasskeyOrgBodyIsLimited(t *testing.T) {
	st := &memstore.Store{}
	rp, err := passkey.New(passkey.Config{RPID: "example.com", RPName: "Test", Origins: []string{"https://example.com"}}, st, st)
	if err != nil {
		t.Fatal(err)
	}
	var readErr error
	h, err := httpauth.New(httpauth.Config{
		SignIn: &signin.Service{Store: st, Sessions: st, Members: st}, Sessions: st, State: st,
		Passkeys: rp,
		PasskeyOrg: func(r *http.Request) (authkit.OrgID, error) {
			_, readErr = io.ReadAll(r.Body)
			return "", errors.New("no org")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "https://example.com/passkey/login/begin", bytes.NewReader(make([]byte, 1<<20)))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	h.ServeHTTP(httptest.NewRecorder(), req)
	var tooBig *http.MaxBytesError
	if !errors.As(readErr, &tooBig) {
		t.Errorf("PasskeyOrg read a 1 MiB body: %v, want a MaxBytesError", readErr)
	}
}

func TestLogout(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	token := b.cookieValue(httpauth.DefaultSessionCookie)

	// A cross-site form cannot sign the user out.
	if r := b.do("POST", "/auth/logout", nil, "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); r.status != http.StatusForbidden {
		t.Fatalf("cross-site logout = %d", r.status)
	}
	if r := b.do("GET", "/private", nil); r.status != http.StatusOK {
		t.Fatalf("session ended by cross-site logout: %d", r.status)
	}

	if r := b.do("POST", "/auth/logout", nil, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusNoContent {
		t.Fatalf("logout = %d", r.status)
	}
	if r := b.do("GET", "/private", nil); r.status != http.StatusUnauthorized {
		t.Errorf("/private after logout = %d", r.status)
	}
	if _, err := e.st.Session(t.Context(), signin.HashToken(token)); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("session survives logout: %v", err)
	}
}

func TestExpiredSession(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	token := b.cookieValue(httpauth.DefaultSessionCookie)
	e.clock.advance(signin.DefaultTTL)
	if r := b.do("GET", "/private", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("/private with expired session = %d", r.status)
	}
	if _, err := e.st.Session(t.Context(), signin.HashToken(token)); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("expired session not deleted: %v", err)
	}
}

// postJSON posts with the headers a same-origin fetch sends.
func (b *browser) postJSON(path string, body []byte) result {
	return b.do("POST", path, body, "Content-Type", "application/json", "Sec-Fetch-Site", "same-origin")
}

func TestPasskeys(t *testing.T) {
	e := setup(t)
	ann := e.browser()

	// Registration needs a session.
	if r := ann.postJSON("/auth/passkey/register/begin", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("register without session = %d", r.status)
	}
	ann.signIn()
	r := ann.postJSON("/auth/passkey/register/begin", nil)
	if r.status != http.StatusOK || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("register begin = %d %s", r.status, r.body)
	}
	key := passkeytest.New(t, passkeytest.ES256, "127.0.0.1", e.srv.URL)
	if r := ann.postJSON("/auth/passkey/register/finish", key.Register(t, []byte(r.body))); r.status != http.StatusCreated {
		t.Fatalf("register finish = %d %s (%v)", r.status, r.body, e.lastErr())
	}

	// A fresh browser signs in with the passkey alone.
	fresh := e.browser()
	r = fresh.postJSON("/auth/passkey/login/begin?org=org_acme&next=%2Fsettings", nil)
	if r.status != http.StatusOK {
		t.Fatalf("login begin = %d %s", r.status, r.body)
	}
	r = fresh.postJSON("/auth/passkey/login/finish", key.Login(t, []byte(r.body)))
	if r.status != http.StatusOK {
		t.Fatalf("login finish = %d %s (%v)", r.status, r.body, e.lastErr())
	}
	var out struct{ Redirect string }
	if err := json.Unmarshal([]byte(r.body), &out); err != nil || out.Redirect != "/settings" {
		t.Errorf("login finish body = %s", r.body)
	}
	if got := fresh.do("GET", "/me", nil).body; !strings.HasSuffix(got, " org_acme passkey") {
		t.Errorf("/me = %q", got)
	}

	// Cross-site requests cannot drive the ceremonies.
	if r := fresh.do("POST", "/auth/passkey/login/begin?org=org_acme", nil, "Sec-Fetch-Site", "cross-site"); r.status != http.StatusForbidden {
		t.Errorf("cross-site login begin = %d", r.status)
	}

	// An SSO-only org refuses passkeys.
	e.st.PutOrg(authkit.Org{ID: acme, Domains: []string{"acme.com"}, Policy: authkit.Policy{RequireSSO: true}})
	other := e.browser()
	r = other.postJSON("/auth/passkey/login/begin?org=org_acme", nil)
	if r := other.postJSON("/auth/passkey/login/finish", key.Login(t, []byte(r.body))); r.status != http.StatusForbidden {
		t.Fatalf("passkey into SSO-only org = %d", r.status)
	}
	if !errors.Is(e.lastErr(), authkit.ErrSSORequired) {
		t.Errorf("OnError got %v", e.lastErr())
	}
}

// TestPasskeyRegistrationStaysWithItsUser: a registration begun as one
// user cannot be finished as another, even in the same browser.
func TestPasskeyRegistrationStaysWithItsUser(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	r := b.postJSON("/auth/passkey/register/begin", nil)
	key := passkeytest.New(t, passkeytest.ES256, "127.0.0.1", e.srv.URL)
	resp := key.Register(t, []byte(r.body))

	// Sign in as someone else, keeping the pending registration.
	e.okta.subject, e.okta.email = "bob-okta", "bob@acme.com"
	defer func() { e.okta.subject, e.okta.email = "ann-okta", "ann@acme.com" }()
	state := b.cookieValue(httpauth.DefaultStateCookie)
	b.signIn()
	b.setCookie(httpauth.DefaultStateCookie, state)

	if r := b.postJSON("/auth/passkey/register/finish", resp); r.status != http.StatusForbidden {
		t.Fatalf("finish as another user = %d", r.status)
	}
}

// TestCeremoniesDoNotCross: state from one kind of ceremony is useless
// for another.
func TestCeremoniesDoNotCross(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.ssoStart(okta, "")
	key := passkeytest.New(t, passkeytest.ES256, "127.0.0.1", e.srv.URL)
	if r := b.postJSON("/auth/passkey/login/finish", key.Login(t, []byte(`{"challenge":"AAAA"}`))); r.status != http.StatusForbidden {
		t.Fatalf("passkey finish with SSO state = %d", r.status)
	}
	if !errors.Is(e.lastErr(), httpauth.ErrNoState) {
		t.Errorf("error = %v", e.lastErr())
	}
}

func form(values url.Values) ([]byte, []string) {
	return []byte(values.Encode()), []string{"Content-Type", "application/x-www-form-urlencoded", "Sec-Fetch-Site", "same-origin"}
}

func (b *browser) discover(email, next string) result {
	body, hdr := form(url.Values{"email": {email}, "next": {next}})
	return b.do("POST", "/auth/sso", body, hdr...)
}

func TestDiscovery(t *testing.T) {
	e := setup(t)

	t.Run("ambiguous while the org has two connections", func(t *testing.T) {
		if r := e.browser().discover("ann@acme.com", ""); r.status != http.StatusForbidden || !errors.Is(e.lastErr(), authkit.ErrAmbiguousSSO) {
			t.Fatalf("discover = %d, %v", r.status, e.lastErr())
		}
	})

	e.st.PutConnection(authkit.Connection{ID: saml, OrgID: acme, Disabled: true})
	t.Run("signs in through the org's one enabled connection", func(t *testing.T) {
		b := e.browser()
		r := b.discover("Ann@ACME.com", "/reports")
		loc, _ := url.Parse(r.header.Get("Location"))
		if r.status != http.StatusFound || loc.Host != "idp.example" {
			t.Fatalf("discover = %d %q (%v)", r.status, r.header.Get("Location"), e.lastErr())
		}
		if r := b.oktaCallback(loc.Query().Get("n")); r.header.Get("Location") != "/reports" {
			t.Fatalf("callback = %d %q (%v)", r.status, r.header.Get("Location"), e.lastErr())
		}
		if got := b.do("GET", "/me", nil).body; !strings.HasSuffix(got, " org_acme sso") {
			t.Errorf("/me = %q", got)
		}
	})

	for _, tc := range []struct{ name, email string }{
		{"unverified domain", "ann@elsewhere.example"},
		{"subdomain", "ann@eu.acme.com"},
		{"not an address", "Ann <ann@acme.com>"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r := e.browser().discover(tc.email, ""); r.status != http.StatusForbidden || !errors.Is(e.lastErr(), authkit.ErrNoSSO) {
				t.Fatalf("discover(%q) = %d, %v; want 403, %v", tc.email, r.status, e.lastErr(), authkit.ErrNoSSO)
			}
		})
	}

	t.Run("cross-site form", func(t *testing.T) {
		body, _ := form(url.Values{"email": {"ann@acme.com"}})
		r := e.browser().do("POST", "/auth/sso", body, "Content-Type", "application/x-www-form-urlencoded", "Sec-Fetch-Site", "cross-site")
		if r.status != http.StatusForbidden || r.header.Get("Location") != "" {
			t.Fatalf("cross-site discover = %d %q", r.status, r.header.Get("Location"))
		}
	})
}

func TestRequirePermission(t *testing.T) {
	e := setup(t)
	b := e.browser()
	if r := b.do("GET", "/billing", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d", r.status)
	}
	b.signIn()
	if r := b.do("GET", "/billing", nil); r.status != http.StatusForbidden {
		t.Fatalf("without the permission = %d", r.status)
	}
	s, _ := e.st.Session(t.Context(), signin.HashToken(b.cookieValue(httpauth.DefaultSessionCookie)))

	// A binding in another org grants nothing here.
	e.st.PutBinding(authkit.RoleBinding{OrgID: "org_beta", RoleID: "billing-admin", UserID: s.UserID})
	if r := b.do("GET", "/billing", nil); r.status != http.StatusForbidden {
		t.Fatalf("with another org's binding = %d", r.status)
	}
	e.st.PutBinding(authkit.RoleBinding{OrgID: acme, RoleID: "billing-admin", UserID: s.UserID})
	if r := b.do("GET", "/billing", nil); r.status != http.StatusOK || r.body != "invoices" {
		t.Fatalf("with the permission = %d %q", r.status, r.body)
	}
}

func TestRequirePermissionNeedsAuthorizer(t *testing.T) {
	st := &memstore.Store{}
	h, err := httpauth.New(httpauth.Config{SignIn: &signin.Service{Store: st, Sessions: st, Members: st}, Sessions: st, State: st})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Error("RequirePermission without an Authorizer did not panic")
		}
	}()
	h.RequirePermission("x", http.NotFoundHandler())
}

// TestIdleTimeout ends a session left unused for IdleTTL, while use keeps
// it alive up to its absolute expiry.
func TestIdleTimeout(t *testing.T) {
	e := setupWith(t, func(c *httpauth.Config) { c.IdleTTL = 30 * time.Minute })
	b := e.browser()
	b.signIn()
	token := b.cookieValue(httpauth.DefaultSessionCookie)
	for range 3 {
		e.clock.advance(20 * time.Minute)
		if r := b.do("GET", "/private", nil); r.status != http.StatusOK {
			t.Fatalf("/private after 20 idle minutes = %d", r.status)
		}
	}
	s, err := e.st.Session(t.Context(), signin.HashToken(token))
	if err != nil || !s.LastSeen.Equal(e.clock.Now()) {
		t.Fatalf("last seen = %v, %v; want %v", s.LastSeen, err, e.clock.Now())
	}
	e.clock.advance(30 * time.Minute)
	if r := b.do("GET", "/private", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("/private after 30 idle minutes = %d", r.status)
	}
	if _, err := e.st.Session(t.Context(), signin.HashToken(token)); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("idle session survives: %v", err)
	}
}

func TestNoIdleTimeoutByDefault(t *testing.T) {
	e := setup(t)
	b := e.browser()
	b.signIn()
	e.clock.advance(5 * time.Hour)
	if r := b.do("GET", "/private", nil); r.status != http.StatusOK {
		t.Fatalf("/private after 5 idle hours without IdleTTL = %d", r.status)
	}
}

// TestLogoutEndsProviderSession hands back the provider's sign-out URL so
// the browser can end the provider's session too.
func TestLogoutEndsProviderSession(t *testing.T) {
	e := setup(t)
	e.okta.endSession = "https://idp.example/logout?client_id=app"
	b := e.browser()
	b.signIn()
	r := b.do("POST", "/auth/logout", nil, "Sec-Fetch-Site", "same-origin")
	if r.status != http.StatusOK || r.header.Get("Content-Type") != "application/json" {
		t.Fatalf("logout = %d %s", r.status, r.header.Get("Content-Type"))
	}
	var body struct {
		LogoutURL string `json:"logout_url"`
	}
	if err := json.Unmarshal([]byte(r.body), &body); err != nil || body.LogoutURL != e.okta.endSession {
		t.Fatalf("logout body %q (%v)", r.body, err)
	}
	if r := b.do("GET", "/private", nil); r.status != http.StatusUnauthorized {
		t.Errorf("/private after logout = %d", r.status)
	}

	// Without a session there is no provider session to end.
	if r := b.do("POST", "/auth/logout", nil, "Sec-Fetch-Site", "same-origin"); r.status != http.StatusNoContent {
		t.Errorf("second logout = %d", r.status)
	}
}
