// Package httpauth serves sign-in over HTTP: single sign-on through any
// [Provider] (the oidc and saml connectors are both providers), passkey
// sign-in and registration, and sign-out. Its middleware reads the session
// cookie and puts the session in the request context.
//
// Mount the handler under a path of its own, for example:
//
//	h, err := httpauth.New(cfg)
//	mux.Handle("/auth/", http.StripPrefix("/auth", h))
//	mux.Handle("/", h.Authenticate(app))
//
// Routes, relative to the mount point:
//
//	POST /sso                           start SSO for the form's email (and next)
//	GET  /sso/{connection}              start SSO (?next=/local/path)
//	GET  /sso/{connection}/callback     OIDC redirect URI
//	POST /sso/{connection}/callback     SAML assertion consumer service
//	POST /passkey/login/begin           passkey sign-in options (JSON)
//	POST /passkey/login/finish          passkey sign-in (JSON in, JSON out)
//	POST /passkey/register/begin        passkey registration options
//	POST /passkey/register/finish       passkey registration
//	POST /logout                        sign out
//
// Security choices:
//
//   - The session cookie is __Host- prefixed, HttpOnly, Secure and
//     SameSite=Lax. Signing in always issues a new token and ends the
//     browser's previous session, which defeats session fixation.
//   - A ceremony in progress is kept server-side, single use, under a
//     random key in a short-lived cookie. That cookie is SameSite=None,
//     because identity providers post SAML responses cross-site and Lax
//     cookies are not sent with such posts. It holds nothing but the key.
//   - Every POST except the SAML callback passes Go's
//     http.CrossOriginProtection.
//   - Post-sign-in redirects go only to local paths.
//
// For authorization, set Config.Roles and Config.Authorizer and guard
// routes with [Handler.RequirePermission], or call [Handler.Permissions]
// inside a handler.
package httpauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/signin"
)

// Errors that storage implementations return.
var (
	// ErrNoSession reports an unknown session token.
	ErrNoSession = errors.New("httpauth: no such session")
	// ErrNoState reports pending state that is unknown, already taken or
	// expired.
	ErrNoState = errors.New("httpauth: no such pending state")
	// ErrUnknownDomain reports an email domain no org has verified.
	ErrUnknownDomain = errors.New("httpauth: no org has verified this domain")
)

// ErrUnsolicited reports an SSO callback in a browser that started no
// sign-in, such as an IdP-initiated SAML response or a login CSRF attempt.
// It wraps [ErrNoState].
var ErrUnsolicited = fmt.Errorf("httpauth: unsolicited response refused: %w", ErrNoState)

// Defaults for zero [Config] fields.
const (
	DefaultSessionCookie = "__Host-session"
	DefaultStateCookie   = "__Host-auth-state"
	DefaultStateTTL      = 10 * time.Minute
)

// Provider runs single sign-on with one identity provider. The oidc and
// saml connectors implement it.
type Provider interface {
	// Start begins a sign-in. It returns the URL to send the browser to
	// and state to hand back to Complete.
	Start(ctx context.Context) (redirect string, state []byte, err error)
	// Complete finishes the sign-in from the provider's callback request.
	Complete(ctx context.Context, state []byte, r *http.Request) (authkit.Assertion, error)
}

// SessionEnder is a [Provider] that can also end the user's session at
// the identity provider. The oidc connector implements it.
type SessionEnder interface {
	// EndSessionURL returns where to send the browser to sign out at the
	// provider, or "" if the provider offers no way to.
	EndSessionURL(ctx context.Context) (string, error)
}

// Providers finds the provider for a connection.
type Providers interface {
	// Provider returns the provider for conn, or an error if there is
	// none or it is disabled.
	Provider(ctx context.Context, conn authkit.ConnectionID) (Provider, error)
}

// Discovery finds where an email address signs in.
type Discovery interface {
	// DomainOrg returns the org that verified domain, with all its
	// connections, or an error wrapping ErrUnknownDomain.
	DomainOrg(ctx context.Context, domain string) (authkit.Org, []authkit.Connection, error)
}

// Authorizer loads what permission checks need.
type Authorizer interface {
	// Bindings returns the org's role bindings.
	Bindings(ctx context.Context, org authkit.OrgID) ([]authkit.RoleBinding, error)
	// Principal returns the user in the org with their groups there.
	Principal(ctx context.Context, org authkit.OrgID, user authkit.UserID) (authkit.Principal, error)
}

// Sessions reads and ends sessions created by package signin.
type Sessions interface {
	// Session returns the session stored under the hash of its token, or
	// an error wrapping ErrNoSession.
	Session(ctx context.Context, tokenHash [sha256.Size]byte) (signin.Session, error)
	// TouchSession records that the session was used at at. Touching an
	// unknown session is not an error.
	TouchSession(ctx context.Context, tokenHash [sha256.Size]byte, at time.Time) error
	// DeleteSession ends a session. Deleting an unknown session is not an
	// error.
	DeleteSession(ctx context.Context, tokenHash [sha256.Size]byte) error
}

// StateStore keeps ceremonies in progress.
type StateStore interface {
	// PutState stores val under key until expires.
	PutState(ctx context.Context, key string, val []byte, expires time.Time) error
	// State returns the value under key without deleting it. Unknown or
	// expired keys return an error wrapping ErrNoState.
	State(ctx context.Context, key string) ([]byte, error)
	// TakeState returns and deletes the value under key. Unknown or
	// expired keys return an error wrapping ErrNoState.
	TakeState(ctx context.Context, key string) ([]byte, error)
}

// Config configures a [Handler]. SignIn, with its Members, Sessions and
// State are required.
// Providers enables SSO, and Discovery with it SSO by email; Passkeys and
// PasskeyOrg enable passkeys; Authorizer and Roles enable permission
// checks.
type Config struct {
	SignIn    *signin.Service
	Sessions  Sessions
	State     StateStore
	Providers Providers
	Discovery Discovery
	// Authorizer and Roles back [Handler.RequirePermission]. Roles are
	// the application's role definitions.
	Authorizer Authorizer
	Roles      []authkit.Role
	Passkeys   *passkey.RelyingParty
	// PasskeyOrg picks the org a passkey sign-in is for, typically from
	// the host name or a form field.
	PasskeyOrg func(*http.Request) (authkit.OrgID, error)

	// SessionCookie and StateCookie name the cookies. Names starting with
	// "__Host-" make browsers enforce Secure, Path=/ and no Domain.
	SessionCookie string
	StateCookie   string
	// StateTTL bounds how long a sign-in may take.
	StateTTL time.Duration
	// IdleTTL ends a session left unused this long, in addition to its
	// absolute expiry. Zero means sessions do not time out when idle.
	IdleTTL time.Duration
	// AfterSignIn is where the browser goes after signing in when no
	// local next path was given. It must be a local path; empty means "/".
	AfterSignIn string
	// OnError renders a failed sign-in. Nil writes a bare 403 without
	// details; set it to log the error. Refusals from package authkit,
	// such as authkit.ErrMembershipSuspended, can be told apart with
	// errors.Is.
	OnError func(w http.ResponseWriter, r *http.Request, err error)
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// Handler serves the sign-in routes and provides session middleware.
type Handler struct {
	cfg  Config
	once sync.Once
	mux  *http.ServeMux
}

// New returns a Handler for cfg.
func New(cfg Config) (*Handler, error) {
	if cfg.SignIn == nil || cfg.Sessions == nil || cfg.State == nil {
		return nil, errors.New("httpauth: SignIn, Sessions and State are required")
	}
	if cfg.SignIn.Members == nil {
		return nil, errors.New("httpauth: SignIn.Members is required to check sessions against suspension")
	}
	if cfg.Passkeys != nil && cfg.PasskeyOrg == nil {
		return nil, errors.New("httpauth: passkeys need PasskeyOrg")
	}
	if cfg.Discovery != nil && cfg.Providers == nil {
		return nil, errors.New("httpauth: Discovery needs Providers")
	}
	if cfg.SessionCookie == "" {
		cfg.SessionCookie = DefaultSessionCookie
	}
	if cfg.StateCookie == "" {
		cfg.StateCookie = DefaultStateCookie
	}
	if cfg.StateTTL == 0 {
		cfg.StateTTL = DefaultStateTTL
	}
	if cfg.AfterSignIn == "" {
		cfg.AfterSignIn = "/"
	}
	if safeNext(cfg.AfterSignIn) == "" {
		return nil, fmt.Errorf("httpauth: AfterSignIn %q is not a local path", cfg.AfterSignIn)
	}
	if cfg.OnError == nil {
		cfg.OnError = func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "sign-in failed", http.StatusForbidden)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Handler{cfg: cfg}, nil
}

// ServeHTTP implements [http.Handler] for the sign-in routes.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.once.Do(h.routes)
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) routes() {
	csrf := http.NewCrossOriginProtection()
	m := http.NewServeMux()
	if h.cfg.Discovery != nil {
		m.Handle("POST /sso", csrf.Handler(http.HandlerFunc(h.ssoDiscover)))
	}
	if h.cfg.Providers != nil {
		m.HandleFunc("GET /sso/{conn}", h.ssoStart)
		m.HandleFunc("GET /sso/{conn}/callback", h.ssoCallback)
		// Identity providers post SAML responses from their own origin.
		// The response is bound to this browser by the state cookie and
		// to this request by its InResponseTo, so the cross-origin check
		// does not apply.
		m.HandleFunc("POST /sso/{conn}/callback", h.ssoCallback)
	}
	if h.cfg.Passkeys != nil {
		m.Handle("POST /passkey/login/begin", csrf.Handler(http.HandlerFunc(h.passkeyLoginBegin)))
		m.Handle("POST /passkey/login/finish", csrf.Handler(http.HandlerFunc(h.passkeyLoginFinish)))
		m.Handle("POST /passkey/register/begin", csrf.Handler(h.Require(http.HandlerFunc(h.passkeyRegisterBegin))))
		m.Handle("POST /passkey/register/finish", csrf.Handler(h.Require(http.HandlerFunc(h.passkeyRegisterFinish))))
	}
	m.Handle("POST /logout", csrf.Handler(http.HandlerFunc(h.logout)))
	h.mux = m
}

type sessionKey struct{}

// SessionFrom returns the session [Handler.Authenticate] found for the
// request.
func SessionFrom(ctx context.Context) (signin.Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(signin.Session)
	return s, ok
}

// Authenticate loads the request's session, if it has a live one, into
// the request context for [SessionFrom]. It never refuses a request; use
// [Handler.Require] for that.
func (h *Handler) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, ok := h.session(r); ok {
			r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, s))
		}
		next.ServeHTTP(w, r)
	})
}

// Require serves next only for requests with a live session, answering
// others with 401. It authenticates the request itself, so it need not
// sit behind Authenticate.
func (h *Handler) Require(next http.Handler) http.Handler {
	return h.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := SessionFrom(r.Context()); !ok {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// Permissions returns what the signed-in user may do in the session's org.
// It requires Config.Authorizer.
func (h *Handler) Permissions(ctx context.Context, s signin.Session) (authkit.PermissionSet, error) {
	if h.cfg.Authorizer == nil {
		return nil, errors.New("httpauth: Permissions needs Config.Authorizer")
	}
	bindings, err := h.cfg.Authorizer.Bindings(ctx, s.OrgID)
	if err != nil {
		return nil, err
	}
	p, err := h.cfg.Authorizer.Principal(ctx, s.OrgID, s.UserID)
	if err != nil {
		return nil, err
	}
	return authkit.Permissions(p, h.cfg.Roles, bindings), nil
}

// RequirePermission serves next only to signed-in users who hold perm in
// their session's org: others get 401 without a session and 403 without
// the permission. It panics if Config.Authorizer is unset, since every
// request would otherwise fail.
func (h *Handler) RequirePermission(perm authkit.Permission, next http.Handler) http.Handler {
	if h.cfg.Authorizer == nil {
		panic("httpauth: RequirePermission needs Config.Authorizer")
	}
	return h.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := SessionFrom(r.Context())
		perms, err := h.Permissions(r.Context(), s)
		if err != nil {
			http.Error(w, "authorization failed", http.StatusInternalServerError)
			return
		}
		if !perms.Has(perm) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// session looks up the request's session. Expired sessions are deleted,
// and so are sessions whose user may no longer sign in to the org with the
// session's method: suspended, removed, or refused by the org's policy.
func (h *Handler) session(r *http.Request) (signin.Session, bool) {
	c, err := r.Cookie(h.cfg.SessionCookie)
	if err != nil || c.Value == "" {
		return signin.Session{}, false
	}
	hash := signin.HashToken(c.Value)
	s, err := h.cfg.Sessions.Session(r.Context(), hash)
	if err != nil {
		return signin.Session{}, false
	}
	now := h.cfg.Now()
	if !now.Before(s.Expires) || h.cfg.IdleTTL > 0 && !now.Before(lastSeen(s).Add(h.cfg.IdleTTL)) {
		_ = h.cfg.Sessions.DeleteSession(r.Context(), hash) // best effort; it is expired either way
		return signin.Session{}, false
	}
	m, err := h.cfg.SignIn.Members.Member(r.Context(), s.OrgID, s.UserID)
	if errors.Is(err, signin.ErrUnknownUser) || err == nil && authkit.Admit(m.Org, m.User, m.Membership, s.Method) != nil {
		_ = h.cfg.Sessions.DeleteSession(r.Context(), hash) // best effort; it is refused either way
		return signin.Session{}, false
	}
	if err != nil {
		return signin.Session{}, false
	}
	if h.cfg.IdleTTL > 0 && now.Sub(lastSeen(s)) >= touchEvery(h.cfg.IdleTTL) {
		// Best effort: a failed touch shortens the session, never extends it.
		if err := h.cfg.Sessions.TouchSession(r.Context(), hash, now); err == nil {
			s.LastSeen = now
		}
	}
	return s, true
}

// lastSeen is when s was last used; sessions saved before LastSeen existed
// count from their creation.
func lastSeen(s signin.Session) time.Time {
	if s.LastSeen.IsZero() {
		return s.Created
	}
	return s.LastSeen
}

// touchEvery limits session writes to one a minute, or more often for idle
// timeouts so short that a minute would matter.
func touchEvery(idle time.Duration) time.Duration {
	return min(time.Minute, idle/10)
}

// startSession ends the browser's previous session, if any, and sets the
// cookie for the new one. previous is the hash of a session the ceremony
// recorded when it began, or nil. If a previous session cannot be ended,
// the new one is abandoned and the error returned: the browser would
// otherwise hold a new session while the old token stays live.
func (h *Handler) startSession(w http.ResponseWriter, r *http.Request, s signin.Session, token string, previous []byte) error {
	var old [][sha256.Size]byte
	if c, err := r.Cookie(h.cfg.SessionCookie); err == nil && c.Value != "" {
		old = append(old, signin.HashToken(c.Value))
	}
	if len(previous) == sha256.Size {
		old = append(old, [sha256.Size]byte(previous))
	}
	for _, hash := range old {
		if err := h.cfg.Sessions.DeleteSession(r.Context(), hash); err != nil {
			_ = h.cfg.Sessions.DeleteSession(r.Context(), s.TokenHash) // best effort; no browser holds it
			return fmt.Errorf("httpauth: ending the previous session: %w", err)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  s.Expires,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// logout ends the session. When it came from SSO through a provider that
// can end its own session too, the response is 200 with a JSON body whose
// logout_url the browser should visit; otherwise it is 204.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	var ended signin.Session
	if c, err := r.Cookie(h.cfg.SessionCookie); err == nil && c.Value != "" {
		hash := signin.HashToken(c.Value)
		if s, err := h.cfg.Sessions.Session(r.Context(), hash); err == nil {
			ended = s
		}
		if err := h.cfg.Sessions.DeleteSession(r.Context(), hash); err != nil {
			http.Error(w, "sign-out failed", http.StatusInternalServerError)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: h.cfg.SessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	if u := h.endSessionURL(r.Context(), ended); u != "" {
		writeJSON(w, http.StatusOK, map[string]string{"logout_url": u})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// endSessionURL is the provider's sign-out URL for an SSO session, or "".
// The local session is already over, so a provider that cannot say where
// to go leaves the user signed out here only.
func (h *Handler) endSessionURL(ctx context.Context, s signin.Session) string {
	if s.Method != authkit.MethodSSO || s.ConnectionID == "" || h.cfg.Providers == nil {
		return ""
	}
	p, err := h.cfg.Providers.Provider(ctx, s.ConnectionID)
	if err != nil {
		return ""
	}
	e, ok := p.(SessionEnder)
	if !ok {
		return ""
	}
	u, err := e.EndSessionURL(ctx)
	if err != nil {
		return ""
	}
	return u
}

// pending is a ceremony in progress, as kept in the state store.
type pending struct {
	Kind       string               `json:"kind"`
	Connection authkit.ConnectionID `json:"connection,omitempty"`
	Org        authkit.OrgID        `json:"org,omitempty"`
	State      []byte               `json:"state,omitempty"`
	Passkey    *passkey.Pending     `json:"passkey,omitempty"`
	Next       string               `json:"next,omitempty"`
	// Previous is the hash of the session the browser had when the
	// ceremony began. A cross-site callback does not carry its cookie.
	Previous []byte `json:"previous,omitempty"`
}

// Ceremony kinds.
const (
	kindSSO             = "sso"
	kindPasskeyLogin    = "passkey-login"
	kindPasskeyRegister = "passkey-register"
)

var b64 = base64.RawURLEncoding

func stateKey(cookie string) string {
	h := sha256.Sum256([]byte(cookie))
	return b64.EncodeToString(h[:])
}
