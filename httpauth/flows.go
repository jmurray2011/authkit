package httpauth

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/signin"
)

// Request body limits. SAML responses with large group lists are the
// biggest legitimate bodies.
const (
	maxCallbackBody = 2 << 20
	maxPasskeyBody  = 64 << 10
)

// begin keeps p for this browser: server-side under a fresh random key,
// with the key in the state cookie.
func (h *Handler) begin(w http.ResponseWriter, r *http.Request, p pending) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	key := rand.Text()
	expires := h.cfg.Now().Add(h.cfg.StateTTL)
	if err := h.cfg.State.PutState(r.Context(), stateKey(key), b, expires); err != nil {
		return fmt.Errorf("httpauth: storing state: %w", err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.StateCookie,
		Value:    key,
		Path:     "/",
		Expires:  expires,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	})
	return nil
}

// take returns this browser's ceremony of the given kind and consumes it,
// so it cannot be finished twice.
func (h *Handler) take(w http.ResponseWriter, r *http.Request, kind string) (pending, error) {
	c, err := r.Cookie(h.cfg.StateCookie)
	if err != nil || c.Value == "" {
		return pending{}, ErrNoState
	}
	h.clearState(w)
	b, err := h.cfg.State.TakeState(r.Context(), stateKey(c.Value))
	if err != nil {
		return pending{}, err
	}
	return decodePending(b, kind)
}

// clearState deletes the browser's state cookie.
func (h *Handler) clearState(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: h.cfg.StateCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode,
	})
}

// decodePending decodes stored state and checks it is a ceremony of kind.
func decodePending(b []byte, kind string) (pending, error) {
	var p pending
	if err := json.Unmarshal(b, &p); err != nil {
		return pending{}, fmt.Errorf("httpauth: corrupt state: %w", err)
	}
	if p.Kind != kind {
		return pending{}, fmt.Errorf("%w: state is for a %s ceremony", ErrNoState, p.Kind)
	}
	if kind != kindSSO && p.Passkey == nil {
		return pending{}, errors.New("httpauth: corrupt state: no passkey ceremony")
	}
	return p, nil
}

// safeNext returns next if it is a local path, else "". It refuses
// anything a browser could resolve to another origin: scheme-relative
// "//host" (and "///host", which Go parses as hostless but browsers do
// not), backslashes, which browsers treat as slashes, and, through
// url.Parse, control characters.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsRune(next, '\\') {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return ""
	}
	return next
}

func (h *Handler) destination(next string) string {
	if next != "" {
		return next
	}
	return h.cfg.AfterSignIn
}

func (h *Handler) ssoStart(w http.ResponseWriter, r *http.Request) {
	h.startSSO(w, r, authkit.ConnectionID(r.PathValue("conn")), r.URL.Query().Get("next"))
}

// ssoDiscover starts SSO for the email in the posted form, through the
// connection of the org that verified its domain. Refusals reach OnError
// as authkit.ErrNoSSO or authkit.ErrAmbiguousSSO, so the application can
// fall back to another way of signing in.
func (h *Handler) ssoDiscover(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyBody)
	if err := r.ParseForm(); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	email := r.PostForm.Get("email")
	domain, ok := authkit.EmailDomain(email)
	if !ok {
		h.cfg.OnError(w, r, authkit.ErrNoSSO)
		return
	}
	org, conns, err := h.cfg.Discovery.DomainOrg(r.Context(), domain)
	if errors.Is(err, ErrUnknownDomain) {
		err = fmt.Errorf("%w: %w", authkit.ErrNoSSO, err)
	}
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	conn, err := authkit.ChooseConnection(email, org, conns)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	h.startSSO(w, r, conn, r.PostForm.Get("next"))
}

// startSSO begins a sign-in through conn and redirects to its provider.
func (h *Handler) startSSO(w http.ResponseWriter, r *http.Request, conn authkit.ConnectionID, next string) {
	p, err := h.cfg.Providers.Provider(r.Context(), conn)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	redirect, state, err := p.Start(r.Context())
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	pd := pending{Kind: kindSSO, Connection: conn, State: state, Next: safeNext(next)}
	if c, err := r.Cookie(h.cfg.SessionCookie); err == nil && c.Value != "" {
		prev := signin.HashToken(c.Value)
		pd.Previous = prev[:]
	}
	if err := h.begin(w, r, pd); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

// ssoCallback finishes SSO. The callback is reachable cross-site, so a
// forged one must not cost the browser its sign-in: the pending state is
// read, the provider's response verified, and only then is the state
// consumed, atomically, so that it completes one sign-in at most.
func (h *Handler) ssoCallback(w http.ResponseWriter, r *http.Request) {
	conn := authkit.ConnectionID(r.PathValue("conn"))
	c, err := r.Cookie(h.cfg.StateCookie)
	if err != nil || c.Value == "" {
		h.cfg.OnError(w, r, ErrUnsolicited)
		return
	}
	key := stateKey(c.Value)
	raw, err := h.cfg.State.State(r.Context(), key)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	pd, err := decodePending(raw, kindSSO)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	if pd.Connection != conn {
		h.cfg.OnError(w, r, fmt.Errorf("%w: sign-in began on another connection", ErrNoState))
		return
	}
	p, err := h.cfg.Providers.Provider(r.Context(), conn)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBody)
	a, err := p.Complete(r.Context(), pd.State, r)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	if a.ConnectionID != conn {
		h.cfg.OnError(w, r, errors.New("httpauth: provider answered for another connection"))
		return
	}
	h.clearState(w)
	if got, err := h.cfg.State.TakeState(r.Context(), key); err != nil || !bytes.Equal(got, raw) {
		h.cfg.OnError(w, r, fmt.Errorf("%w: sign-in already completed", ErrNoState))
		return
	}
	s, token, err := h.cfg.SignIn.Complete(r.Context(), a)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	if err := h.startSession(w, r, s, token, pd.Previous); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	http.Redirect(w, r, h.destination(pd.Next), http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the status is already sent
}

// writeRaw sends JSON the passkey package already encoded.
func writeRaw(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b) // nothing to do if the client went away
}

func (h *Handler) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPasskeyBody)
	org, err := h.cfg.PasskeyOrg(r)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	opts, pp, err := h.cfg.Passkeys.BeginLogin()
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	pd := pending{Kind: kindPasskeyLogin, Org: org, Passkey: &pp, Next: safeNext(r.URL.Query().Get("next"))}
	if err := h.begin(w, r, pd); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *Handler) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	pd, err := h.take(w, r, kindPasskeyLogin)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasskeyBody))
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	cred, err := h.cfg.Passkeys.FinishLogin(r.Context(), *pd.Passkey, body)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	s, token, err := h.cfg.SignIn.Admit(r.Context(), pd.Org, cred.UserID, authkit.MethodPasskey)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	if err := h.startSession(w, r, s, token, nil); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": h.destination(pd.Next)})
}

func (h *Handler) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	s, _ := SessionFrom(r.Context()) // Require guarantees it
	m, err := h.cfg.SignIn.Members.Member(r.Context(), s.OrgID, s.UserID)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	opts, pp, err := h.cfg.Passkeys.BeginRegistration(r.Context(), m.User, "")
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	if err := h.begin(w, r, pending{Kind: kindPasskeyRegister, Org: s.OrgID, Passkey: &pp}); err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	writeRaw(w, opts)
}

func (h *Handler) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	s, _ := SessionFrom(r.Context())
	pd, err := h.take(w, r, kindPasskeyRegister)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	// The registration must finish as the user who began it.
	if pd.Passkey.UserID != s.UserID {
		h.cfg.OnError(w, r, fmt.Errorf("%w: registration began as another user", ErrNoState))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasskeyBody))
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	cred, err := h.cfg.Passkeys.FinishRegistration(r.Context(), *pd.Passkey, body)
	if err != nil {
		h.cfg.OnError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": b64.EncodeToString(cred.ID)})
}
