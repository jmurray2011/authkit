package oidc_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/jmurray2011/authkit/oidc"
)

// TestStartComplete runs a sign-in through the httpauth.Provider methods,
// with the pending sign-in encoded in between as httpauth keeps it.
func TestStartComplete(t *testing.T) {
	p := newProvider(t)
	c := connector(t, p)
	raw, state, err := c.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	code := p.issue(q.Get("code_challenge"), q.Get("nonce"))
	cb := url.Values{"state": {q.Get("state")}, "code": {code}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback?"+cb.Encode(), nil)
	a, err := c.Complete(t.Context(), state, r)
	if err != nil || a.Subject != "u-123" {
		t.Fatalf("Complete = %+v, %v", a, err)
	}

	if _, err := c.Complete(t.Context(), []byte("not json"), r); err == nil {
		t.Error("Complete accepted corrupt state")
	}
	_, other, err := c.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Complete(t.Context(), other, r); !errors.Is(err, oidc.ErrStateMismatch) {
		t.Errorf("Complete with another sign-in's state: %v, want %v", err, oidc.ErrStateMismatch)
	}
}
