package saml_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/jmurray2011/authkit/saml"
)

// TestStartComplete runs a sign-in through the httpauth.Provider methods,
// with the pending sign-in encoded in between as httpauth keeps it.
func TestStartComplete(t *testing.T) {
	f := setup(t)
	_, state, err := f.c.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var p saml.Pending
	if err := json.Unmarshal(state, &p); err != nil {
		t.Fatal(err)
	}
	body := f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p).Encode()
	post := func() *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/acs", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	a, err := f.c.Complete(t.Context(), state, post())
	if err != nil || a.Subject != "u-123" {
		t.Fatalf("Complete = %+v, %v", a, err)
	}

	get := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/acs?"+body, nil)
	if _, err := f.c.Complete(t.Context(), state, get); !errors.Is(err, saml.ErrMissingResponse) {
		t.Errorf("Complete with GET: %v, want %v", err, saml.ErrMissingResponse)
	}
	if _, err := f.c.Complete(t.Context(), []byte("{"), post()); err == nil {
		t.Error("Complete accepted corrupt state")
	}
}
