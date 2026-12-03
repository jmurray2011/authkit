package saml

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/jmurray2011/authkit"
)

// Start begins a sign-in, as an httpauth.Provider. It returns the provider
// URL to redirect to and the Pending sign-in, encoded for the caller to
// keep and pass to [Connector.Complete].
func (c *Connector) Start(context.Context) (string, []byte, error) {
	u, p, err := c.Begin()
	if err != nil {
		return "", nil, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return "", nil, fmt.Errorf("saml: encoding pending sign-in: %w", err)
	}
	return u, b, nil
}

// Complete finishes a sign-in begun with [Connector.Start] from the
// provider's POST to the assertion consumer service. The caller should
// bound the request body; a response with many groups can be large.
func (c *Connector) Complete(_ context.Context, state []byte, r *http.Request) (authkit.Assertion, error) {
	var p Pending
	if err := json.Unmarshal(state, &p); err != nil {
		return authkit.Assertion{}, fmt.Errorf("saml: decoding pending sign-in: %w", err)
	}
	if r.Method != http.MethodPost {
		return authkit.Assertion{}, fmt.Errorf("%w: responses must be posted", ErrMissingResponse)
	}
	if err := r.ParseForm(); err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return c.Finish(p, r.PostForm)
}
