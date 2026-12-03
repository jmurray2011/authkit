package oidc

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
	u, p := c.Begin()
	b, err := json.Marshal(p)
	if err != nil {
		return "", nil, fmt.Errorf("oidc: encoding pending sign-in: %w", err)
	}
	return u, b, nil
}

// Complete finishes a sign-in begun with [Connector.Start] from the
// provider's redirect back to the callback URL.
func (c *Connector) Complete(ctx context.Context, state []byte, r *http.Request) (authkit.Assertion, error) {
	var p Pending
	if err := json.Unmarshal(state, &p); err != nil {
		return authkit.Assertion{}, fmt.Errorf("oidc: decoding pending sign-in: %w", err)
	}
	return c.Finish(ctx, p, r.URL.Query())
}
