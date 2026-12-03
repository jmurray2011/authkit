// Package authkit is the deterministic core of a B2B authentication library.
//
// The package decides; it does not act. Its functions take the facts a caller
// has already loaded (an assertion from an identity provider, the connection
// it arrived on, the matching user and membership) and return a plan or an
// error. They perform no I/O, read no clock and draw no randomness, so every
// decision can be reproduced in a test.
//
// Protocol adapters (SAML, OIDC, WebAuthn), storage and HTTP handlers live in
// other packages. They gather facts, call into this package, and carry out the
// plan it returns.
//
// # Trust model
//
// Users are global; an [Org] reaches them through a [Membership]. An org may
// vouch only for email addresses in the domains it has verified (see
// [Org.ControlsEmail]). That rule stops one tenant from linking to, or
// squatting on, another tenant's users.
package authkit
