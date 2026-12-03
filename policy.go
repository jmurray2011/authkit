package authkit

import "errors"

// Errors returned by [Policy.Allow].
var (
	ErrSSORequired   = errors.New("authkit: org requires SSO")
	ErrUnknownMethod = errors.New("authkit: unknown sign-in method")
)

// Method is a way of proving identity.
type Method string

// Sign-in methods.
const (
	MethodSSO     Method = "sso"
	MethodPasskey Method = "passkey"
)

// Policy holds an org's sign-in rules. The zero value allows every method.
type Policy struct {
	// RequireSSO refuses every sign-in method except SSO.
	RequireSSO bool
	// SCIM reports that a SCIM client owns the org's users and groups.
	// Sign-in then never syncs groups from assertions and never creates
	// users or memberships just in time. memstore and pgstore report it
	// for every org that holds a SCIM token.
	SCIM bool
}

// Allow reports whether m may be used to sign in to the org, returning
// [ErrSSORequired] or [ErrUnknownMethod] if not.
func (p Policy) Allow(m Method) error {
	switch m {
	case MethodSSO:
		return nil
	case MethodPasskey:
		if p.RequireSSO {
			return ErrSSORequired
		}
		return nil
	default:
		return ErrUnknownMethod
	}
}

// ErrNotMember is returned by [Admit] for a user with no membership in the
// org.
var ErrNotMember = errors.New("authkit: user is not a member of the org")

// Admit decides whether user may sign in to org by method m, for sign-ins
// that identify an existing user directly, such as with a passkey, rather
// than through an identity provider's assertion (see [Resolve]). m is the
// user's membership in org, or nil.
//
// The org's policy must allow m, the user must not be suspended, and the
// user must hold an active membership. Admit never creates anything.
func Admit(org Org, user User, m *Membership, method Method) error {
	if m != nil && (m.UserID != user.ID || m.OrgID != org.ID) {
		return invalid("membership belongs to a different user or org")
	}
	if err := org.Policy.Allow(method); err != nil {
		return err
	}
	switch {
	case user.Suspended:
		return ErrUserSuspended
	case m == nil:
		return ErrNotMember
	case m.Suspended:
		return ErrMembershipSuspended
	}
	return nil
}
