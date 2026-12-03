package authkit

import (
	"errors"
	"slices"
)

// Errors returned by [Resolve].
var (
	ErrConnectionDisabled  = errors.New("authkit: connection disabled")
	ErrNoSubject           = errors.New("authkit: assertion has no subject")
	ErrUntrustedEmail      = errors.New("authkit: email not verified for this org")
	ErrNotProvisioned      = errors.New("authkit: user not provisioned and JIT not allowed")
	ErrUserSuspended       = errors.New("authkit: user suspended")
	ErrMembershipSuspended = errors.New("authkit: membership suspended")
	ErrInvalidFacts        = errors.New("authkit: inconsistent facts")
)

// Assertion is a verified sign-in from an identity provider, normalized
// across protocols. Adapters build it only after checking signatures,
// audience, expiry and replay.
type Assertion struct {
	ConnectionID ConnectionID
	Subject      string
	Email        string
	// EmailVerified reports that the provider vouches for Email. OIDC
	// adapters take it from the "email_verified" claim. SAML has no such
	// claim; SAML adapters set it when the connection is configured to
	// trust the provider's email attribute.
	EmailVerified bool
	// Groups holds the provider's group names for the user, if it sends
	// them.
	Groups []string
}

// Facts is the state a caller loads before calling [Resolve].
type Facts struct {
	Org        Org
	Connection Connection
	// Identity is the identity already linked to the assertion's subject on
	// this connection, or nil.
	Identity *Identity
	// User is the owner of Identity when there is one. Otherwise it is the
	// user whose email matches the assertion's, or nil.
	User *User
	// Membership is User's membership in Org, or nil.
	Membership *Membership
}

// Action is what a [Plan] does about the user.
type Action int

// Actions a [Plan] can take.
const (
	// ActionSignIn signs in a user already linked to the subject.
	ActionSignIn Action = iota + 1
	// ActionLink links the subject to an existing user, then signs in.
	ActionLink
	// ActionCreate creates a user just in time, then signs in.
	ActionCreate
)

// String returns the action's name.
func (a Action) String() string {
	switch a {
	case ActionSignIn:
		return "sign-in"
	case ActionLink:
		return "link"
	case ActionCreate:
		return "create"
	default:
		return "unknown"
	}
}

// Plan is the outcome of [Resolve]: what the caller must record before it
// starts a session for User in the connection's org.
type Plan struct {
	Action Action
	// OrgID is the org the user is signing in to.
	OrgID OrgID
	// User is the user to sign in. For ActionCreate its ID is empty and the
	// caller assigns one.
	User User
	// Identity is the identity to record for ActionLink and ActionCreate.
	// For ActionCreate its UserID is empty until the caller assigns one.
	Identity Identity
	// Membership, if non-nil, is a membership the caller must create. For
	// ActionCreate its UserID is empty until the caller assigns one.
	Membership *Membership
	// Role, if set, is a role to grant with Membership.
	Role RoleID
	// SyncGroups reports that the caller must replace the user's groups
	// in the org synced from Connection with Groups. Groups synced from
	// different connections are different groups, even when named alike.
	SyncGroups bool
	// Groups is the sorted, de-duplicated set of provider group names.
	Groups []string
	// Org and Connection are the org and connection the plan was resolved
	// under. A caller recording the plan must refuse it if either has
	// changed since; see [Plan.Stale].
	Org        Org
	Connection Connection
}

// Resolve decides how an assertion becomes a signed-in user.
//
// A subject already linked on the connection signs in. Otherwise, a user
// whose email matches is linked, but only if the provider verified the email
// and the org controls its domain. Otherwise, a new user is created if the
// connection allows JIT and the org controls the email's domain. A user with
// no membership in the org gets one only through JIT. Suspended users and
// memberships are refused.
//
// Resolve returns an error wrapping [ErrInvalidFacts] if f does not
// describe a consistent state for a.
func Resolve(a Assertion, f Facts) (Plan, error) {
	if err := f.check(a); err != nil {
		return Plan{}, err
	}
	if f.Connection.Disabled {
		return Plan{}, ErrConnectionDisabled
	}
	if a.Subject == "" {
		return Plan{}, ErrNoSubject
	}

	p, err := planUser(a, f)
	if err != nil {
		return Plan{}, err
	}
	if p.User.Suspended {
		return Plan{}, ErrUserSuspended
	}
	p.OrgID = f.Org.ID
	p.Org, p.Connection = f.Org, f.Connection
	p.Org.Domains = slices.Clone(f.Org.Domains)

	switch {
	case f.Membership != nil && f.Membership.Suspended:
		return Plan{}, ErrMembershipSuspended
	case f.Membership == nil:
		if !f.jit() {
			return Plan{}, ErrNotProvisioned
		}
		p.Membership = &Membership{UserID: p.User.ID, OrgID: f.Org.ID, Source: SourceJIT}
		p.Role = f.Connection.JIT.DefaultRole
	}

	if f.Connection.SyncGroups && !f.Org.Policy.SCIM {
		p.SyncGroups = true
		p.Groups = normalizeGroups(a.Groups)
	}
	return p, nil
}

func planUser(a Assertion, f Facts) (Plan, error) {
	trusted := a.EmailVerified && f.Org.ControlsEmail(a.Email)
	id := Identity{ConnectionID: f.Connection.ID, Subject: a.Subject}

	switch {
	case f.Identity != nil:
		return Plan{Action: ActionSignIn, User: *f.User}, nil
	case f.User != nil:
		if !trusted || !equalFoldASCII(a.Email, f.User.Email) {
			return Plan{}, ErrUntrustedEmail
		}
		id.UserID = f.User.ID
		return Plan{Action: ActionLink, User: *f.User, Identity: id}, nil
	case !f.jit():
		return Plan{}, ErrNotProvisioned
	case !trusted:
		return Plan{}, ErrUntrustedEmail
	default:
		return Plan{Action: ActionCreate, User: User{Email: a.Email}, Identity: id}, nil
	}
}

// Stale reports whether org or conn, as they are now, differ from those p
// was resolved under, so that p may no longer be what Resolve would decide.
// Domains are compared as sets, ignoring ASCII case.
func (p Plan) Stale(org Org, conn Connection) bool {
	if conn != p.Connection || org.ID != p.Org.ID || org.Policy != p.Org.Policy {
		return true
	}
	fold := func(ds []string) []string {
		out := make([]string, len(ds))
		for i, d := range ds {
			out[i] = foldASCII(d)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return !slices.Equal(fold(org.Domains), fold(p.Org.Domains))
}

// jit reports whether sign-in may create users and memberships. An org a
// SCIM client owns gets them only from SCIM, so that a user SCIM removed
// cannot sign back in.
func (f Facts) jit() bool {
	return f.Connection.JIT.Enabled && !f.Org.Policy.SCIM
}

// check reports whether f is internally consistent and matches a. A
// mismatch is a bug in the caller, not a refusal of the user.
func (f Facts) check(a Assertion) error {
	switch {
	case a.ConnectionID != f.Connection.ID:
		return invalid("assertion is for a different connection")
	case f.Connection.OrgID != f.Org.ID:
		return invalid("connection belongs to a different org")
	case f.Identity != nil && f.User == nil:
		return invalid("identity without its user")
	case f.Identity != nil && f.Identity.UserID != f.User.ID:
		return invalid("identity belongs to a different user")
	case f.Identity != nil && (f.Identity.ConnectionID != a.ConnectionID || f.Identity.Subject != a.Subject):
		return invalid("identity is for a different subject")
	case f.Membership != nil && f.User == nil:
		return invalid("membership without a user")
	case f.Membership != nil && (f.Membership.UserID != f.User.ID || f.Membership.OrgID != f.Org.ID):
		return invalid("membership belongs to a different user or org")
	}
	return nil
}

type invalidFactsError string

func (e invalidFactsError) Error() string { return ErrInvalidFacts.Error() + ": " + string(e) }

func (invalidFactsError) Unwrap() error { return ErrInvalidFacts }

func invalid(reason string) error { return invalidFactsError(reason) }

func normalizeGroups(in []string) []string {
	out := make([]string, 0, len(in))
	for _, g := range in {
		if g != "" {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
