package authkit

import "strings"

// UserID identifies a [User]. IDs are opaque strings assigned by the caller.
type UserID string

// OrgID identifies an [Org].
type OrgID string

// ConnectionID identifies a [Connection].
type ConnectionID string

// GroupID identifies a group within an org.
type GroupID string

// RoleID identifies a [Role].
type RoleID string

// User is a person who can sign in. Users are global and belong to orgs
// through memberships.
type User struct {
	ID    UserID
	Email string
	// Suspended users cannot sign in anywhere.
	Suspended bool
}

// Org is a tenant: a customer organization.
type Org struct {
	ID OrgID
	// Domains lists the email domains the org has proven it controls.
	Domains []string
	Policy  Policy
}

// ControlsEmail reports whether the domain of addr is one of the org's
// verified domains. Matching is exact and case-insensitive; a verified
// domain does not cover its subdomains. Addresses that are not of the plain
// form local@domain are never controlled.
func (o Org) ControlsEmail(addr string) bool {
	d := emailDomain(addr)
	if d == "" {
		return false
	}
	for _, v := range o.Domains {
		if equalFoldASCII(v, d) {
			return true
		}
	}
	return false
}

// equalFoldASCII reports whether s and t are equal under ASCII case folding.
// Unlike [strings.EqualFold] it never folds non-ASCII runes, so "K"
// (the Kelvin sign) does not match "k".
func equalFoldASCII(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := range len(s) {
		if lowerASCII(s[i]) != lowerASCII(t[i]) {
			return false
		}
	}
	return true
}

// foldASCII returns s with ASCII letters lowered, the key under which
// equalFoldASCII considers strings equal.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lowerASCII(c)
	}
	return string(b)
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Connection is an org's link to an identity provider, over SAML or OIDC.
type Connection struct {
	ID       ConnectionID
	OrgID    OrgID
	Disabled bool
	JIT      JIT
	// SyncGroups copies the identity provider's groups from each assertion,
	// unless SCIM owns the org's groups.
	SyncGroups bool
}

// JIT configures just-in-time provisioning on a [Connection].
type JIT struct {
	// Enabled allows sign-in to create users and memberships that do not
	// yet exist.
	Enabled bool
	// DefaultRole, if set, is granted with each membership JIT creates.
	DefaultRole RoleID
}

// Identity links a user to a subject at one connection's identity provider.
// The pair of ConnectionID and Subject is unique.
type Identity struct {
	UserID       UserID
	ConnectionID ConnectionID
	// Subject is the provider's stable identifier for the user: the OIDC
	// "sub" claim or the SAML NameID.
	Subject string
}

// Source records what created a membership or group.
type Source string

// Sources of memberships and groups.
const (
	SourceManual Source = "manual"
	SourceInvite Source = "invite"
	SourceJIT    Source = "jit"
	SourceSCIM   Source = "scim"
	// SourceIDP marks group memberships copied from sign-in assertions.
	SourceIDP Source = "idp"
)

// Membership places a user in an org.
type Membership struct {
	UserID UserID
	OrgID  OrgID
	Source Source
	// Suspended memberships cannot be used to sign in to the org. SCIM
	// deprovisioning suspends rather than deletes.
	Suspended bool
}

// emailDomain returns the lower-cased domain of addr, or "" if addr is not of
// the plain form local@domain. Display names, comments, quoted local parts,
// whitespace and trailing dots are all refused, as is any non-ASCII
// character: Unicode case folding makes look-alike domains compare equal,
// so internationalized domains must arrive in their A-label (punycode) form.
func emailDomain(addr string) string {
	if strings.ContainsFunc(addr, unsafeEmailRune) {
		return ""
	}
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return ""
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return ""
	}
	return strings.ToLower(domain)
}

func unsafeEmailRune(r rune) bool {
	if r <= ' ' || r >= 0x7f {
		return true
	}
	return strings.ContainsRune(`<>()[],;:\"`, r)
}
