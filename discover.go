package authkit

import "errors"

// Errors returned by [ChooseConnection].
var (
	ErrNoSSO        = errors.New("authkit: no SSO connection for this email")
	ErrAmbiguousSSO = errors.New("authkit: several SSO connections could serve this email")
)

// EmailDomain returns the lower-cased domain of addr. It reports false
// for anything but a plain ASCII address of the form local@domain; see
// [Org.ControlsEmail] for why the rules are strict.
func EmailDomain(addr string) (string, bool) {
	d := emailDomain(addr)
	return d, d != ""
}

// ChooseConnection picks the SSO connection a user signing in as addr
// should use (home-realm discovery). org is the org that verified addr's
// domain, and conns are its connections.
//
// Only an org that controls addr's domain can claim it, and disabled
// connections never count. If none is left it returns [ErrNoSSO]; if
// several are, [ErrAmbiguousSSO], since guessing would send some users to
// the wrong identity provider.
func ChooseConnection(addr string, org Org, conns []Connection) (ConnectionID, error) {
	if !org.ControlsEmail(addr) {
		return "", ErrNoSSO
	}
	var found []ConnectionID
	for _, c := range conns {
		if c.OrgID == org.ID && !c.Disabled {
			found = append(found, c.ID)
		}
	}
	switch len(found) {
	case 0:
		return "", ErrNoSSO
	case 1:
		return found[0], nil
	default:
		return "", ErrAmbiguousSSO
	}
}
