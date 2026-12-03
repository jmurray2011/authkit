package authkit_test

import (
	"errors"
	"testing"

	"github.com/jmurray2011/authkit"
)

func TestPolicyAllow(t *testing.T) {
	tests := []struct {
		name string
		p    authkit.Policy
		m    authkit.Method
		want error
	}{
		{"zero policy allows SSO", authkit.Policy{}, authkit.MethodSSO, nil},
		{"zero policy allows passkey", authkit.Policy{}, authkit.MethodPasskey, nil},
		{"require SSO allows SSO", authkit.Policy{RequireSSO: true}, authkit.MethodSSO, nil},
		{"require SSO refuses passkey", authkit.Policy{RequireSSO: true}, authkit.MethodPasskey, authkit.ErrSSORequired},
		{"unknown method is refused", authkit.Policy{}, "password", authkit.ErrUnknownMethod},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.Allow(tt.m); !errors.Is(err, tt.want) {
				t.Errorf("Allow(%q) = %v, want %v", tt.m, err, tt.want)
			}
		})
	}
}

func TestAdmit(t *testing.T) {
	acme := authkit.Org{ID: "org_acme"}
	ssoOnly := authkit.Org{ID: "org_acme", Policy: authkit.Policy{RequireSSO: true}}
	ann := authkit.User{ID: "usr_1"}
	member := &authkit.Membership{UserID: "usr_1", OrgID: "org_acme"}
	tests := []struct {
		name string
		org  authkit.Org
		user authkit.User
		m    *authkit.Membership
		want error
	}{
		{"active member", acme, ann, member, nil},
		{"org requires SSO", ssoOnly, ann, member, authkit.ErrSSORequired},
		{"suspended user", acme, authkit.User{ID: "usr_1", Suspended: true}, member, authkit.ErrUserSuspended},
		{"no membership", acme, ann, nil, authkit.ErrNotMember},
		{"suspended membership", acme, ann, &authkit.Membership{UserID: "usr_1", OrgID: "org_acme", Suspended: true}, authkit.ErrMembershipSuspended},
		{"membership of another user", acme, ann, &authkit.Membership{UserID: "usr_2", OrgID: "org_acme"}, authkit.ErrInvalidFacts},
		{"membership in another org", acme, ann, &authkit.Membership{UserID: "usr_1", OrgID: "org_other"}, authkit.ErrInvalidFacts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := authkit.Admit(tt.org, tt.user, tt.m, authkit.MethodPasskey); !errors.Is(err, tt.want) {
				t.Errorf("Admit() = %v, want %v", err, tt.want)
			}
		})
	}
}
