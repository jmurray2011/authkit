package authkit_test

import (
	"fmt"

	"github.com/jmurray2011/authkit"
)

func ExampleResolve() {
	acme := authkit.Org{ID: "org_acme", Domains: []string{"acme.com"}}
	okta := authkit.Connection{
		ID:    "conn_okta",
		OrgID: "org_acme",
		JIT:   authkit.JIT{Enabled: true, DefaultRole: "member"},
	}

	// A first sign-in: the caller found no identity, user or membership.
	a := authkit.Assertion{
		ConnectionID:  "conn_okta",
		Subject:       "00u1abc",
		Email:         "ann@acme.com",
		EmailVerified: true,
	}
	plan, err := authkit.Resolve(a, authkit.Facts{Org: acme, Connection: okta})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(plan.Action, plan.User.Email, plan.Role)
	// Output: create ann@acme.com member
}
