package authkit_test

import (
	"errors"
	"testing"

	"github.com/jmurray2011/authkit"
)

func TestChooseConnection(t *testing.T) {
	acme := authkit.Org{ID: "org_acme", Domains: []string{"acme.com"}}
	okta := authkit.Connection{ID: "conn_okta", OrgID: "org_acme"}
	entra := authkit.Connection{ID: "conn_entra", OrgID: "org_acme"}
	tests := []struct {
		name  string
		addr  string
		conns []authkit.Connection
		want  authkit.ConnectionID
		err   error
	}{
		{"one connection", "ann@acme.com", []authkit.Connection{okta}, "conn_okta", nil},
		{"case-insensitive domain", "ann@ACME.com", []authkit.Connection{okta}, "conn_okta", nil},
		{"disabled ones do not count", "ann@acme.com", []authkit.Connection{okta, {ID: "conn_old", OrgID: "org_acme", Disabled: true}}, "conn_okta", nil},
		{"another org's connection does not count", "ann@acme.com", []authkit.Connection{{ID: "conn_x", OrgID: "org_x"}}, "", authkit.ErrNoSSO},
		{"no connections", "ann@acme.com", nil, "", authkit.ErrNoSSO},
		{"domain not the org's", "ann@other.example", []authkit.Connection{okta}, "", authkit.ErrNoSSO},
		{"subdomain", "ann@eu.acme.com", []authkit.Connection{okta}, "", authkit.ErrNoSSO},
		{"not an address", "Ann <ann@acme.com>", []authkit.Connection{okta}, "", authkit.ErrNoSSO},
		{"several connections", "ann@acme.com", []authkit.Connection{okta, entra}, "", authkit.ErrAmbiguousSSO},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := authkit.ChooseConnection(tt.addr, acme, tt.conns)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("ChooseConnection = %q, %v; want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func TestEmailDomain(t *testing.T) {
	if d, ok := authkit.EmailDomain("Ann@ACME.com"); !ok || d != "acme.com" {
		t.Errorf("EmailDomain = %q, %v", d, ok)
	}
	if _, ok := authkit.EmailDomain("ann@Kcme.com"); ok {
		t.Error("EmailDomain accepted a non-ASCII domain")
	}
}
