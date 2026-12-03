package authkit_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/jmurray2011/authkit"
)

const (
	org  authkit.OrgID        = "org_acme"
	conn authkit.ConnectionID = "conn_okta"
	sub                       = "00u1abc"
	uid  authkit.UserID       = "usr_1"
)

func acme() authkit.Org {
	return authkit.Org{ID: org, Domains: []string{"acme.com"}}
}

func okta() authkit.Connection {
	return authkit.Connection{ID: conn, OrgID: org}
}

func jit(c authkit.Connection) authkit.Connection {
	c.JIT = authkit.JIT{Enabled: true, DefaultRole: "member"}
	return c
}

func assertion() authkit.Assertion {
	return authkit.Assertion{ConnectionID: conn, Subject: sub, Email: "Ann@ACME.com", EmailVerified: true}
}

func ann() *authkit.User {
	return &authkit.User{ID: uid, Email: "ann@acme.com"}
}

func linked() *authkit.Identity {
	return &authkit.Identity{UserID: uid, ConnectionID: conn, Subject: sub}
}

func member() *authkit.Membership {
	return &authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceInvite}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		a       func(*authkit.Assertion)
		f       authkit.Facts
		want    authkit.Plan
		wantErr error
	}{
		{
			name: "linked member signs in",
			f:    authkit.Facts{Org: acme(), Connection: okta(), Identity: linked(), User: ann(), Membership: member()},
			want: authkit.Plan{OrgID: org, Action: authkit.ActionSignIn, User: *ann()},
		},
		{
			name: "linked identity ignores email trust",
			a:    func(a *authkit.Assertion) { a.Email, a.EmailVerified = "ann@elsewhere.example", false },
			f:    authkit.Facts{Org: acme(), Connection: okta(), Identity: linked(), User: ann(), Membership: member()},
			want: authkit.Plan{OrgID: org, Action: authkit.ActionSignIn, User: *ann()},
		},
		{
			name: "verified email in controlled domain links existing user",
			f:    authkit.Facts{Org: acme(), Connection: okta(), User: ann(), Membership: member()},
			want: authkit.Plan{
				OrgID:    org,
				Action:   authkit.ActionLink,
				User:     *ann(),
				Identity: authkit.Identity{UserID: uid, ConnectionID: conn, Subject: sub},
			},
		},
		{
			name: "SCIM-owned org does not create users just in time",
			f: authkit.Facts{
				Org:        authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{SCIM: true}},
				Connection: jit(okta()),
			},
			wantErr: authkit.ErrNotProvisioned,
		},
		{
			name: "SCIM-owned org does not add members just in time",
			f: authkit.Facts{
				Org:        authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{SCIM: true}},
				Connection: jit(okta()), Identity: linked(), User: ann(),
			},
			wantErr: authkit.ErrNotProvisioned,
		},
		{
			name: "SCIM-owned org signs in provisioned members",
			f: authkit.Facts{
				Org:        authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{SCIM: true}},
				Connection: jit(okta()), Identity: linked(), User: ann(), Membership: member(),
			},
			want: authkit.Plan{OrgID: org, Action: authkit.ActionSignIn, User: *ann()},
		},
		{
			name:    "unverified email does not link",
			a:       func(a *authkit.Assertion) { a.EmailVerified = false },
			f:       authkit.Facts{Org: acme(), Connection: okta(), User: ann(), Membership: member()},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name: "email outside org's domains does not link",
			a:    func(a *authkit.Assertion) { a.Email = "ann@gmail.com" },
			f: authkit.Facts{
				Org: acme(), Connection: okta(),
				User:       &authkit.User{ID: uid, Email: "ann@gmail.com"},
				Membership: member(),
			},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name: "subdomain is not controlled",
			a:    func(a *authkit.Assertion) { a.Email = "ann@eu.acme.com" },
			f: authkit.Facts{
				Org: acme(), Connection: jit(okta()),
			},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name:    "email mismatch with matched user does not link",
			f:       authkit.Facts{Org: acme(), Connection: okta(), User: &authkit.User{ID: uid, Email: "bob@acme.com"}},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name: "look-alike stored email does not link",
			a:    func(a *authkit.Assertion) { a.Email = "ann@kcme.com" },
			f: authkit.Facts{
				Org:        authkit.Org{ID: org, Domains: []string{"kcme.com"}},
				Connection: okta(),
				User:       &authkit.User{ID: uid, Email: "ann@Kcme.com"}, // Kelvin sign + "cme.com"
			},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name: "JIT creates user, identity and membership",
			a:    func(a *authkit.Assertion) { a.Groups = []string{"eng", "", "admins", "eng"} },
			f:    authkit.Facts{Org: acme(), Connection: jit(okta())},
			want: authkit.Plan{
				OrgID:      org,
				Action:     authkit.ActionCreate,
				User:       authkit.User{Email: "Ann@ACME.com"},
				Identity:   authkit.Identity{ConnectionID: conn, Subject: sub},
				Membership: &authkit.Membership{OrgID: org, Source: authkit.SourceJIT},
				Role:       "member",
			},
		},
		{
			name:    "JIT refuses email outside org's domains",
			a:       func(a *authkit.Assertion) { a.Email = "ann@other.example" },
			f:       authkit.Facts{Org: acme(), Connection: jit(okta())},
			wantErr: authkit.ErrUntrustedEmail,
		},
		{
			name:    "unknown user without JIT is not provisioned",
			f:       authkit.Facts{Org: acme(), Connection: okta()},
			wantErr: authkit.ErrNotProvisioned,
		},
		{
			name:    "linked user without membership and without JIT is not provisioned",
			f:       authkit.Facts{Org: acme(), Connection: okta(), Identity: linked(), User: ann()},
			wantErr: authkit.ErrNotProvisioned,
		},
		{
			name: "JIT adds membership for linked user",
			f:    authkit.Facts{Org: acme(), Connection: jit(okta()), Identity: linked(), User: ann()},
			want: authkit.Plan{
				OrgID:      org,
				Action:     authkit.ActionSignIn,
				User:       *ann(),
				Membership: &authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceJIT},
				Role:       "member",
			},
		},
		{
			name: "suspended user is refused",
			f: authkit.Facts{
				Org: acme(), Connection: jit(okta()), Identity: linked(),
				User:       &authkit.User{ID: uid, Email: "ann@acme.com", Suspended: true},
				Membership: member(),
			},
			wantErr: authkit.ErrUserSuspended,
		},
		{
			name: "suspended membership is refused even with JIT",
			f: authkit.Facts{
				Org: acme(), Connection: jit(okta()), Identity: linked(), User: ann(),
				Membership: &authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceSCIM, Suspended: true},
			},
			wantErr: authkit.ErrMembershipSuspended,
		},
		{
			name:    "disabled connection is refused",
			f:       authkit.Facts{Org: acme(), Connection: authkit.Connection{ID: conn, OrgID: org, Disabled: true}},
			wantErr: authkit.ErrConnectionDisabled,
		},
		{
			name:    "missing subject is refused",
			a:       func(a *authkit.Assertion) { a.Subject = "" },
			f:       authkit.Facts{Org: acme(), Connection: jit(okta())},
			wantErr: authkit.ErrNoSubject,
		},
		{
			name: "groups sync when enabled",
			a:    func(a *authkit.Assertion) { a.Groups = []string{"eng", "admins", "eng"} },
			f: authkit.Facts{
				Org: acme(), Connection: authkit.Connection{ID: conn, OrgID: org, SyncGroups: true},
				Identity: linked(), User: ann(), Membership: member(),
			},
			want: authkit.Plan{
				OrgID: org, Action: authkit.ActionSignIn, User: *ann(),
				SyncGroups: true, Groups: []string{"admins", "eng"},
			},
		},
		{
			name: "groups do not sync when SCIM owns them",
			a:    func(a *authkit.Assertion) { a.Groups = []string{"eng"} },
			f: authkit.Facts{
				Org:        authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{SCIM: true}},
				Connection: authkit.Connection{ID: conn, OrgID: org, SyncGroups: true},
				Identity:   linked(), User: ann(), Membership: member(),
			},
			want: authkit.Plan{OrgID: org, Action: authkit.ActionSignIn, User: *ann()},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := assertion()
			if tt.a != nil {
				tt.a(&a)
			}
			got, err := authkit.Resolve(a, tt.f)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Resolve() error = %v, want %v", err, tt.wantErr)
			}
			if err == nil {
				// Every plan records the facts it was resolved under; see
				// TestPlanStale.
				tt.want.Org, tt.want.Connection = tt.f.Org, tt.f.Connection
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Resolve() =\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

func TestResolveInvalidFacts(t *testing.T) {
	other := func(id authkit.UserID) *authkit.User { return &authkit.User{ID: id, Email: "x@acme.com"} }
	tests := []struct {
		name string
		a    func(*authkit.Assertion)
		f    authkit.Facts
	}{
		{
			name: "assertion for another connection",
			a:    func(a *authkit.Assertion) { a.ConnectionID = "conn_other" },
			f:    authkit.Facts{Org: acme(), Connection: okta()},
		},
		{
			name: "connection of another org",
			f:    authkit.Facts{Org: acme(), Connection: authkit.Connection{ID: conn, OrgID: "org_other"}},
		},
		{
			name: "identity without user",
			f:    authkit.Facts{Org: acme(), Connection: okta(), Identity: linked()},
		},
		{
			name: "identity of another user",
			f:    authkit.Facts{Org: acme(), Connection: okta(), Identity: linked(), User: other("usr_2")},
		},
		{
			name: "identity of another subject",
			f: authkit.Facts{
				Org: acme(), Connection: okta(), User: ann(),
				Identity: &authkit.Identity{UserID: uid, ConnectionID: conn, Subject: "someone-else"},
			},
		},
		{
			name: "membership without user",
			f:    authkit.Facts{Org: acme(), Connection: okta(), Membership: member()},
		},
		{
			name: "membership in another org",
			f: authkit.Facts{
				Org: acme(), Connection: okta(), Identity: linked(), User: ann(),
				Membership: &authkit.Membership{UserID: uid, OrgID: "org_other"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := assertion()
			if tt.a != nil {
				tt.a(&a)
			}
			_, err := authkit.Resolve(a, tt.f)
			if !errors.Is(err, authkit.ErrInvalidFacts) {
				t.Fatalf("Resolve() error = %v, want %v", err, authkit.ErrInvalidFacts)
			}
		})
	}
}

func TestActionString(t *testing.T) {
	for a, want := range map[authkit.Action]string{
		authkit.ActionSignIn: "sign-in",
		authkit.ActionLink:   "link",
		authkit.ActionCreate: "create",
		0:                    "unknown",
	} {
		if got := a.String(); got != want {
			t.Errorf("Action(%d).String() = %q, want %q", int(a), got, want)
		}
	}
}

func TestPlanStale(t *testing.T) {
	f := authkit.Facts{Org: acme(), Connection: jit(okta())}
	p, err := authkit.Resolve(assertion(), f)
	if err != nil {
		t.Fatal(err)
	}
	if p.Stale(acme(), jit(okta())) {
		t.Error("plan is stale under the facts it was resolved from")
	}
	if p.Stale(authkit.Org{ID: org, Domains: []string{"ACME.com", "acme.com"}}, jit(okta())) {
		t.Error("plan is stale under the same domains in another case")
	}
	changed := map[string]func(o *authkit.Org, c *authkit.Connection){
		"JIT disabled":        func(_ *authkit.Org, c *authkit.Connection) { c.JIT.Enabled = false },
		"default role":        func(_ *authkit.Org, c *authkit.Connection) { c.JIT.DefaultRole = "admin" },
		"connection disabled": func(_ *authkit.Org, c *authkit.Connection) { c.Disabled = true },
		"group sync":          func(_ *authkit.Org, c *authkit.Connection) { c.SyncGroups = true },
		"domain removed":      func(o *authkit.Org, _ *authkit.Connection) { o.Domains = nil },
		"domain added":        func(o *authkit.Org, _ *authkit.Connection) { o.Domains = append(o.Domains, "acme.io") },
		"SCIM policy":         func(o *authkit.Org, _ *authkit.Connection) { o.Policy.SCIM = true },
		"SSO policy":          func(o *authkit.Org, _ *authkit.Connection) { o.Policy.RequireSSO = true },
	}
	for name, change := range changed {
		o, c := acme(), jit(okta())
		change(&o, &c)
		if !p.Stale(o, c) {
			t.Errorf("%s: plan not stale", name)
		}
	}
}
