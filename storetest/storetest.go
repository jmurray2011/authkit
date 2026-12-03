// Package storetest checks that a storage implementation keeps every
// contract that authkit's packages rely on. A store that passes can back
// signin, httpauth, scim and passkey.
//
// Call [Run] from a test in the store's package:
//
//	func TestConformance(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) storetest.Store { return newEmptyStore(t) })
//	}
package storetest

import (
	"context"
	"testing"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/scim"
	"github.com/jmurray2011/authkit/signin"
)

// Seeder creates the records an application's admin code manages: orgs and
// their verified domains, connections, users, memberships, SCIM tokens and
// role bindings. Put methods create or replace.
type Seeder interface {
	PutOrg(ctx context.Context, o authkit.Org) error
	PutConnection(ctx context.Context, c authkit.Connection) error
	PutUser(ctx context.Context, u authkit.User) error
	PutMembership(ctx context.Context, m authkit.Membership) error
	PutSCIMToken(ctx context.Context, org authkit.OrgID, token string) error
	PutBinding(ctx context.Context, b authkit.RoleBinding) error
}

// Store is everything a complete storage implementation provides. It is
// the sum of the small interfaces each package consumes, and exists only
// so one suite can check them together.
type Store interface {
	Seeder
	signin.Store
	signin.Sessions
	signin.Members
	httpauth.Sessions
	httpauth.StateStore
	httpauth.Discovery
	httpauth.Authorizer
	scim.Directory
	scim.UserWriter
	scim.GroupWriter
	scim.Tokens
	scim.Revoker
	passkey.Credentials
	passkey.CredentialWriter
}

// Run checks the store returned by newStore, which must be empty. Each
// subtest calls newStore once.
func Run(t *testing.T, newStore func(t *testing.T) Store) {
	t.Run("SignIn", func(t *testing.T) { testSignIn(t, newStore) })
	t.Run("ApplyRechecksDecision", func(t *testing.T) { testApplyRechecksDecision(t, newStore) })
	t.Run("Sessions", func(t *testing.T) { testSessions(t, newStore) })
	t.Run("Members", func(t *testing.T) { testMembers(t, newStore) })
	t.Run("SCIMUsers", func(t *testing.T) { testSCIMUsers(t, newStore) })
	t.Run("SCIMGroups", func(t *testing.T) { testSCIMGroups(t, newStore) })
	t.Run("SCIMDirectory", func(t *testing.T) { testSCIMDirectory(t, newStore) })
	t.Run("SyncedGroupsAreNotSCIMs", func(t *testing.T) { testSyncedGroups(t, newStore) })
	t.Run("SyncedGroupsPerConnection", func(t *testing.T) { testSyncedGroupsPerConnection(t, newStore) })
	t.Run("SCIMTokenImpliesPolicy", func(t *testing.T) { testSCIMTokenImpliesPolicy(t, newStore) })
	t.Run("Passkeys", func(t *testing.T) { testPasskeys(t, newStore) })
	t.Run("State", func(t *testing.T) { testState(t, newStore) })
	t.Run("Authorization", func(t *testing.T) { testAuthorization(t, newStore) })
	t.Run("Discovery", func(t *testing.T) { testDiscovery(t, newStore) })
}

// Fixture identifiers.
const (
	acme  authkit.OrgID        = "org_acme"
	beta  authkit.OrgID        = "org_beta"
	okta  authkit.ConnectionID = "conn_okta"
	betaC authkit.ConnectionID = "conn_beta"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// seed creates two orgs, each with a JIT connection, and returns the store.
func seed(t *testing.T, newStore func(t *testing.T) Store) Store {
	t.Helper()
	st := newStore(t)
	ctx := t.Context()
	must(t, st.PutOrg(ctx, authkit.Org{ID: acme, Domains: []string{"acme.com"}}))
	must(t, st.PutOrg(ctx, authkit.Org{ID: beta, Domains: []string{"beta.example"}}))
	must(t, st.PutConnection(ctx, authkit.Connection{ID: okta, OrgID: acme, JIT: authkit.JIT{Enabled: true, DefaultRole: "member"}, SyncGroups: true}))
	must(t, st.PutConnection(ctx, authkit.Connection{ID: betaC, OrgID: beta, JIT: authkit.JIT{Enabled: true}}))
	return st
}

func addUser(t *testing.T, st Store, id authkit.UserID, email string, orgs ...authkit.OrgID) {
	t.Helper()
	must(t, st.PutUser(t.Context(), authkit.User{ID: id, Email: email}))
	for _, o := range orgs {
		must(t, st.PutMembership(t.Context(), authkit.Membership{UserID: id, OrgID: o, Source: authkit.SourceInvite}))
	}
}
