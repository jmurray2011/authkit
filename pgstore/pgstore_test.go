package pgstore_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/pgstore"
	"github.com/jmurray2011/authkit/signin"
	"github.com/jmurray2011/authkit/storetest"
)

// envDSN names the variable holding the test database's connection
// string. The tests refuse to run without it rather than skip: a store
// that was never run against PostgreSQL has not been tested.
const envDSN = "AUTHKIT_TEST_POSTGRES"

var pool *pgxpool.Pool

var _ storetest.Store = (*pgstore.Store)(nil)

func TestMain(m *testing.M) {
	dsn := os.Getenv(envDSN)
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "pgstore tests need a PostgreSQL 15+ database: set %s, for example\n"+
			"  %s=postgres://authkit:authkit@127.0.0.1:5432/authkit_test\n", envDSN, envDSN)
		os.Exit(1)
	}
	ctx := context.Background()
	var err error
	pool, err = pgxpool.New(ctx, dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS authkit CASCADE`); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := pgstore.Migrate(ctx, pool); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	pool.Close()
	os.Exit(code)
}

// empty returns a store over freshly emptied tables.
func empty(t *testing.T) *pgstore.Store {
	t.Helper()
	if _, err := pool.Exec(t.Context(), `
		TRUNCATE authkit.orgs, authkit.users, authkit.pending_state, authkit.scim_tokens CASCADE`); err != nil {
		t.Fatal(err)
	}
	return pgstore.New(pool)
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Store { return empty(t) })
}

func TestMigrateIsIdempotent(t *testing.T) {
	for range 2 {
		if err := pgstore.Migrate(t.Context(), pool); err != nil {
			t.Fatal(err)
		}
	}
	files, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM authkit.schema_migrations`).Scan(&n); err != nil || n != len(files) {
		t.Fatalf("schema_migrations rows = %d, %v; want %d", n, err, len(files))
	}
}

func TestDomainBelongsToOneOrg(t *testing.T) {
	st := empty(t)
	ctx := t.Context()
	if err := st.PutOrg(ctx, authkit.Org{ID: "org_a", Domains: []string{"acme.com"}}); err != nil {
		t.Fatal(err)
	}
	err := st.PutOrg(ctx, authkit.Org{ID: "org_b", Domains: []string{"ACME.com"}})
	if !errors.Is(err, pgstore.ErrDomainTaken) {
		t.Fatalf("second org claiming the domain: %v, want %v", err, pgstore.ErrDomainTaken)
	}
	// The org that owns it can re-save it.
	if err := st.PutOrg(ctx, authkit.Org{ID: "org_a", Domains: []string{"acme.com", "acme.io"}}); err != nil {
		t.Fatal(err)
	}
}

func TestEmailTaken(t *testing.T) {
	st := empty(t)
	ctx := t.Context()
	if err := st.PutUser(ctx, authkit.User{ID: "usr_1", Email: "ann@acme.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutUser(ctx, authkit.User{ID: "usr_2", Email: "Ann@acme.com"}); !errors.Is(err, pgstore.ErrEmailTaken) {
		t.Fatalf("second user with the email: %v, want %v", err, pgstore.ErrEmailTaken)
	}
}

// TestSCIMTokenImpliesPolicy checks that an org holding a SCIM token is
// treated as SCIM-owned whatever its stored policy says, and is not once
// the token is gone.
func TestSCIMTokenImpliesPolicy(t *testing.T) {
	st := empty(t)
	ctx := t.Context()
	if err := st.PutOrg(ctx, authkit.Org{ID: "org_a", Domains: []string{"acme.com"}}); err != nil {
		t.Fatal(err)
	}
	scimPolicy := func() bool {
		t.Helper()
		o, _, err := st.DomainOrg(ctx, "acme.com")
		if err != nil {
			t.Fatal(err)
		}
		return o.Policy.SCIM
	}
	if scimPolicy() {
		t.Fatal("Policy.SCIM = true before any SCIM token")
	}
	if err := st.PutSCIMToken(ctx, "org_a", "tok"); err != nil {
		t.Fatal(err)
	}
	if !scimPolicy() {
		t.Error("Policy.SCIM = false with a SCIM token")
	}
	if err := st.DeleteSCIMToken(ctx, "tok"); err != nil {
		t.Fatal(err)
	}
	if scimPolicy() {
		t.Error("Policy.SCIM = true after the SCIM token was deleted")
	}
}

// TestUpdateCredentialCountMustRise checks that the store, not only the
// caller, refuses a sign count that did not rise, so concurrent sign-ins
// from a cloned authenticator cannot both pass.
func TestUpdateCredentialCountMustRise(t *testing.T) {
	st := empty(t)
	ctx := t.Context()
	if err := st.PutUser(ctx, authkit.User{ID: "usr_1", Email: "ann@acme.com"}); err != nil {
		t.Fatal(err)
	}
	c := passkey.Credential{ID: []byte("cred"), UserID: "usr_1", PublicKey: []byte{1}, SignCount: 9}
	if err := st.AddCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint32{9, 8} {
		c.SignCount = n
		if err := st.UpdateCredential(ctx, c); !errors.Is(err, passkey.ErrCloned) {
			t.Errorf("update to count %d after 9: %v, want %v", n, err, passkey.ErrCloned)
		}
	}
	c.SignCount = 10
	if err := st.UpdateCredential(ctx, c); err != nil {
		t.Errorf("update to count 10: %v", err)
	}
	zero := passkey.Credential{ID: []byte("zero"), UserID: "usr_1", PublicKey: []byte{1}}
	if err := st.AddCredential(ctx, zero); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredential(ctx, zero); err != nil {
		t.Errorf("update of a non-counting credential: %v", err)
	}
}

// TestLegacySyncedGroups covers groups synced before groups had a
// connection: sign-in removes the memberships it once added to them,
// so roles bound to them stop applying.
func TestLegacySyncedGroups(t *testing.T) {
	st := empty(t)
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.PutOrg(ctx, authkit.Org{ID: "org_a", Domains: []string{"acme.com"}}))
	must(st.PutConnection(ctx, authkit.Connection{ID: "conn_a", OrgID: "org_a", JIT: authkit.JIT{Enabled: true}, SyncGroups: true}))
	must(st.PutUser(ctx, authkit.User{ID: "usr_1", Email: "ann@acme.com"}))
	must(st.PutMembership(ctx, authkit.Membership{UserID: "usr_1", OrgID: "org_a", Source: authkit.SourceInvite}))
	_, err := pool.Exec(ctx, `
		INSERT INTO authkit.groups (id, org_id, name, name_key, source, created, modified) VALUES ('grp_legacy', 'org_a', 'admins', 'admins', 'idp', now(), now());
		INSERT INTO authkit.group_members (group_id, user_id, source) VALUES ('grp_legacy', 'usr_1', 'idp')`)
	must(err)

	svc := &signin.Service{Store: st, Sessions: st}
	_, _, err = svc.Complete(ctx, authkit.Assertion{ConnectionID: "conn_a", Subject: "s1", Email: "ann@acme.com", EmailVerified: true, Groups: []string{"admins"}})
	must(err)
	p, err := st.Principal(ctx, "org_a", "usr_1")
	must(err)
	if len(p.Groups) != 1 || p.Groups[0] == "grp_legacy" {
		t.Errorf("groups = %v, want only conn_a's own admins group", p.Groups)
	}
}
