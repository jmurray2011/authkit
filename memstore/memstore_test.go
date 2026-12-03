package memstore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/signin"
)

const (
	org  authkit.OrgID        = "org_acme"
	conn authkit.ConnectionID = "conn_okta"
	uid  authkit.UserID       = "usr_1"
)

func bindings(t *testing.T, st *memstore.Store) []authkit.RoleBinding {
	t.Helper()
	b, err := st.Bindings(t.Context(), org)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seeded(t *testing.T) *memstore.Store {
	t.Helper()
	st := &memstore.Store{}
	st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}})
	st.PutConnection(authkit.Connection{ID: conn, OrgID: org})
	if err := st.PutUser(authkit.User{ID: uid, Email: "ann@acme.com"}); err != nil {
		t.Fatal(err)
	}
	st.PutMembership(authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceInvite})
	return st
}

// underFacts returns p as Resolve would have built it from st's current
// org and connection, for tests that construct plans by hand.
func underFacts(t *testing.T, st *memstore.Store, p authkit.Plan) authkit.Plan {
	t.Helper()
	f, err := st.Facts(t.Context(), authkit.Assertion{ConnectionID: conn, Subject: "underFacts"})
	if err != nil {
		t.Fatal(err)
	}
	p.Org, p.Connection = f.Org, f.Connection
	return p
}

func TestApplyConflicts(t *testing.T) {
	ann := authkit.User{ID: uid, Email: "ann@acme.com"}
	link := authkit.Identity{UserID: uid, ConnectionID: conn, Subject: "sub1"}
	tests := []struct {
		name   string
		before func(*memstore.Store)
		plan   authkit.Plan
	}{
		{
			name: "create with taken email",
			plan: authkit.Plan{
				Action: authkit.ActionCreate, OrgID: org,
				User:       authkit.User{Email: "ANN@acme.com"},
				Identity:   authkit.Identity{ConnectionID: conn, Subject: "sub2"},
				Membership: &authkit.Membership{OrgID: org, Source: authkit.SourceJIT},
			},
		},
		{
			name: "link already linked subject",
			before: func(st *memstore.Store) {
				_, err := st.Apply(t.Context(), underFacts(t, st, authkit.Plan{Action: authkit.ActionLink, OrgID: org, User: ann, Identity: link}))
				if err != nil {
					t.Fatal(err)
				}
			},
			plan: authkit.Plan{Action: authkit.ActionLink, OrgID: org, User: ann, Identity: link},
		},
		{
			name: "sign in suspended user",
			before: func(st *memstore.Store) {
				_ = st.PutUser(authkit.User{ID: uid, Email: "ann@acme.com", Suspended: true})
			},
			plan: authkit.Plan{Action: authkit.ActionSignIn, OrgID: org, User: ann},
		},
		{
			name: "sign in after membership suspended",
			before: func(st *memstore.Store) {
				st.PutMembership(authkit.Membership{UserID: uid, OrgID: org, Suspended: true})
			},
			plan: authkit.Plan{Action: authkit.ActionSignIn, OrgID: org, User: ann},
		},
		{
			name: "create membership that exists",
			plan: authkit.Plan{
				Action: authkit.ActionSignIn, OrgID: org, User: ann,
				Membership: &authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceJIT},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := seeded(t)
			plan := underFacts(t, st, tt.plan)
			if tt.before != nil {
				tt.before(st)
			}
			before := st.NumUsers()
			if _, err := st.Apply(t.Context(), plan); !errors.Is(err, signin.ErrConflict) {
				t.Fatalf("Apply error = %v, want %v", err, signin.ErrConflict)
			}
			if st.NumUsers() != before || len(bindings(t, st)) != 0 {
				t.Error("conflicting Apply changed the store")
			}
		})
	}
}

func TestPutUserEmailTaken(t *testing.T) {
	st := seeded(t)
	if err := st.PutUser(authkit.User{ID: "usr_2", Email: "Ann@acme.com"}); err == nil {
		t.Fatal("PutUser accepted a taken email")
	}
}

func TestGroupSyncReplacesProviderGroups(t *testing.T) {
	st := seeded(t)
	ann := authkit.User{ID: uid, Email: "ann@acme.com"}
	syncTo := func(groups ...string) {
		t.Helper()
		_, err := st.Apply(t.Context(), underFacts(t, st, authkit.Plan{
			Action: authkit.ActionSignIn, OrgID: org, User: ann,
			SyncGroups: true, Groups: groups,
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	syncTo("eng", "ops")
	syncTo("eng")
	if got := st.GroupNames(uid, org); len(got) != 1 || got[0] != "eng" {
		t.Errorf("groups = %v, want [eng]", got)
	}
	syncTo()
	if got := st.GroupNames(uid, org); len(got) != 0 {
		t.Errorf("groups = %v, want none", got)
	}
}

func TestFactsCanceledContext(t *testing.T) {
	st := seeded(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := st.Facts(ctx, authkit.Assertion{ConnectionID: conn}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Facts error = %v, want %v", err, context.Canceled)
	}
}
