package storetest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/signin"
)

// underFacts returns p as Resolve would have built it from st's current
// org and connection, for tests that construct plans by hand.
func underFacts(t *testing.T, st Store, p authkit.Plan) authkit.Plan {
	t.Helper()
	f, err := st.Facts(t.Context(), assertion("underFacts", ""))
	must(t, err)
	p.Org, p.Connection = f.Org, f.Connection
	return p
}

func assertion(subject, email string, groups ...string) authkit.Assertion {
	return authkit.Assertion{ConnectionID: okta, Subject: subject, Email: email, EmailVerified: true, Groups: groups}
}

func testSignIn(t *testing.T, newStore func(t *testing.T) Store) {
	t.Run("unknown connection", func(t *testing.T) {
		st := seed(t, newStore)
		_, err := st.Facts(t.Context(), authkit.Assertion{ConnectionID: "conn_nope", Subject: "x"})
		if !errors.Is(err, signin.ErrUnknownConnection) {
			t.Fatalf("Facts = %v, want %v", err, signin.ErrUnknownConnection)
		}
	})

	t.Run("facts by email fold ASCII case only", func(t *testing.T) {
		st := seed(t, newStore)
		addUser(t, st, "usr_ann", "ann@acme.com", acme)
		f, err := st.Facts(t.Context(), assertion("s1", "ANN@Acme.COM"))
		must(t, err)
		if f.User == nil || f.User.ID != "usr_ann" || f.Identity != nil || f.Membership == nil {
			t.Fatalf("Facts = %+v", f)
		}
		if f.Org.ID != acme || !slices.Equal(f.Org.Domains, []string{"acme.com"}) || f.Connection.JIT.DefaultRole != "member" {
			t.Errorf("Facts org/connection = %+v / %+v", f.Org, f.Connection)
		}
		f, err = st.Facts(t.Context(), assertion("s1", "ann@Kcme.com"))
		must(t, err)
		if f.User != nil {
			t.Errorf("Kelvin sign matched user %+v", f.User)
		}
	})

	t.Run("create then sign in", func(t *testing.T) {
		st := seed(t, newStore)
		svc := &signin.Service{Store: st, Sessions: st}
		first, _, err := svc.Complete(t.Context(), assertion("s1", "ann@acme.com", "eng"))
		must(t, err)
		f, err := st.Facts(t.Context(), assertion("s1", "whatever@acme.com"))
		must(t, err)
		if f.Identity == nil || f.User == nil || f.User.ID != first.UserID || f.Membership == nil || f.Membership.Source != authkit.SourceJIT {
			t.Fatalf("Facts after create = %+v", f)
		}
		bs, err := st.Bindings(t.Context(), acme)
		must(t, err)
		if want := []authkit.RoleBinding{{OrgID: acme, RoleID: "member", UserID: first.UserID}}; !slices.Equal(bs, want) {
			t.Errorf("bindings = %v, want %v", bs, want)
		}
		second, _, err := svc.Complete(t.Context(), assertion("s1", "ann@acme.com"))
		must(t, err)
		if second.UserID != first.UserID {
			t.Errorf("second sign-in user %q, want %q", second.UserID, first.UserID)
		}
		if bs, _ := st.Bindings(t.Context(), acme); len(bs) != 1 {
			t.Errorf("second sign-in added bindings: %v", bs)
		}
	})

	t.Run("conflicts change nothing", func(t *testing.T) {
		ann := authkit.User{ID: "usr_ann", Email: "ann@acme.com"}
		tests := []struct {
			name   string
			before func(t *testing.T, st Store)
			plan   authkit.Plan
		}{
			{"create with taken email", nil, authkit.Plan{
				Action: authkit.ActionCreate, OrgID: acme,
				User:       authkit.User{Email: "ANN@acme.com"},
				Identity:   authkit.Identity{ConnectionID: okta, Subject: "s9"},
				Membership: &authkit.Membership{OrgID: acme, Source: authkit.SourceJIT}, Role: "member",
			}},
			{"create with linked subject", func(t *testing.T, st Store) {
				_, err := st.Apply(t.Context(), underFacts(t, st, authkit.Plan{
					Action: authkit.ActionLink, OrgID: acme, User: ann,
					Identity: authkit.Identity{UserID: "usr_ann", ConnectionID: okta, Subject: "s1"},
				}))
				must(t, err)
			}, authkit.Plan{
				Action: authkit.ActionCreate, OrgID: acme,
				User:       authkit.User{Email: "zed@acme.com"},
				Identity:   authkit.Identity{ConnectionID: okta, Subject: "s1"},
				Membership: &authkit.Membership{OrgID: acme, Source: authkit.SourceJIT}, Role: "member",
			}},
			{"sign in a user suspended meanwhile", func(t *testing.T, st Store) {
				must(t, st.PutUser(t.Context(), authkit.User{ID: "usr_ann", Email: "ann@acme.com", Suspended: true}))
			}, authkit.Plan{Action: authkit.ActionSignIn, OrgID: acme, User: ann}},
			{"sign in after membership suspended", func(t *testing.T, st Store) {
				must(t, st.PutMembership(t.Context(), authkit.Membership{UserID: "usr_ann", OrgID: acme, Suspended: true}))
			}, authkit.Plan{Action: authkit.ActionSignIn, OrgID: acme, User: ann}},
			{"create a membership that exists", nil, authkit.Plan{
				Action: authkit.ActionSignIn, OrgID: acme, User: ann,
				Membership: &authkit.Membership{UserID: "usr_ann", OrgID: acme, Source: authkit.SourceJIT}, Role: "member",
			}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				st := seed(t, newStore)
				addUser(t, st, "usr_ann", "ann@acme.com", acme)
				plan := underFacts(t, st, tt.plan)
				if tt.before != nil {
					tt.before(t, st)
				}
				if _, err := st.Apply(t.Context(), plan); !errors.Is(err, signin.ErrConflict) {
					t.Fatalf("Apply = %v, want %v", err, signin.ErrConflict)
				}
				// Nothing of the plan was applied.
				if bs, _ := st.Bindings(t.Context(), acme); len(bs) != 0 {
					t.Errorf("conflicting Apply left bindings %v", bs)
				}
				if f, err := st.Facts(t.Context(), assertion("s9", "zed@acme.com")); err != nil || f.User != nil || f.Identity != nil {
					t.Errorf("conflicting Apply left a user or identity: %+v, %v", f, err)
				}
			})
		}
	})

	t.Run("group sync", func(t *testing.T) {
		st := seed(t, newStore)
		svc := &signin.Service{Store: st, Sessions: st}
		s, _, err := svc.Complete(t.Context(), assertion("s1", "ann@acme.com", "eng", "ops"))
		must(t, err)
		_, _, err = svc.Complete(t.Context(), assertion("s1", "ann@acme.com", "eng"))
		must(t, err)
		p, err := st.Principal(t.Context(), acme, s.UserID)
		must(t, err)
		if len(p.Groups) != 1 {
			t.Fatalf("groups after sync = %v, want one", p.Groups)
		}
	})

	t.Run("concurrent first sign-in", func(t *testing.T) {
		st := seed(t, newStore)
		svc := &signin.Service{Store: st, Sessions: st}
		const n = 12
		users := make([]authkit.UserID, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				s, _, err := svc.Complete(t.Context(), assertion("race", "race@acme.com", "eng"))
				users[i], errs[i] = s.UserID, err
			})
		}
		wg.Wait()
		for i := range n {
			if errs[i] != nil || users[i] != users[0] {
				t.Fatalf("sign-in %d = %q, %v; sign-in 0 = %q", i, users[i], errs[i], users[0])
			}
		}
		if bs, _ := st.Bindings(t.Context(), acme); len(bs) != 1 {
			t.Errorf("bindings after race = %v", bs)
		}
	})
}

// testApplyRechecksDecision checks that Apply refuses a plan whose org or
// connection changed after the facts it was resolved from were loaded, so
// that a configuration change cannot lose a race with a sign-in.
func testApplyRechecksDecision(t *testing.T, newStore func(t *testing.T) Store) {
	tests := []struct {
		name   string
		change func(ctx context.Context, st Store) error
	}{
		{"JIT disabled", func(ctx context.Context, st Store) error {
			return st.PutConnection(ctx, authkit.Connection{ID: okta, OrgID: acme, SyncGroups: true})
		}},
		{"default role changed", func(ctx context.Context, st Store) error {
			return st.PutConnection(ctx, authkit.Connection{ID: okta, OrgID: acme, JIT: authkit.JIT{Enabled: true, DefaultRole: "admin"}, SyncGroups: true})
		}},
		{"connection disabled", func(ctx context.Context, st Store) error {
			return st.PutConnection(ctx, authkit.Connection{ID: okta, OrgID: acme, Disabled: true, JIT: authkit.JIT{Enabled: true, DefaultRole: "member"}, SyncGroups: true})
		}},
		{"domain removed", func(ctx context.Context, st Store) error {
			return st.PutOrg(ctx, authkit.Org{ID: acme, Domains: []string{"acme.example"}})
		}},
		{"org taken over by SCIM", func(ctx context.Context, st Store) error {
			return st.PutSCIMToken(ctx, acme, "tok")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := seed(t, newStore)
			ctx := t.Context()
			a := assertion("s1", "ann@acme.com", "admins")
			f, err := st.Facts(ctx, a)
			must(t, err)
			p, err := authkit.Resolve(a, f)
			must(t, err)
			must(t, tt.change(ctx, st))
			if _, err := st.Apply(ctx, p); !errors.Is(err, signin.ErrConflict) {
				t.Errorf("Apply after the change = %v, want %v", err, signin.ErrConflict)
			}
		})
	}
}

func testSessions(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	addUser(t, st, "usr_ann", "ann@acme.com", acme, beta)
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(token string, org authkit.OrgID) signin.Session {
		return signin.Session{
			TokenHash: signin.HashToken(token), UserID: "usr_ann", OrgID: org,
			Method: authkit.MethodSSO, ConnectionID: okta, Created: now, LastSeen: now.Add(time.Minute),
			Expires: now.Add(time.Hour),
		}
	}
	a, b, c := mk("a", acme), mk("b", acme), mk("c", beta)
	c.Method, c.ConnectionID = authkit.MethodPasskey, ""
	for _, s := range []signin.Session{a, b, c} {
		must(t, st.Save(ctx, s))
	}
	if err := st.Save(ctx, a); err == nil {
		t.Error("Save accepted a duplicate token")
	}
	got, err := st.Session(ctx, a.TokenHash)
	must(t, err)
	if got.UserID != a.UserID || got.OrgID != a.OrgID || got.Method != a.Method || got.ConnectionID != a.ConnectionID ||
		!got.Created.Equal(a.Created) || !got.LastSeen.Equal(a.LastSeen) || !got.Expires.Equal(a.Expires) ||
		!bytes.Equal(got.TokenHash[:], a.TokenHash[:]) {
		t.Errorf("Session = %+v, want %+v", got, a)
	}
	later := now.Add(10 * time.Minute)
	must(t, st.TouchSession(ctx, a.TokenHash, later))
	if got, err := st.Session(ctx, a.TokenHash); err != nil || !got.LastSeen.Equal(later) || !got.Created.Equal(a.Created) {
		t.Errorf("touched session = %+v, %v; want last seen %v", got, err, later)
	}
	if got, err := st.Session(ctx, b.TokenHash); err != nil || !got.LastSeen.Equal(b.LastSeen) {
		t.Errorf("touching one session moved another: %+v, %v", got, err)
	}
	must(t, st.TouchSession(ctx, signin.HashToken("nope"), later)) // touching an unknown session is fine
	if got, err := st.Session(ctx, c.TokenHash); err != nil || got.Method != authkit.MethodPasskey || got.ConnectionID != "" {
		t.Errorf("passkey session = %+v, %v", got, err)
	}
	if _, err := st.Session(ctx, signin.HashToken("nope")); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("unknown session: %v, want %v", err, httpauth.ErrNoSession)
	}

	must(t, st.RevokeSessions(ctx, acme, "usr_ann"))
	for _, s := range []signin.Session{a, b} {
		if _, err := st.Session(ctx, s.TokenHash); !errors.Is(err, httpauth.ErrNoSession) {
			t.Errorf("session in revoked org survives: %v", err)
		}
	}
	if _, err := st.Session(ctx, c.TokenHash); err != nil {
		t.Errorf("revoking one org ended another's session: %v", err)
	}
	must(t, st.DeleteSession(ctx, c.TokenHash))
	must(t, st.DeleteSession(ctx, c.TokenHash)) // deleting twice is fine
	if _, err := st.Session(ctx, c.TokenHash); !errors.Is(err, httpauth.ErrNoSession) {
		t.Errorf("deleted session survives: %v", err)
	}
}

func testMembers(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	addUser(t, st, "usr_ann", "ann@acme.com", acme)
	m, err := st.Member(ctx, acme, "usr_ann")
	must(t, err)
	if m.Org.ID != acme || m.User.Email != "ann@acme.com" || m.Membership == nil || m.Membership.Source != authkit.SourceInvite {
		t.Errorf("Member = %+v", m)
	}
	m, err = st.Member(ctx, beta, "usr_ann")
	must(t, err)
	if m.Membership != nil {
		t.Errorf("Member in an org without membership = %+v", m.Membership)
	}
	for _, c := range []struct {
		org  authkit.OrgID
		user authkit.UserID
	}{{acme, "usr_nobody"}, {"org_nobody", "usr_ann"}} {
		if _, err := st.Member(ctx, c.org, c.user); !errors.Is(err, signin.ErrUnknownUser) {
			t.Errorf("Member(%s, %s) = %v, want %v", c.org, c.user, err, signin.ErrUnknownUser)
		}
	}
}

func testState(t *testing.T, newStore func(t *testing.T) Store) {
	st := newStore(t)
	ctx := t.Context()
	must(t, st.PutState(ctx, "k1", []byte("v1"), time.Now().Add(time.Minute)))
	// State reads without consuming.
	for range 2 {
		if got, err := st.State(ctx, "k1"); err != nil || string(got) != "v1" {
			t.Fatalf("State = %q, %v", got, err)
		}
	}
	got, err := st.TakeState(ctx, "k1")
	if err != nil || string(got) != "v1" {
		t.Fatalf("TakeState = %q, %v", got, err)
	}
	if _, err := st.TakeState(ctx, "k1"); !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("second TakeState = %v, want %v", err, httpauth.ErrNoState)
	}
	if _, err := st.State(ctx, "k1"); !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("State after TakeState = %v, want %v", err, httpauth.ErrNoState)
	}
	must(t, st.PutState(ctx, "k2", []byte("v2"), time.Now().Add(-time.Second)))
	if _, err := st.State(ctx, "k2"); !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("expired State = %v, want %v", err, httpauth.ErrNoState)
	}
	if _, err := st.TakeState(ctx, "k2"); !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("expired TakeState = %v, want %v", err, httpauth.ErrNoState)
	}
	if _, err := st.TakeState(ctx, "nope"); !errors.Is(err, httpauth.ErrNoState) {
		t.Errorf("unknown TakeState = %v, want %v", err, httpauth.ErrNoState)
	}

	// Concurrent takers: exactly one wins.
	must(t, st.PutState(ctx, "k3", []byte("v3"), time.Now().Add(time.Minute)))
	var wg sync.WaitGroup
	wins := make(chan struct{}, 8)
	for range 8 {
		wg.Go(func() {
			if _, err := st.TakeState(ctx, "k3"); err == nil {
				wins <- struct{}{}
			}
		})
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Errorf("%d concurrent takers succeeded, want 1", len(wins))
	}
}

func testAuthorization(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	addUser(t, st, "usr_ann", "ann@acme.com", acme)
	must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: acme, RoleID: "admin", UserID: "usr_ann"}))
	must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: acme, RoleID: "admin", UserID: "usr_ann"})) // idempotent
	must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: beta, RoleID: "admin", UserID: "usr_ann"}))
	bs, err := st.Bindings(ctx, acme)
	must(t, err)
	if want := []authkit.RoleBinding{{OrgID: acme, RoleID: "admin", UserID: "usr_ann"}}; !slices.Equal(bs, want) {
		t.Errorf("Bindings = %v, want %v", bs, want)
	}
	p, err := st.Principal(ctx, acme, "usr_ann")
	must(t, err)
	if p.OrgID != acme || p.UserID != "usr_ann" || len(p.Groups) != 0 {
		t.Errorf("Principal = %+v", p)
	}
}

func testDiscovery(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	must(t, st.PutConnection(ctx, authkit.Connection{ID: "conn_entra", OrgID: acme, Disabled: true}))
	o, conns, err := st.DomainOrg(ctx, "ACME.com")
	must(t, err)
	if o.ID != acme || !slices.Equal(o.Domains, []string{"acme.com"}) {
		t.Errorf("DomainOrg org = %+v", o)
	}
	ids := make([]authkit.ConnectionID, len(conns))
	for i, c := range conns {
		ids[i] = c.ID
	}
	slices.Sort(ids)
	if want := []authkit.ConnectionID{"conn_entra", okta}; !slices.Equal(ids, want) {
		t.Errorf("DomainOrg connections = %v, want %v (disabled ones included)", ids, want)
	}
	for _, c := range conns {
		if c.ID == "conn_entra" && !c.Disabled {
			t.Error("disabled connection reported enabled")
		}
	}
	for _, d := range []string{"other.example", "eu.acme.com", "\u212acme.com"} {
		if _, _, err := st.DomainOrg(ctx, d); !errors.Is(err, httpauth.ErrUnknownDomain) {
			t.Errorf("DomainOrg(%q) = %v, want %v", d, err, httpauth.ErrUnknownDomain)
		}
	}
}
