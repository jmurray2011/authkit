package signin_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/signin"
)

const (
	org  authkit.OrgID        = "org_acme"
	conn authkit.ConnectionID = "conn_okta"
)

var epoch = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

func setup(t *testing.T, jit bool) (*signin.Service, *memstore.Store) {
	t.Helper()
	st := &memstore.Store{}
	st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}})
	st.PutConnection(authkit.Connection{
		ID: conn, OrgID: org, SyncGroups: true,
		JIT: authkit.JIT{Enabled: jit, DefaultRole: "member"},
	})
	svc := &signin.Service{Store: st, Sessions: st, Now: func() time.Time { return epoch }}
	return svc, st
}

func bindings(t *testing.T, st *memstore.Store) []authkit.RoleBinding {
	t.Helper()
	b, err := st.Bindings(t.Context(), org)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertion(groups ...string) authkit.Assertion {
	return authkit.Assertion{
		ConnectionID: conn, Subject: "00u1abc",
		Email: "ann@acme.com", EmailVerified: true, Groups: groups,
	}
}

func TestCompleteJITThenSignIn(t *testing.T) {
	ctx := t.Context()
	svc, st := setup(t, true)

	first, token, err := svc.Complete(ctx, assertion("eng", "admins"))
	if err != nil {
		t.Fatalf("first Complete: %v", err)
	}
	if token == "" {
		t.Fatal("first Complete returned an empty token")
	}
	if first.TokenHash != signin.HashToken(token) {
		t.Error("session hash does not match the returned token")
	}
	if got, err := st.Session(t.Context(), signin.HashToken(token)); err != nil || got != first {
		t.Errorf("stored session = %+v, %v; want %+v", got, err, first)
	}
	if first.OrgID != org || first.Method != authkit.MethodSSO || first.ConnectionID != conn {
		t.Errorf("session = %+v, want org %q, method sso, connection %q", first, org, conn)
	}
	if want := epoch.Add(signin.DefaultTTL); !first.Expires.Equal(want) || !first.Created.Equal(epoch) || !first.LastSeen.Equal(epoch) {
		t.Errorf("session times = %v..%v, want %v..%v", first.Created, first.Expires, epoch, want)
	}
	wantBinding := []authkit.RoleBinding{{OrgID: org, RoleID: "member", UserID: first.UserID}}
	if got := bindings(t, st); !slices.Equal(got, wantBinding) {
		t.Errorf("bindings = %v, want %v", got, wantBinding)
	}
	if got := st.GroupNames(first.UserID, org); !slices.Equal(got, []string{"admins", "eng"}) {
		t.Errorf("groups after first sign-in = %v", got)
	}

	second, token2, err := svc.Complete(ctx, assertion("eng"))
	if err != nil {
		t.Fatalf("second Complete: %v", err)
	}
	if second.UserID != first.UserID {
		t.Errorf("second sign-in user = %q, want %q", second.UserID, first.UserID)
	}
	if token2 == token {
		t.Error("second sign-in reused the session token")
	}
	if n := st.NumUsers(); n != 1 {
		t.Errorf("store has %d users, want 1", n)
	}
	if n := len(bindings(t, st)); n != 1 {
		t.Errorf("store has %d bindings after second sign-in, want 1", n)
	}
	if got := st.GroupNames(first.UserID, org); !slices.Equal(got, []string{"eng"}) {
		t.Errorf("groups after second sign-in = %v, want [eng]", got)
	}
}

func TestCompleteRefusals(t *testing.T) {
	tests := []struct {
		name string
		a    authkit.Assertion
		want error
	}{
		{"JIT disabled", assertion(), authkit.ErrNotProvisioned},
		{"unknown connection", authkit.Assertion{ConnectionID: "nope", Subject: "x"}, signin.ErrUnknownConnection},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, st := setup(t, false)
			_, token, err := svc.Complete(t.Context(), tt.a)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Complete error = %v, want %v", err, tt.want)
			}
			if token != "" || st.NumUsers() != 0 {
				t.Errorf("refused Complete left token %q and %d users", token, st.NumUsers())
			}
		})
	}
}

func TestCompleteSuspendedMembership(t *testing.T) {
	svc, st := setup(t, true)
	s, _, err := svc.Complete(t.Context(), assertion())
	if err != nil {
		t.Fatal(err)
	}
	st.PutMembership(authkit.Membership{UserID: s.UserID, OrgID: org, Source: authkit.SourceSCIM, Suspended: true})
	if _, _, err := svc.Complete(t.Context(), assertion()); !errors.Is(err, authkit.ErrMembershipSuspended) {
		t.Fatalf("Complete error = %v, want %v", err, authkit.ErrMembershipSuspended)
	}
}

// TestCompleteConcurrentFirstSignIn races many first sign-ins for the same
// subject. Exactly one creates the user; the rest conflict, retry and sign in.
func TestCompleteConcurrentFirstSignIn(t *testing.T) {
	svc, st := setup(t, true)
	const n = 16
	users := make([]authkit.UserID, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			s, _, err := svc.Complete(t.Context(), assertion("eng"))
			users[i], errs[i] = s.UserID, err
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("sign-in %d: %v", i, err)
		}
		if users[i] != users[0] {
			t.Fatalf("sign-in %d got user %q, sign-in 0 got %q", i, users[i], users[0])
		}
	}
	if got := st.NumUsers(); got != 1 {
		t.Errorf("store has %d users, want 1", got)
	}
	if got := len(bindings(t, st)); got != 1 {
		t.Errorf("store has %d bindings, want 1", got)
	}
}

// conflictStore reports a conflict on the first calls to Apply.
type conflictStore struct {
	*memstore.Store
	conflicts int
	facts     int
}

func (c *conflictStore) Facts(ctx context.Context, a authkit.Assertion) (authkit.Facts, error) {
	c.facts++
	return c.Store.Facts(ctx, a)
}

func (c *conflictStore) Apply(ctx context.Context, p authkit.Plan) (authkit.User, error) {
	if c.conflicts > 0 {
		c.conflicts--
		return authkit.User{}, signin.ErrConflict
	}
	return c.Store.Apply(ctx, p)
}

func TestCompleteRetriesOnce(t *testing.T) {
	tests := []struct {
		conflicts int
		wantErr   error
		wantFacts int
	}{
		{conflicts: 1, wantErr: nil, wantFacts: 2},
		{conflicts: 2, wantErr: signin.ErrConflict, wantFacts: 2},
	}
	for _, tt := range tests {
		svc, st := setup(t, true)
		cs := &conflictStore{Store: st, conflicts: tt.conflicts}
		svc.Store = cs
		_, _, err := svc.Complete(t.Context(), assertion())
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("%d conflicts: Complete error = %v, want %v", tt.conflicts, err, tt.wantErr)
		}
		if cs.facts != tt.wantFacts {
			t.Errorf("%d conflicts: Facts called %d times, want %d", tt.conflicts, cs.facts, tt.wantFacts)
		}
	}
}

type failingSessions struct{}

var errDown = errors.New("session store down")

func (failingSessions) Save(context.Context, signin.Session) error { return errDown }

func TestCompleteSessionSaveFails(t *testing.T) {
	svc, _ := setup(t, true)
	svc.Sessions = failingSessions{}
	if _, token, err := svc.Complete(t.Context(), assertion()); !errors.Is(err, errDown) || token != "" {
		t.Fatalf("Complete = token %q, error %v; want no token and %v", token, err, errDown)
	}
}

func TestCompleteCustomTTL(t *testing.T) {
	svc, _ := setup(t, true)
	svc.TTL = time.Hour
	s, _, err := svc.Complete(t.Context(), assertion())
	if err != nil {
		t.Fatal(err)
	}
	if want := epoch.Add(time.Hour); !s.Expires.Equal(want) {
		t.Errorf("Expires = %v, want %v", s.Expires, want)
	}
}

func TestAdmit(t *testing.T) {
	svc, st := setup(t, true)
	svc.Members = st
	first, _, err := svc.Complete(t.Context(), assertion())
	if err != nil {
		t.Fatal(err)
	}
	uid := first.UserID

	s, token, err := svc.Admit(t.Context(), org, uid, authkit.MethodPasskey)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if s.Method != authkit.MethodPasskey || s.ConnectionID != "" || s.OrgID != org || s.UserID != uid {
		t.Errorf("session = %+v", s)
	}
	if got, err := st.Session(t.Context(), signin.HashToken(token)); err != nil || got != s {
		t.Error("session not stored under its token")
	}

	tests := []struct {
		name  string
		setup func()
		org   authkit.OrgID
		user  authkit.UserID
		want  error
	}{
		{"unknown user", nil, org, "usr_nobody", signin.ErrUnknownUser},
		{"unknown org", nil, "org_nobody", uid, signin.ErrUnknownUser},
		{"org requires SSO", func() {
			st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{RequireSSO: true}})
		}, org, uid, authkit.ErrSSORequired},
		{"suspended membership", func() {
			st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}})
			st.PutMembership(authkit.Membership{UserID: uid, OrgID: org, Suspended: true})
		}, org, uid, authkit.ErrMembershipSuspended},
		{"no membership in another org", func() { st.PutOrg(authkit.Org{ID: "org_beta"}) }, "org_beta", uid, authkit.ErrNotMember},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup()
			}
			if _, token, err := svc.Admit(t.Context(), tt.org, tt.user, authkit.MethodPasskey); !errors.Is(err, tt.want) || token != "" {
				t.Fatalf("Admit = token %q, %v; want %v", token, err, tt.want)
			}
		})
	}
}
