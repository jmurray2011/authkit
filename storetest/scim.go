package storetest

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/scim"
	"github.com/jmurray2011/authkit/signin"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func provision(t *testing.T, st Store, org authkit.OrgID, userName, email string) scim.User {
	t.Helper()
	u, err := st.ProvisionUser(t.Context(), org, scim.User{UserName: userName, Email: email, Active: true, Modified: at})
	must(t, err)
	return u
}

func testSCIMUsers(t *testing.T, newStore func(t *testing.T) Store) {
	t.Run("tokens", func(t *testing.T) {
		st := seed(t, newStore)
		must(t, st.PutSCIMToken(t.Context(), acme, "tok"))
		o, err := st.Org(t.Context(), scim.HashToken("tok"))
		if err != nil || o.ID != acme || !slices.Equal(o.Domains, []string{"acme.com"}) {
			t.Fatalf("Org = %+v, %v", o, err)
		}
		if _, err := st.Org(t.Context(), scim.HashToken("nope")); !errors.Is(err, scim.ErrUnauthorized) {
			t.Errorf("unknown token: %v", err)
		}
	})

	t.Run("create, replace, deactivate", func(t *testing.T) {
		st := seed(t, newStore)
		ctx := t.Context()
		u := provision(t, st, acme, "ann", "ann@acme.com")
		if u.ID == "" || !u.Active || !u.Created.Equal(at) || !u.Modified.Equal(at) {
			t.Fatalf("created = %+v", u)
		}
		m, err := st.Member(ctx, acme, u.ID)
		must(t, err)
		if m.Membership == nil || m.Membership.Source != authkit.SourceSCIM || m.Membership.Suspended {
			t.Fatalf("membership = %+v", m.Membership)
		}

		later := at.Add(time.Hour)
		u2 := u
		u2.DisplayName, u2.GivenName, u2.FamilyName, u2.ExternalID = "Ann L", "Ann", "Lee", "ext-1"
		u2.Email, u2.Active, u2.Modified = "ann.lee@acme.com", false, later
		got, err := st.ProvisionUser(ctx, acme, u2)
		must(t, err)
		if !got.Created.Equal(at) || !got.Modified.Equal(later) || got.Active || got.Email != "ann.lee@acme.com" ||
			got.DisplayName != "Ann L" || got.GivenName != "Ann" || got.FamilyName != "Lee" || got.ExternalID != "ext-1" {
			t.Fatalf("replaced = %+v", got)
		}
		if m, _ := st.Member(ctx, acme, u.ID); m.Membership == nil || !m.Membership.Suspended {
			t.Errorf("inactive user's membership = %+v", m.Membership)
		}
		// The email change moved the global user: the old address is free.
		if f, _ := st.Facts(ctx, assertion("x", "ann@acme.com")); f.User != nil {
			t.Errorf("old email still finds %+v", f.User)
		}
		if f, _ := st.Facts(ctx, assertion("x", "ann.lee@acme.com")); f.User == nil || f.User.ID != u.ID {
			t.Errorf("new email finds %+v", f.User)
		}
	})

	t.Run("adopts an existing user", func(t *testing.T) {
		st := seed(t, newStore)
		addUser(t, st, "usr_jit", "bob@acme.com", acme)
		if u := provision(t, st, acme, "bob", "BOB@acme.com"); u.ID != "usr_jit" {
			t.Fatalf("adopted ID = %q", u.ID)
		}
	})

	t.Run("conflicts", func(t *testing.T) {
		st := seed(t, newStore)
		ctx := t.Context()
		ann := provision(t, st, acme, "ann", "ann@acme.com")
		bob := provision(t, st, acme, "bob", "bob@acme.com")
		cases := map[string]scim.User{
			"same email again":      {UserName: "ann2", Email: "Ann@acme.com", Active: true, Modified: at},
			"same userName, folded": {UserName: "ANN", Email: "ann3@acme.com", Active: true, Modified: at},
		}
		for name, u := range cases {
			if _, err := st.ProvisionUser(ctx, acme, u); !errors.Is(err, scim.ErrConflict) {
				t.Errorf("%s: %v, want %v", name, err, scim.ErrConflict)
			}
		}
		taken := bob
		taken.Email = "ann@acme.com"
		if _, err := st.ProvisionUser(ctx, acme, taken); !errors.Is(err, scim.ErrConflict) {
			t.Errorf("replace onto a taken email: %v", err)
		}
		taken = bob
		taken.UserName = "Ann"
		if _, err := st.ProvisionUser(ctx, acme, taken); !errors.Is(err, scim.ErrConflict) {
			t.Errorf("replace onto a taken userName: %v", err)
		}
		// userName is unique per org, not globally.
		provision(t, st, beta, "ann", "ann@beta.example")
		_ = ann
	})

	t.Run("org isolation", func(t *testing.T) {
		st := seed(t, newStore)
		ctx := t.Context()
		u := provision(t, st, acme, "ann", "ann@acme.com")
		u.Modified = at.Add(time.Minute)
		if _, err := st.ProvisionUser(ctx, beta, u); !errors.Is(err, scim.ErrNotFound) {
			t.Errorf("replace from another org: %v", err)
		}
		if err := st.DeprovisionUser(ctx, beta, u.ID); !errors.Is(err, scim.ErrNotFound) {
			t.Errorf("deprovision from another org: %v", err)
		}
		if _, err := st.ProvisionUser(ctx, acme, scim.User{ID: "usr_nobody", UserName: "x", Email: "x@acme.com", Modified: at}); !errors.Is(err, scim.ErrNotFound) {
			t.Errorf("replace unknown: %v", err)
		}
	})

	t.Run("deprovision", func(t *testing.T) {
		st := seed(t, newStore)
		ctx := t.Context()
		u := provision(t, st, acme, "ann", "ann@acme.com")
		must(t, st.PutMembership(ctx, authkit.Membership{UserID: u.ID, OrgID: beta, Source: authkit.SourceInvite}))
		g, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "Eng", Members: []authkit.UserID{u.ID}, Modified: at})
		must(t, err)
		must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: acme, RoleID: "admin", UserID: u.ID}))
		must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: beta, RoleID: "admin", UserID: u.ID}))

		must(t, st.DeprovisionUser(ctx, acme, u.ID))
		if m, _ := st.Member(ctx, acme, u.ID); m.Membership != nil {
			t.Errorf("membership survives: %+v", m.Membership)
		}
		if m, err := st.Member(ctx, beta, u.ID); err != nil || m.Membership == nil {
			t.Errorf("other org's membership lost: %+v, %v", m, err)
		}
		if gs, _, _ := st.Groups(ctx, scim.Query{OrgID: acme, ID: string(g.ID), StartIndex: 1, Count: 1}); len(gs) != 1 || len(gs[0].Members) != 0 {
			t.Errorf("group after deprovision = %+v", gs)
		}
		if bs, _ := st.Bindings(ctx, acme); len(bs) != 0 {
			t.Errorf("bindings survive in acme: %v", bs)
		}
		if bs, _ := st.Bindings(ctx, beta); len(bs) != 1 {
			t.Errorf("beta bindings = %v", bs)
		}
		if us, n, _ := st.Users(ctx, scim.Query{OrgID: acme, StartIndex: 1, Count: 10}); n != 0 || len(us) != 0 {
			t.Errorf("deprovisioned user still listed: %+v", us)
		}
		if err := st.DeprovisionUser(ctx, acme, u.ID); !errors.Is(err, scim.ErrNotFound) {
			t.Errorf("second deprovision: %v", err)
		}
	})
}

func testSCIMGroups(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	ann := provision(t, st, acme, "ann", "ann@acme.com")
	bob := provision(t, st, acme, "bob", "bob@acme.com")
	zoe := provision(t, st, beta, "zoe", "zoe@beta.example")

	g, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "Eng", ExternalID: "g1", Members: []authkit.UserID{ann.ID}, Modified: at})
	must(t, err)
	if g.ID == "" || g.DisplayName != "Eng" || g.ExternalID != "g1" || !slices.Equal(g.Members, []authkit.UserID{ann.ID}) || !g.Created.Equal(at) {
		t.Fatalf("created group = %+v", g)
	}
	later := at.Add(time.Hour)
	g2 := scim.Group{ID: g.ID, DisplayName: "Engineering", Members: []authkit.UserID{bob.ID}, Modified: later}
	got, err := st.ProvisionGroup(ctx, acme, g2)
	must(t, err)
	if got.DisplayName != "Engineering" || !slices.Equal(got.Members, []authkit.UserID{bob.ID}) || !got.Created.Equal(at) || !got.Modified.Equal(later) {
		t.Fatalf("replaced group = %+v", got)
	}
	p, err := st.Principal(ctx, acme, bob.ID)
	must(t, err)
	if !slices.Equal(p.Groups, []authkit.GroupID{g.ID}) {
		t.Errorf("bob's groups = %v", p.Groups)
	}
	if p, _ := st.Principal(ctx, acme, ann.ID); len(p.Groups) != 0 {
		t.Errorf("ann's groups after replace = %v", p.Groups)
	}

	// The old name is free after a rename; the new one is taken.
	if _, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "eng", Modified: at}); err != nil {
		t.Errorf("reusing the old name: %v", err)
	}
	if _, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "ENGINEERING", Modified: at}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("taken name: %v", err)
	}
	if _, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "X", Members: []authkit.UserID{zoe.ID}, Modified: at}); !errors.Is(err, scim.ErrUnknownMember) {
		t.Errorf("member from another org: %v", err)
	}
	if _, err := st.ProvisionGroup(ctx, beta, g2); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("replace from another org: %v", err)
	}

	must(t, st.PutBinding(ctx, authkit.RoleBinding{OrgID: acme, RoleID: "admin", GroupID: g.ID}))
	if err := st.DeprovisionGroup(ctx, beta, g.ID); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("deprovision from another org: %v", err)
	}
	must(t, st.DeprovisionGroup(ctx, acme, g.ID))
	if bs, _ := st.Bindings(ctx, acme); len(bs) != 0 {
		t.Errorf("group's bindings survive: %v", bs)
	}
	if p, _ := st.Principal(ctx, acme, bob.ID); len(p.Groups) != 0 {
		t.Errorf("bob still in a deleted group: %v", p.Groups)
	}
	if err := st.DeprovisionGroup(ctx, acme, g.ID); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("second deprovision: %v", err)
	}
}

func testSCIMDirectory(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	var ids []authkit.UserID
	for i, n := range []string{"ann", "bob", "cid"} {
		u, err := st.ProvisionUser(ctx, acme, scim.User{
			UserName: n, ExternalID: "ext-" + n, Email: n + "@acme.com", Active: true,
			Modified: at.Add(time.Duration(i) * time.Second),
		})
		must(t, err)
		ids = append(ids, u.ID)
	}
	provision(t, st, beta, "ann", "ann@beta.example")

	q := func(attr, value string, start, count int) ([]scim.User, int) {
		t.Helper()
		us, n, err := st.Users(ctx, scim.Query{OrgID: acme, Attr: attr, Value: value, StartIndex: start, Count: count})
		must(t, err)
		return us, n
	}
	if us, n := q("", "", 1, 10); n != 3 || len(us) != 3 || us[0].ID != ids[0] || us[2].ID != ids[2] {
		t.Errorf("all users = %d %v", n, us)
	}
	if us, n := q("", "", 2, 1); n != 3 || len(us) != 1 || us[0].ID != ids[1] {
		t.Errorf("page 2 of 1 = %d %v", n, us)
	}
	if us, n := q("", "", 9, 10); n != 3 || len(us) != 0 {
		t.Errorf("page past the end = %d %v", n, us)
	}
	if us, n := q("", "", 1, 0); n != 3 || len(us) != 0 {
		t.Errorf("count 0 = %d %v", n, us)
	}
	if us, n := q("userName", "BOB", 1, 10); n != 1 || us[0].ID != ids[1] {
		t.Errorf("userName filter = %d %v", n, us)
	}
	if _, n := q("externalId", "EXT-bob", 1, 10); n != 0 {
		t.Errorf("externalId matched case-insensitively")
	}
	if us, n := q("externalId", "ext-cid", 1, 10); n != 1 || us[0].ID != ids[2] {
		t.Errorf("externalId filter = %d %v", n, us)
	}
	us, _, err := st.Users(ctx, scim.Query{OrgID: acme, ID: string(ids[0]), StartIndex: 1, Count: 1})
	must(t, err)
	if len(us) != 1 || us[0].UserName != "ann" || us[0].Email != "ann@acme.com" || us[0].ExternalID != "ext-ann" {
		t.Errorf("by ID = %+v", us)
	}
	if us, _, _ := st.Users(ctx, scim.Query{OrgID: beta, ID: string(ids[0]), StartIndex: 1, Count: 1}); len(us) != 0 {
		t.Errorf("another org's user visible: %+v", us)
	}

	for i, n := range []string{"Eng", "Ops"} {
		_, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: n, ExternalID: fmt.Sprint("g", i), Modified: at.Add(time.Duration(i) * time.Second)})
		must(t, err)
	}
	gs, total, err := st.Groups(ctx, scim.Query{OrgID: acme, Attr: "displayName", Value: "ops", StartIndex: 1, Count: 10})
	must(t, err)
	if total != 1 || gs[0].DisplayName != "Ops" {
		t.Errorf("displayName filter = %d %v", total, gs)
	}
	if gs, total, _ := st.Groups(ctx, scim.Query{OrgID: acme, StartIndex: 1, Count: 10}); total != 2 || gs[0].DisplayName != "Eng" {
		t.Errorf("all groups = %d %v", total, gs)
	}
	if _, total, _ := st.Groups(ctx, scim.Query{OrgID: beta, StartIndex: 1, Count: 10}); total != 0 {
		t.Errorf("beta sees %d groups", total)
	}
}

// testSyncedGroups checks that groups copied from sign-in assertions stay
// out of SCIM's reach: not listed, not addressable, not replaceable.
func testSyncedGroups(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	svc := &signin.Service{Store: st, Sessions: st}
	s, _, err := svc.Complete(ctx, assertion("s1", "ann@acme.com", "admins"))
	must(t, err)
	p, err := st.Principal(ctx, acme, s.UserID)
	must(t, err)
	if len(p.Groups) != 1 {
		t.Fatalf("synced groups = %v", p.Groups)
	}
	synced := p.Groups[0]
	if gs, n, _ := st.Groups(ctx, scim.Query{OrgID: acme, StartIndex: 1, Count: 10}); n != 0 || len(gs) != 0 {
		t.Errorf("SCIM lists synced groups: %+v", gs)
	}
	if gs, _, _ := st.Groups(ctx, scim.Query{OrgID: acme, ID: string(synced), StartIndex: 1, Count: 1}); len(gs) != 0 {
		t.Errorf("SCIM finds a synced group by ID: %+v", gs)
	}
	if _, err := st.ProvisionGroup(ctx, acme, scim.Group{ID: synced, DisplayName: "pwned", Modified: at}); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("SCIM replaced a synced group: %v", err)
	}
	if err := st.DeprovisionGroup(ctx, acme, synced); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("SCIM deleted a synced group: %v", err)
	}
	if _, err := st.ProvisionGroup(ctx, acme, scim.Group{DisplayName: "ADMINS", Modified: at}); !errors.Is(err, scim.ErrConflict) {
		t.Errorf("SCIM took a synced group's name: %v", err)
	}
}

// testSyncedGroupsPerConnection checks that groups synced from sign-in
// belong to the connection that named them: a second IdP in the org that
// sends the same group name gets its own group, not the first IdP's group
// and the roles bound to it.
func testSyncedGroupsPerConnection(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	const other authkit.ConnectionID = "conn_other"
	must(t, st.PutConnection(ctx, authkit.Connection{ID: other, OrgID: acme, JIT: authkit.JIT{Enabled: true}, SyncGroups: true}))
	svc := &signin.Service{Store: st, Sessions: st}
	groups := func(user authkit.UserID) []authkit.GroupID {
		t.Helper()
		p, err := st.Principal(ctx, acme, user)
		must(t, err)
		return p.Groups
	}

	ann, _, err := svc.Complete(ctx, assertion("s1", "ann@acme.com", "admins"))
	must(t, err)
	bob, _, err := svc.Complete(ctx, authkit.Assertion{ConnectionID: other, Subject: "s2", Email: "bob@acme.com", EmailVerified: true, Groups: []string{"ADMINS"}})
	must(t, err)
	annGroups, bobGroups := groups(ann.UserID), groups(bob.UserID)
	if len(annGroups) != 1 || len(bobGroups) != 1 || annGroups[0] == bobGroups[0] {
		t.Fatalf("groups: ann (okta) %v, bob (other) %v; want one each, not shared", annGroups, bobGroups)
	}

	// Signing in through the other connection leaves okta's groups alone.
	if _, _, err := svc.Complete(ctx, authkit.Assertion{ConnectionID: other, Subject: "s3", Email: "ann@acme.com", EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if got := groups(ann.UserID); !slices.Equal(got, annGroups) {
		t.Errorf("ann's groups after signing in through another connection = %v, want %v", got, annGroups)
	}
}

// testSCIMTokenImpliesPolicy checks that an org holding a SCIM token is
// treated as SCIM-owned even when its stored policy says otherwise, so
// sign-in does not sync the IdP's groups beside the provisioned ones.
func testSCIMTokenImpliesPolicy(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	must(t, st.PutSCIMToken(ctx, acme, "tok"))
	addUser(t, st, "usr_ann", "ann@acme.com", acme) // SCIM-owned orgs admit only provisioned members
	svc := &signin.Service{Store: st, Sessions: st}
	s, _, err := svc.Complete(ctx, assertion("s1", "ann@acme.com", "admins"))
	must(t, err)
	p, err := st.Principal(ctx, acme, s.UserID)
	must(t, err)
	if len(p.Groups) != 0 {
		t.Errorf("synced groups = %v, want none for an org with a SCIM token", p.Groups)
	}
	o, err := st.Org(ctx, scim.HashToken("tok"))
	must(t, err)
	if !o.Policy.SCIM {
		t.Errorf("SCIM token's org Policy.SCIM = false, want true")
	}
	m, err := st.Member(ctx, acme, s.UserID)
	must(t, err)
	if !m.Org.Policy.SCIM {
		t.Errorf("Member's org Policy.SCIM = false, want true")
	}
}

func testPasskeys(t *testing.T, newStore func(t *testing.T) Store) {
	st := seed(t, newStore)
	ctx := t.Context()
	addUser(t, st, "usr_ann", "ann@acme.com", acme)
	c := passkey.Credential{
		ID: []byte("cred-1"), UserID: "usr_ann", PublicKey: []byte{0xa5, 1, 2},
		SignCount: 7, BackupEligible: true, BackupState: false, Transports: []string{"internal", "hybrid"},
		AAGUID: [16]byte{1, 2, 3}, Created: at, LastUsed: at,
	}
	must(t, st.AddCredential(ctx, c))
	if err := st.AddCredential(ctx, c); !errors.Is(err, passkey.ErrDuplicateCredential) {
		t.Errorf("duplicate AddCredential: %v", err)
	}
	got, err := st.Credential(ctx, []byte("cred-1"))
	must(t, err)
	if !bytes.Equal(got.ID, c.ID) || got.UserID != c.UserID || !bytes.Equal(got.PublicKey, c.PublicKey) || got.SignCount != 7 ||
		!got.BackupEligible || got.BackupState || !slices.Equal(got.Transports, c.Transports) || got.AAGUID != c.AAGUID ||
		!got.Created.Equal(at) || !got.LastUsed.Equal(at) {
		t.Errorf("Credential = %+v, want %+v", got, c)
	}
	if _, err := st.Credential(ctx, []byte("nope")); !errors.Is(err, passkey.ErrUnknownCredential) {
		t.Errorf("unknown credential: %v", err)
	}

	upd := got
	upd.SignCount, upd.BackupState, upd.LastUsed = 9, true, at.Add(time.Hour)
	upd.PublicKey = []byte("must not change")
	must(t, st.UpdateCredential(ctx, upd))
	got, err = st.Credential(ctx, []byte("cred-1"))
	must(t, err)
	if got.SignCount != 9 || !got.BackupState || !got.LastUsed.Equal(at.Add(time.Hour)) || !bytes.Equal(got.PublicKey, c.PublicKey) {
		t.Errorf("after update = %+v", got)
	}
	if err := st.UpdateCredential(ctx, passkey.Credential{ID: []byte("nope")}); !errors.Is(err, passkey.ErrUnknownCredential) {
		t.Errorf("update unknown: %v", err)
	}
	// The count must rise, checked by the store so that concurrent
	// sign-ins from a cloned authenticator cannot both pass.
	for _, n := range []uint32{9, 8} {
		stale := got
		stale.SignCount = n
		if err := st.UpdateCredential(ctx, stale); !errors.Is(err, passkey.ErrCloned) {
			t.Errorf("update to count %d after 9: %v, want %v", n, err, passkey.ErrCloned)
		}
	}
	if got, _ := st.Credential(ctx, []byte("cred-1")); got.SignCount != 9 {
		t.Errorf("count after refused updates = %d, want 9", got.SignCount)
	}

	c2 := c
	c2.ID, c2.Created = []byte("cred-2"), at.Add(time.Minute)
	must(t, st.AddCredential(ctx, c2))
	cs, err := st.UserCredentials(ctx, "usr_ann")
	must(t, err)
	if len(cs) != 2 || string(cs[0].ID) != "cred-1" || string(cs[1].ID) != "cred-2" {
		t.Errorf("UserCredentials = %+v", cs)
	}
	if cs, _ := st.UserCredentials(ctx, "usr_nobody"); len(cs) != 0 {
		t.Errorf("credentials for unknown user = %+v", cs)
	}
}
