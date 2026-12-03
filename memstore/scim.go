package memstore

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/scim"
	"github.com/jmurray2011/authkit/signin"
)

// Store implements every storage interface authkit's packages consume.
var (
	_ signin.Store        = (*Store)(nil)
	_ signin.Sessions     = (*Store)(nil)
	_ signin.Members      = (*Store)(nil)
	_ httpauth.Sessions   = (*Store)(nil)
	_ httpauth.StateStore = (*Store)(nil)
	_ httpauth.Discovery  = (*Store)(nil)
	_ httpauth.Authorizer = (*Store)(nil)
	_ scim.Directory      = (*Store)(nil)
	_ scim.UserWriter     = (*Store)(nil)
	_ scim.GroupWriter    = (*Store)(nil)
	_ scim.Tokens         = (*Store)(nil)
	_ scim.Revoker        = (*Store)(nil)
)

// scimUser holds the SCIM attributes an org's provider set for a user.
// The user's email and active state live on the user and the membership.
type scimUser struct {
	externalID  string
	userName    string
	displayName string
	givenName   string
	familyName  string
	created     time.Time
	modified    time.Time
}

// PutSCIMToken registers a SCIM bearer token for org. Only its hash is
// kept.
func (s *Store) PutSCIMToken(org authkit.OrgID, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.tokens[scim.HashToken(token)] = org
}

// Org implements [scim.Tokens].
func (s *Store) Org(ctx context.Context, hash [sha256.Size]byte) (authkit.Org, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Org{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	id, ok := s.tokens[hash]
	if !ok {
		return authkit.Org{}, scim.ErrUnauthorized
	}
	o, ok := s.orgs[id]
	if !ok {
		return authkit.Org{}, scim.ErrUnauthorized
	}
	o = s.orgView(o)
	return o, nil
}

// orgView returns a copy of o as callers see it: an org that holds a SCIM
// token is SCIM-owned whatever its stored policy says. s.mu must be held.
func (s *Store) orgView(o authkit.Org) authkit.Org {
	o.Domains = slices.Clone(o.Domains)
	for _, id := range s.tokens {
		if id == o.ID {
			o.Policy.SCIM = true
			break
		}
	}
	return o
}

// RevokeSessions implements [scim.Revoker].
func (s *Store) RevokeSessions(ctx context.Context, org authkit.OrgID, user authkit.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	for h, sess := range s.sessions {
		if sess.OrgID == org && sess.UserID == user {
			delete(s.sessions, h)
		}
	}
	return nil
}

// NumSessions returns the number of sessions user has in org.
func (s *Store) NumSessions(user authkit.UserID, org authkit.OrgID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.sessions {
		if sess.OrgID == org && sess.UserID == user {
			n++
		}
	}
	return n
}

func (s *Store) scimView(k membershipKey, r scimUser) scim.User {
	u := s.users[k.user]
	return scim.User{
		ID:          k.user,
		ExternalID:  r.externalID,
		UserName:    r.userName,
		DisplayName: r.displayName,
		GivenName:   r.givenName,
		FamilyName:  r.familyName,
		Email:       u.Email,
		Active:      !s.memberships[k].Suspended,
		Created:     r.created,
		Modified:    r.modified,
	}
}

// page returns the slice of sorted results a query asks for.
func page[T any](all []T, q scim.Query) []T {
	start := q.StartIndex - 1
	if start >= len(all) {
		return nil
	}
	return all[start:min(start+q.Count, len(all))]
}

// Users implements [scim.Directory].
func (s *Store) Users(ctx context.Context, q scim.Query) ([]scim.User, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	var all []scim.User
	for k, r := range s.scimUsers {
		if k.org != q.OrgID || (q.ID != "" && string(k.user) != q.ID) {
			continue
		}
		switch q.Attr {
		case "userName":
			if emailKey(r.userName) != emailKey(q.Value) {
				continue
			}
		case "externalId":
			if r.externalID != q.Value {
				continue
			}
		case "":
		default:
			return nil, 0, fmt.Errorf("memstore: cannot filter users on %q", q.Attr)
		}
		all = append(all, s.scimView(k, r))
	}
	slices.SortFunc(all, func(a, b scim.User) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
	})
	return page(all, q), len(all), nil
}

// ProvisionUser implements [scim.UserWriter].
func (s *Store) ProvisionUser(ctx context.Context, org authkit.OrgID, u scim.User) (scim.User, error) {
	if err := ctx.Err(); err != nil {
		return scim.User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	// Settle which user this is, and check every rule, before changing
	// anything.
	id := u.ID
	created := u.Modified
	if id == "" {
		if existing, ok := s.byEmail[emailKey(u.Email)]; ok {
			if _, managed := s.scimUsers[membershipKey{existing, org}]; managed {
				return scim.User{}, fmt.Errorf("memstore: user already provisioned: %w", scim.ErrConflict)
			}
			id = existing // adopt the global user
		}
	} else {
		r, ok := s.scimUsers[membershipKey{id, org}]
		if !ok {
			return scim.User{}, scim.ErrNotFound
		}
		created = r.created
		if owner, taken := s.byEmail[emailKey(u.Email)]; taken && owner != id {
			return scim.User{}, fmt.Errorf("memstore: email taken: %w", scim.ErrConflict)
		}
	}
	for k, r := range s.scimUsers {
		if k.org == org && k.user != id && emailKey(r.userName) == emailKey(u.UserName) {
			return scim.User{}, fmt.Errorf("memstore: userName taken: %w", scim.ErrConflict)
		}
	}

	if id == "" {
		id = authkit.UserID("usr_" + rand.Text())
		s.users[id] = authkit.User{ID: id, Email: u.Email}
	} else if cur := s.users[id]; emailKey(cur.Email) != emailKey(u.Email) {
		delete(s.byEmail, emailKey(cur.Email))
		cur.Email = u.Email
		s.users[id] = cur
	}
	s.byEmail[emailKey(u.Email)] = id

	k := membershipKey{id, org}
	m, ok := s.memberships[k]
	if !ok {
		m = authkit.Membership{UserID: id, OrgID: org}
	}
	m.Source = authkit.SourceSCIM
	m.Suspended = !u.Active
	s.memberships[k] = m

	r := scimUser{
		externalID: u.ExternalID, userName: u.UserName, displayName: u.DisplayName,
		givenName: u.GivenName, familyName: u.FamilyName,
		created: created, modified: u.Modified,
	}
	s.scimUsers[k] = r
	return s.scimView(k, r), nil
}

// DeprovisionUser implements [scim.UserWriter]. The global user remains,
// with any memberships in other orgs.
func (s *Store) DeprovisionUser(ctx context.Context, org authkit.OrgID, id authkit.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	k := membershipKey{id, org}
	if _, ok := s.scimUsers[k]; !ok {
		return scim.ErrNotFound
	}
	delete(s.scimUsers, k)
	delete(s.memberships, k)
	for gid, g := range s.groups {
		if g.org == org {
			delete(s.groupMember[gid], id)
		}
	}
	s.bindings = slices.DeleteFunc(s.bindings, func(b authkit.RoleBinding) bool {
		return b.OrgID == org && b.UserID == id
	})
	return nil
}

func (s *Store) groupView(id authkit.GroupID, g group) scim.Group {
	members := make([]authkit.UserID, 0, len(s.groupMember[id]))
	for u := range s.groupMember[id] {
		members = append(members, u)
	}
	slices.Sort(members)
	return scim.Group{
		ID: id, ExternalID: g.externalID, DisplayName: g.name,
		Members: members, Created: g.created, Modified: g.modified,
	}
}

// Groups implements [scim.Directory]. Only groups SCIM created are
// visible; groups synced from sign-in assertions are not SCIM's to manage.
func (s *Store) Groups(ctx context.Context, q scim.Query) ([]scim.Group, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	var all []scim.Group
	for id, g := range s.groups {
		if g.org != q.OrgID || g.source != authkit.SourceSCIM || (q.ID != "" && string(id) != q.ID) {
			continue
		}
		switch q.Attr {
		case "displayName":
			if emailKey(g.name) != emailKey(q.Value) {
				continue
			}
		case "externalId":
			if g.externalID != q.Value {
				continue
			}
		case "":
		default:
			return nil, 0, fmt.Errorf("memstore: cannot filter groups on %q", q.Attr)
		}
		all = append(all, s.groupView(id, g))
	}
	slices.SortFunc(all, func(a, b scim.Group) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
	})
	return page(all, q), len(all), nil
}

// ProvisionGroup implements [scim.GroupWriter].
func (s *Store) ProvisionGroup(ctx context.Context, org authkit.OrgID, g scim.Group) (scim.Group, error) {
	if err := ctx.Err(); err != nil {
		return scim.Group{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	id := g.ID
	created := g.Modified
	if id != "" {
		cur, ok := s.groups[id]
		if !ok || cur.org != org || cur.source != authkit.SourceSCIM {
			return scim.Group{}, scim.ErrNotFound
		}
		created = cur.created
	}
	// A SCIM group's name is unique in the org, synced groups included.
	for other, og := range s.groups {
		if og.org == org && other != id && emailKey(og.name) == emailKey(g.DisplayName) {
			return scim.Group{}, fmt.Errorf("memstore: displayName taken: %w", scim.ErrConflict)
		}
	}
	for _, m := range g.Members {
		if _, ok := s.memberships[membershipKey{m, org}]; !ok {
			return scim.Group{}, fmt.Errorf("memstore: %q: %w", m, scim.ErrUnknownMember)
		}
	}

	if id == "" {
		id = authkit.GroupID("grp_" + rand.Text())
	} else {
		delete(s.groupByName, groupKey{org, "", emailKey(s.groups[id].name)})
	}
	rec := group{
		org: org, name: g.DisplayName, externalID: g.ExternalID,
		source: authkit.SourceSCIM, created: created, modified: g.Modified,
	}
	s.groups[id] = rec
	s.groupByName[groupKey{org, "", emailKey(g.DisplayName)}] = id
	members := make(map[authkit.UserID]authkit.Source, len(g.Members))
	for _, m := range g.Members {
		members[m] = authkit.SourceSCIM
	}
	s.groupMember[id] = members
	return s.groupView(id, rec), nil
}

// DeprovisionGroup implements [scim.GroupWriter].
func (s *Store) DeprovisionGroup(ctx context.Context, org authkit.OrgID, id authkit.GroupID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	g, ok := s.groups[id]
	if !ok || g.org != org || g.source != authkit.SourceSCIM {
		return scim.ErrNotFound
	}
	delete(s.groups, id)
	delete(s.groupByName, groupKey{org, "", emailKey(g.name)})
	delete(s.groupMember, id)
	s.bindings = slices.DeleteFunc(s.bindings, func(b authkit.RoleBinding) bool {
		return b.OrgID == org && b.GroupID == id
	})
	return nil
}
