// Package memstore is an in-memory implementation of the storage interfaces
// that packages signin, scim and passkey consume. Use it in tests, and read
// it as the reference for what a real storage adapter must do.
package memstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/signin"
)

type identityKey struct {
	conn    authkit.ConnectionID
	subject string
}

type membershipKey struct {
	user authkit.UserID
	org  authkit.OrgID
}

// groupKey indexes groups by org, the connection that synced them (empty
// for SCIM's) and ASCII-folded name.
type groupKey struct {
	org  authkit.OrgID
	conn authkit.ConnectionID
	name string
}

type group struct {
	org        authkit.OrgID
	conn       authkit.ConnectionID
	name       string
	externalID string
	source     authkit.Source
	created    time.Time
	modified   time.Time
}

// Store holds orgs, users and sessions in memory. The zero value is an
// empty store ready to use. A Store is safe for concurrent use.
type Store struct {
	// Now returns the current time, for expiring pending state. Nil
	// means time.Now. Set it before first use.
	Now func() time.Time

	mu          sync.Mutex
	orgs        map[authkit.OrgID]authkit.Org
	conns       map[authkit.ConnectionID]authkit.Connection
	users       map[authkit.UserID]authkit.User
	byEmail     map[string]authkit.UserID
	identities  map[identityKey]authkit.Identity
	memberships map[membershipKey]authkit.Membership
	bindings    []authkit.RoleBinding
	groups      map[authkit.GroupID]group
	groupByName map[groupKey]authkit.GroupID
	groupMember map[authkit.GroupID]map[authkit.UserID]authkit.Source
	sessions    map[[sha256.Size]byte]signin.Session
	scimUsers   map[membershipKey]scimUser
	tokens      map[[sha256.Size]byte]authkit.OrgID
	credentials map[string]passkey.Credential
	states      map[string]state
}

type state struct {
	val     []byte
	expires time.Time
}

func (s *Store) init() {
	if s.orgs != nil {
		return
	}
	s.orgs = make(map[authkit.OrgID]authkit.Org)
	s.conns = make(map[authkit.ConnectionID]authkit.Connection)
	s.users = make(map[authkit.UserID]authkit.User)
	s.byEmail = make(map[string]authkit.UserID)
	s.identities = make(map[identityKey]authkit.Identity)
	s.memberships = make(map[membershipKey]authkit.Membership)
	s.groups = make(map[authkit.GroupID]group)
	s.groupByName = make(map[groupKey]authkit.GroupID)
	s.scimUsers = make(map[membershipKey]scimUser)
	s.tokens = make(map[[sha256.Size]byte]authkit.OrgID)
	s.credentials = make(map[string]passkey.Credential)
	s.states = make(map[string]state)
	s.groupMember = make(map[authkit.GroupID]map[authkit.UserID]authkit.Source)
	s.sessions = make(map[[sha256.Size]byte]signin.Session)
}

// emailKey folds only ASCII case, matching the core's comparison rules.
func emailKey(email string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, email)
}

// PutOrg adds or replaces an org.
func (s *Store) PutOrg(o authkit.Org) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	o.Domains = slices.Clone(o.Domains)
	s.orgs[o.ID] = o
}

// PutConnection adds or replaces a connection.
func (s *Store) PutConnection(c authkit.Connection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.conns[c.ID] = c
}

// PutUser adds or replaces a user. It returns an error if another user
// already has the email.
func (s *Store) PutUser(u authkit.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if id, ok := s.byEmail[emailKey(u.Email)]; ok && id != u.ID {
		return fmt.Errorf("memstore: email %q belongs to user %q", u.Email, id)
	}
	if old, ok := s.users[u.ID]; ok {
		delete(s.byEmail, emailKey(old.Email))
	}
	s.users[u.ID] = u
	s.byEmail[emailKey(u.Email)] = u.ID
	return nil
}

// PutMembership adds or replaces a membership.
func (s *Store) PutMembership(m authkit.Membership) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.memberships[membershipKey{m.UserID, m.OrgID}] = m
}

// Bindings returns org's role bindings, for [authkit.Permissions].
func (s *Store) Bindings(ctx context.Context, org authkit.OrgID) ([]authkit.RoleBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []authkit.RoleBinding
	for _, b := range s.bindings {
		if b.OrgID == org {
			out = append(out, b)
		}
	}
	return out, nil
}

// Principal returns user acting in org with the groups they belong to
// there, for [authkit.Permissions].
func (s *Store) Principal(ctx context.Context, org authkit.OrgID, user authkit.UserID) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	p := authkit.Principal{OrgID: org, UserID: user}
	for id, g := range s.groups {
		if _, ok := s.groupMember[id][user]; ok && g.org == org {
			p.Groups = append(p.Groups, id)
		}
	}
	slices.Sort(p.Groups)
	return p, nil
}

// PutBinding adds a role binding.
func (s *Store) PutBinding(b authkit.RoleBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.bindings, b) {
		s.bindings = append(s.bindings, b)
	}
}

// NumUsers returns the number of users in the store.
func (s *Store) NumUsers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users)
}

// GroupNames returns the sorted names of the groups user belongs to in
// org.
func (s *Store) GroupNames(user authkit.UserID, org authkit.OrgID) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for id, g := range s.groups {
		if _, ok := s.groupMember[id][user]; ok && g.org == org {
			names = append(names, g.name)
		}
	}
	slices.Sort(names)
	return names
}

// Session implements [httpauth.Sessions].
func (s *Store) Session(ctx context.Context, hash [sha256.Size]byte) (signin.Session, error) {
	if err := ctx.Err(); err != nil {
		return signin.Session{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	sess, ok := s.sessions[hash]
	if !ok {
		return signin.Session{}, httpauth.ErrNoSession
	}
	return sess, nil
}

// TouchSession implements [httpauth.Sessions].
func (s *Store) TouchSession(ctx context.Context, hash [sha256.Size]byte, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if sess, ok := s.sessions[hash]; ok {
		sess.LastSeen = at
		s.sessions[hash] = sess
	}
	return nil
}

// DeleteSession implements [httpauth.Sessions].
func (s *Store) DeleteSession(ctx context.Context, hash [sha256.Size]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	delete(s.sessions, hash)
	return nil
}

// PutState implements [httpauth.StateStore].
func (s *Store) PutState(ctx context.Context, key string, val []byte, expires time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	s.states[key] = state{val: slices.Clone(val), expires: expires}
	return nil
}

// State implements [httpauth.StateStore].
func (s *Store) State(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	st, ok := s.states[key]
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	if !ok || !now().Before(st.expires) {
		return nil, httpauth.ErrNoState
	}
	return slices.Clone(st.val), nil
}

// TakeState implements [httpauth.StateStore].
func (s *Store) TakeState(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	st, ok := s.states[key]
	delete(s.states, key)
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	if !ok || !now().Before(st.expires) {
		return nil, httpauth.ErrNoState
	}
	return st.val, nil
}

// Facts implements [signin.Store].
func (s *Store) Facts(ctx context.Context, a authkit.Assertion) (authkit.Facts, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Facts{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	c, ok := s.conns[a.ConnectionID]
	if !ok {
		return authkit.Facts{}, signin.ErrUnknownConnection
	}
	o, ok := s.orgs[c.OrgID]
	if !ok {
		return authkit.Facts{}, fmt.Errorf("memstore: connection %q names missing org %q", c.ID, c.OrgID)
	}
	o = s.orgView(o)
	f := authkit.Facts{Org: o, Connection: c}

	if id, ok := s.identities[identityKey{a.ConnectionID, a.Subject}]; ok {
		u := s.users[id.UserID]
		f.Identity, f.User = &id, &u
	} else if uid, ok := s.byEmail[emailKey(a.Email)]; ok && a.Email != "" {
		u := s.users[uid]
		f.User = &u
	}
	if f.User != nil {
		if m, ok := s.memberships[membershipKey{f.User.ID, o.ID}]; ok {
			f.Membership = &m
		}
	}
	return f, nil
}

// Apply implements [signin.Store]. Besides uniqueness, it checks that the
// user and membership the plan was based on are unchanged, so a user
// suspended between Facts and Apply is caught by the retry.
func (s *Store) Apply(ctx context.Context, p authkit.Plan) (authkit.User, error) {
	if err := ctx.Err(); err != nil {
		return authkit.User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()

	if err := s.check(p); err != nil {
		return authkit.User{}, err
	}

	// Everything below succeeds; check has ruled out every conflict.
	u := p.User
	if p.Action == authkit.ActionCreate {
		u.ID = authkit.UserID("usr_" + rand.Text())
		s.users[u.ID] = u
		s.byEmail[emailKey(u.Email)] = u.ID
	}
	if p.Action != authkit.ActionSignIn {
		id := p.Identity
		id.UserID = u.ID
		s.identities[identityKey{id.ConnectionID, id.Subject}] = id
	}
	if p.Membership != nil {
		m := *p.Membership
		m.UserID = u.ID
		s.memberships[membershipKey{u.ID, m.OrgID}] = m
		if p.Role != "" {
			s.bindings = append(s.bindings, authkit.RoleBinding{OrgID: m.OrgID, RoleID: p.Role, UserID: u.ID})
		}
	}
	if p.SyncGroups {
		s.syncGroups(u.ID, p.OrgID, p.Connection.ID, p.Groups)
	}
	return u, nil
}

func (s *Store) check(p authkit.Plan) error {
	o, okOrg := s.orgs[p.OrgID]
	c, okConn := s.conns[p.Connection.ID]
	if !okOrg || !okConn || p.Stale(s.orgView(o), c) {
		return fmt.Errorf("memstore: org or connection changed: %w", signin.ErrConflict)
	}
	switch p.Action {
	case authkit.ActionCreate:
		if _, ok := s.byEmail[emailKey(p.User.Email)]; ok {
			return fmt.Errorf("memstore: email taken: %w", signin.ErrConflict)
		}
	case authkit.ActionSignIn, authkit.ActionLink:
		if cur, ok := s.users[p.User.ID]; !ok || cur != p.User {
			return fmt.Errorf("memstore: user changed: %w", signin.ErrConflict)
		}
	default:
		return fmt.Errorf("memstore: unknown action %v", p.Action)
	}
	if p.Action != authkit.ActionSignIn {
		if _, ok := s.identities[identityKey{p.Identity.ConnectionID, p.Identity.Subject}]; ok {
			return fmt.Errorf("memstore: subject already linked: %w", signin.ErrConflict)
		}
	}
	m, member := s.memberships[membershipKey{p.User.ID, p.OrgID}]
	switch {
	case p.Membership != nil && member && p.Action != authkit.ActionCreate:
		return fmt.Errorf("memstore: membership exists: %w", signin.ErrConflict)
	case p.Membership == nil && (!member || m.Suspended):
		return fmt.Errorf("memstore: membership changed: %w", signin.ErrConflict)
	}
	return nil
}

func (s *Store) syncGroups(user authkit.UserID, org authkit.OrgID, conn authkit.ConnectionID, names []string) {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[emailKey(n)] = true
	}
	// Drop memberships synced from conn that the assertion no longer lists.
	for id, g := range s.groups {
		if g.org == org && g.conn == conn && !want[emailKey(g.name)] && s.groupMember[id][user] == authkit.SourceIDP {
			delete(s.groupMember[id], user)
		}
	}
	for _, n := range names {
		key := groupKey{org, conn, emailKey(n)}
		id, ok := s.groupByName[key]
		if !ok {
			id = authkit.GroupID("grp_" + rand.Text())
			s.groups[id] = group{org: org, conn: conn, name: n, source: authkit.SourceIDP}
			s.groupByName[key] = id
			s.groupMember[id] = make(map[authkit.UserID]authkit.Source)
		}
		if _, ok := s.groupMember[id][user]; !ok {
			s.groupMember[id][user] = authkit.SourceIDP
		}
	}
}

// DomainOrg implements [httpauth.Discovery].
func (s *Store) DomainOrg(ctx context.Context, domain string) (authkit.Org, []authkit.Connection, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Org{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	for _, o := range s.orgs {
		if !slices.ContainsFunc(o.Domains, func(d string) bool { return emailKey(d) == emailKey(domain) }) {
			continue
		}
		var conns []authkit.Connection
		for _, c := range s.conns {
			if c.OrgID == o.ID {
				conns = append(conns, c)
			}
		}
		slices.SortFunc(conns, func(a, b authkit.Connection) int { return strings.Compare(string(a.ID), string(b.ID)) })
		o = s.orgView(o)
		return o, conns, nil
	}
	return authkit.Org{}, nil, httpauth.ErrUnknownDomain
}

// Member implements [signin.Members].
func (s *Store) Member(ctx context.Context, org authkit.OrgID, user authkit.UserID) (signin.Member, error) {
	if err := ctx.Err(); err != nil {
		return signin.Member{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	o, ok := s.orgs[org]
	if !ok {
		return signin.Member{}, fmt.Errorf("memstore: org %q: %w", org, signin.ErrUnknownUser)
	}
	u, ok := s.users[user]
	if !ok {
		return signin.Member{}, fmt.Errorf("memstore: user %q: %w", user, signin.ErrUnknownUser)
	}
	m := signin.Member{Org: s.orgView(o), User: u}
	if mem, ok := s.memberships[membershipKey{user, org}]; ok {
		m.Membership = &mem
	}
	return m, nil
}

// Save implements [signin.Sessions].
func (s *Store) Save(ctx context.Context, sess signin.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if _, ok := s.sessions[sess.TokenHash]; ok {
		return errors.New("memstore: duplicate session token")
	}
	s.sessions[sess.TokenHash] = sess
	return nil
}
