// Package signin carries out single sign-on. It turns a verified assertion
// into stored records and a session, using [authkit.Resolve] to decide what
// to do.
//
// Storage is reached through two small interfaces, [Store] and [Sessions],
// which adapters implement. Package memstore is an in-memory reference
// implementation.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jmurray2011/authkit"
)

// DefaultTTL is how long a session lasts when [Service.TTL] is zero.
const DefaultTTL = 12 * time.Hour

// Errors that [Store] implementations return, wrapped or bare.
var (
	// ErrUnknownConnection reports that an assertion names a connection the
	// store does not have.
	ErrUnknownConnection = errors.New("signin: unknown connection")
	// ErrUnknownUser reports that a user or org does not exist.
	ErrUnknownUser = errors.New("signin: unknown user or org")
	// ErrConflict reports that the store changed between Facts and Apply,
	// for example because two first sign-ins for the same user raced. The
	// store must have applied none of the plan.
	ErrConflict = errors.New("signin: conflicting concurrent change")
)

// Store loads the facts for an assertion and applies the resulting plan.
type Store interface {
	// Facts returns the state that [authkit.Resolve] needs to decide on a.
	Facts(ctx context.Context, a authkit.Assertion) (authkit.Facts, error)
	// Apply records everything p asks for, atomically, and returns the
	// signed-in user with its ID assigned. If a uniqueness rule would be
	// broken (a taken email, an already linked subject, an existing
	// membership), Apply changes nothing and returns an error wrapping
	// [ErrConflict].
	Apply(ctx context.Context, p authkit.Plan) (authkit.User, error)
}

// Members loads a user and their membership in an org, for sign-ins that
// identify the user directly (see [Service.Admit]).
type Members interface {
	// Member returns an error wrapping ErrUnknownUser if the org or the
	// user does not exist. A user with no membership is not an error:
	// Member.Membership is then nil.
	Member(ctx context.Context, org authkit.OrgID, user authkit.UserID) (Member, error)
}

// Member is a user as seen from one org.
type Member struct {
	Org        authkit.Org
	User       authkit.User
	Membership *authkit.Membership
}

// Sessions stores new sessions.
type Sessions interface {
	Save(ctx context.Context, s Session) error
}

// Session is a signed-in user's session in one org. It holds a hash of the
// session token, never the token itself, so a leaked session table cannot
// be replayed.
type Session struct {
	TokenHash [sha256.Size]byte
	UserID    authkit.UserID
	OrgID     authkit.OrgID
	Method    authkit.Method
	// ConnectionID is the SSO connection used, if Method is MethodSSO.
	ConnectionID authkit.ConnectionID
	Created      time.Time
	// LastSeen is when the session was last used; it starts at Created.
	// httpauth keeps it current when its IdleTTL is set.
	LastSeen time.Time
	Expires  time.Time
}

// HashToken returns the hash under which the session for token is stored.
func HashToken(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}

// Service completes sign-ins. Sessions must be set, Store for SSO and
// Members for [Service.Admit]; the other fields have useful zero values.
type Service struct {
	Store    Store
	Sessions Sessions
	Members  Members
	// TTL is how long new sessions last. Zero means DefaultTTL.
	TTL time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// Complete signs in the user behind a, which a protocol adapter has already
// verified. It returns the new session and its token, which the caller hands
// to the browser, typically in a cookie.
//
// Refusals from [authkit.Resolve] are returned unchanged, so callers can
// test for them with [errors.Is]. If the store reports [ErrConflict],
// Complete reloads the facts and tries once more.
func (s *Service) Complete(ctx context.Context, a authkit.Assertion) (Session, string, error) {
	u, orgID, err := s.apply(ctx, a)
	if errors.Is(err, ErrConflict) {
		u, orgID, err = s.apply(ctx, a)
	}
	if err != nil {
		return Session{}, "", err
	}
	return s.start(ctx, u.ID, orgID, authkit.MethodSSO, a.ConnectionID)
}

// Admit signs in a user already identified by method m, such as by a
// verified passkey, to org. [authkit.Admit] decides whether they may: the
// org's policy must allow m, and the user needs an active membership.
// Refusals are returned unchanged, for testing with [errors.Is].
func (s *Service) Admit(ctx context.Context, org authkit.OrgID, user authkit.UserID, m authkit.Method) (Session, string, error) {
	mem, err := s.Members.Member(ctx, org, user)
	if err != nil {
		return Session{}, "", fmt.Errorf("signin: loading member: %w", err)
	}
	if err := authkit.Admit(mem.Org, mem.User, mem.Membership, m); err != nil {
		return Session{}, "", err
	}
	return s.start(ctx, user, org, m, "")
}

func (s *Service) apply(ctx context.Context, a authkit.Assertion) (authkit.User, authkit.OrgID, error) {
	f, err := s.Store.Facts(ctx, a)
	if err != nil {
		return authkit.User{}, "", fmt.Errorf("signin: loading facts: %w", err)
	}
	if err := f.Org.Policy.Allow(authkit.MethodSSO); err != nil {
		return authkit.User{}, "", err
	}
	p, err := authkit.Resolve(a, f)
	if err != nil {
		return authkit.User{}, "", err
	}
	u, err := s.Store.Apply(ctx, p)
	if err != nil {
		return authkit.User{}, "", fmt.Errorf("signin: applying %v plan: %w", p.Action, err)
	}
	if u.ID == "" {
		return authkit.User{}, "", errors.New("signin: store returned a user without an ID")
	}
	return u, p.OrgID, nil
}

func (s *Service) start(ctx context.Context, user authkit.UserID, org authkit.OrgID, m authkit.Method, conn authkit.ConnectionID) (Session, string, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	created := now()
	token := rand.Text()
	sess := Session{
		TokenHash:    HashToken(token),
		UserID:       user,
		OrgID:        org,
		Method:       m,
		ConnectionID: conn,
		Created:      created,
		LastSeen:     created,
		Expires:      created.Add(ttl),
	}
	if err := s.Sessions.Save(ctx, sess); err != nil {
		return Session{}, "", fmt.Errorf("signin: saving session: %w", err)
	}
	return sess, token, nil
}
