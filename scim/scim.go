// Package scim is a SCIM 2.0 server (RFC 7643 and RFC 7644) for Users and
// Groups, so an identity provider such as Okta or Microsoft Entra ID can
// provision and deprovision an org's users.
//
// Each bearer token belongs to one org, and every request is confined to
// that org. An org may provision only users whose email is in one of its
// verified domains: users are global, and without that rule one tenant's
// provider could rewrite another tenant's users.
//
// Deactivating a user (active set to false) suspends their membership in
// the org and revokes their sessions there. Deleting a user removes the
// membership. Neither touches the user's memberships in other orgs.
//
// Supported: create, read, replace, PATCH and delete of Users and Groups;
// filters of the form `attr eq "value"` on userName, externalId and
// displayName; pagination. Not supported: bulk operations, sorting, ETags,
// password changes, the attributes parameter (full resources are returned,
// though excludedAttributes=members is honored), and enterprise extension
// attributes, which are accepted and discarded, as are any other unknown
// attributes.
package scim

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jmurray2011/authkit"
)

// Errors that storage implementations return, wrapped or bare.
var (
	// ErrUnauthorized reports an unknown or revoked token.
	ErrUnauthorized = errors.New("scim: unknown token")
	// ErrNotFound reports that no resource has the ID in this org.
	ErrNotFound = errors.New("scim: resource not found")
	// ErrConflict reports a clash with an existing resource, such as a
	// taken userName or email.
	ErrConflict = errors.New("scim: conflicts with an existing resource")
	// ErrUnknownMember reports a group member who is not a member of the
	// org.
	ErrUnknownMember = errors.New("scim: group member is not in this org")
)

// User is a provisioned user as an org sees them: a global user plus their
// membership in the org.
type User struct {
	ID          authkit.UserID
	ExternalID  string
	UserName    string
	DisplayName string
	GivenName   string
	FamilyName  string
	// Email is the user's email, which identifies the global user.
	Email string
	// Active is false while the membership is suspended.
	Active   bool
	Created  time.Time
	Modified time.Time
}

// Group is a provisioned group within an org.
type Group struct {
	ID          authkit.GroupID
	ExternalID  string
	DisplayName string
	Members     []authkit.UserID
	Created     time.Time
	Modified    time.Time
}

// Query selects provisioned resources within one org.
type Query struct {
	OrgID authkit.OrgID
	// ID, if set, selects the one resource with that ID.
	ID string
	// Attr and Value, if set, select resources whose attribute equals
	// Value. Attr is "userName", "externalId" or "displayName"; userName
	// and displayName compare case-insensitively (ASCII only).
	Attr  string
	Value string
	// StartIndex is the 1-based index of the first result; Count is the
	// most results to return.
	StartIndex int
	Count      int
}

// Directory reads an org's provisioned users and groups. Both methods
// return one page of matches, in a stable order, and the total number of
// matches.
type Directory interface {
	Users(ctx context.Context, q Query) ([]User, int, error)
	Groups(ctx context.Context, q Query) ([]Group, int, error)
}

// UserWriter records provisioned users.
type UserWriter interface {
	// ProvisionUser creates u when u.ID is empty and replaces the user with
	// u.ID otherwise, returning the stored user. Creating adopts an
	// existing global user with the same email, unless that user is
	// already provisioned in the org. A taken email or userName is an
	// ErrConflict; replacing an unknown ID is an ErrNotFound. u.Modified
	// carries the time of the change; a new user's Created equals it.
	ProvisionUser(ctx context.Context, org authkit.OrgID, u User) (User, error)
	// DeprovisionUser removes the user's membership in org, their place in
	// the org's groups, and their role bindings there.
	DeprovisionUser(ctx context.Context, org authkit.OrgID, id authkit.UserID) error
}

// GroupWriter records provisioned groups.
type GroupWriter interface {
	// ProvisionGroup creates g when g.ID is empty and replaces the group with
	// g.ID otherwise, members included. Members must belong to the org
	// (ErrUnknownMember); display names are unique in the org
	// (ErrConflict).
	ProvisionGroup(ctx context.Context, org authkit.OrgID, g Group) (Group, error)
	// DeprovisionGroup removes the group and its role bindings.
	DeprovisionGroup(ctx context.Context, org authkit.OrgID, id authkit.GroupID) error
}

// Tokens finds the org a bearer token belongs to, by the token's hash
// (see [HashToken]). It returns ErrUnauthorized for unknown tokens.
type Tokens interface {
	Org(ctx context.Context, tokenHash [sha256.Size]byte) (authkit.Org, error)
}

// Revoker ends a user's sessions in an org.
type Revoker interface {
	RevokeSessions(ctx context.Context, org authkit.OrgID, user authkit.UserID) error
}

// HashToken returns the hash under which a SCIM token is stored. Store
// hashes, never tokens.
func HashToken(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}

// Paging limits.
const (
	DefaultCount = 100
	MaxCount     = 1000
	// MaxBodySize bounds request bodies.
	MaxBodySize = 1 << 20
)

// Server serves the SCIM API. Mount it under the SCIM base path, for
// example with http.StripPrefix("/scim/v2", srv). All fields but BaseURL
// and Now are required.
type Server struct {
	Tokens    Tokens
	Directory Directory
	Users     UserWriter
	Groups    GroupWriter
	Sessions  Revoker
	// BaseURL is the absolute URL the server is mounted at, used for
	// meta.location, such as "https://app.example/scim/v2".
	BaseURL string
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time

	once sync.Once
	mux  *http.ServeMux
}

// ServeHTTP implements [http.Handler].
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.once.Do(s.routes)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /ServiceProviderConfig", s.authed(s.serviceProviderConfig))
	m.HandleFunc("GET /ResourceTypes", s.authed(s.resourceTypes))
	m.HandleFunc("GET /Schemas", s.authed(s.schemas))

	m.HandleFunc("GET /Users", s.authed(s.listUsers))
	m.HandleFunc("POST /Users", s.authed(s.createUser))
	m.HandleFunc("GET /Users/{id}", s.authed(s.getUser))
	m.HandleFunc("PUT /Users/{id}", s.authed(s.replaceUser))
	m.HandleFunc("PATCH /Users/{id}", s.authed(s.patchUser))
	m.HandleFunc("DELETE /Users/{id}", s.authed(s.deleteUser))

	m.HandleFunc("GET /Groups", s.authed(s.listGroups))
	m.HandleFunc("POST /Groups", s.authed(s.createGroup))
	m.HandleFunc("GET /Groups/{id}", s.authed(s.getGroup))
	m.HandleFunc("PUT /Groups/{id}", s.authed(s.replaceGroup))
	m.HandleFunc("PATCH /Groups/{id}", s.authed(s.patchGroup))
	m.HandleFunc("DELETE /Groups/{id}", s.authed(s.deleteGroup))

	m.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "", "no such endpoint")
	})
	s.mux = m
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// handler is a request handler confined to one org.
type handler func(w http.ResponseWriter, r *http.Request, org authkit.Org)

// authed resolves the bearer token to an org before calling h.
func (s *Server) authed(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearer(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
			writeError(w, http.StatusUnauthorized, "", "missing bearer token")
			return
		}
		org, err := s.Tokens.Org(r.Context(), HashToken(token))
		if errors.Is(err, ErrUnauthorized) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="scim", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "", "invalid bearer token")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "", "token lookup failed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBodySize)
		h(w, r, org)
	}
}

func bearer(r *http.Request) (string, bool) {
	scheme, token, ok := splitAuth(r.Header.Get("Authorization"))
	if !ok || !equalFoldASCII(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}
