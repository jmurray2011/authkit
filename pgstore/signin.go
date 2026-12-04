package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/signin"
)

// Facts implements [signin.Store].
func (s *Store) Facts(ctx context.Context, a authkit.Assertion) (authkit.Facts, error) {
	var c authkit.Connection
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, disabled, jit_enabled, jit_default_role, sync_groups
		FROM authkit.connections WHERE id = $1`, a.ConnectionID).
		Scan(&c.ID, &c.OrgID, &c.Disabled, &c.JIT.Enabled, &c.JIT.DefaultRole, &c.SyncGroups)
	if errors.Is(err, pgx.ErrNoRows) {
		return authkit.Facts{}, signin.ErrUnknownConnection
	}
	if err != nil {
		return authkit.Facts{}, err
	}
	o, err := org(ctx, s.pool, c.OrgID)
	if err != nil {
		return authkit.Facts{}, fmt.Errorf("pgstore: loading org %q: %w", c.OrgID, err)
	}
	f := authkit.Facts{Org: o, Connection: c}

	var u authkit.User
	err = s.pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.suspended FROM authkit.identities i JOIN authkit.users u ON u.id = i.user_id
		WHERE i.connection_id = $1 AND i.subject = $2`, a.ConnectionID, a.Subject).Scan(&u.ID, &u.Email, &u.Suspended)
	switch {
	case err == nil:
		f.Identity = &authkit.Identity{UserID: u.ID, ConnectionID: a.ConnectionID, Subject: a.Subject}
		f.User = &u
	case !errors.Is(err, pgx.ErrNoRows):
		return authkit.Facts{}, err
	case a.Email != "":
		err = s.pool.QueryRow(ctx, `SELECT id, email, suspended FROM authkit.users WHERE email_key = $1`, foldKey(a.Email)).
			Scan(&u.ID, &u.Email, &u.Suspended)
		if err == nil {
			f.User = &u
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return authkit.Facts{}, err
		}
	}
	if f.User != nil {
		m := authkit.Membership{UserID: f.User.ID, OrgID: o.ID}
		err := s.pool.QueryRow(ctx, `SELECT source, suspended FROM authkit.memberships WHERE user_id = $1 AND org_id = $2`,
			m.UserID, m.OrgID).Scan(&m.Source, &m.Suspended)
		if err == nil {
			f.Membership = &m
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return authkit.Facts{}, err
		}
	}
	return f, nil
}

// conflict marks err, or a uniqueness violation, as a signin conflict.
func conflict(what string) error {
	return fmt.Errorf("pgstore: %s: %w", what, signin.ErrConflict)
}

// Apply implements [signin.Store]. The plan is applied in one
// transaction. Besides uniqueness, it rechecks, under row locks, that the
// org, connection, user and membership the plan was based on are
// unchanged.
func (s *Store) Apply(ctx context.Context, p authkit.Plan) (authkit.User, error) {
	var out authkit.User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkDecision(ctx, tx, p); err != nil {
			return err
		}
		u, err := applyUser(ctx, tx, p)
		if err != nil {
			return err
		}
		if p.Action != authkit.ActionSignIn {
			if _, err := tx.Exec(ctx, `INSERT INTO authkit.identities (connection_id, subject, user_id) VALUES ($1, $2, $3)`,
				p.Identity.ConnectionID, p.Identity.Subject, u.ID); err != nil {
				if isUnique(err) {
					return conflict("subject already linked")
				}
				return err
			}
		}
		if err := applyMembership(ctx, tx, p, u.ID); err != nil {
			return err
		}
		if p.SyncGroups {
			if err := syncGroups(ctx, tx, p.OrgID, p.Connection.ID, u.ID, p.Groups); err != nil {
				return err
			}
		}
		out = u
		return nil
	})
	return out, err
}

// checkDecision locks the plan's connection and org rows, so changes to
// them wait for the plan, and refuses the plan if either changed since it
// was resolved.
func checkDecision(ctx context.Context, tx pgx.Tx, p authkit.Plan) error {
	var c authkit.Connection
	err := tx.QueryRow(ctx, `
		SELECT id, org_id, disabled, jit_enabled, jit_default_role, sync_groups
		FROM authkit.connections WHERE id = $1 FOR SHARE`, p.Connection.ID).
		Scan(&c.ID, &c.OrgID, &c.Disabled, &c.JIT.Enabled, &c.JIT.DefaultRole, &c.SyncGroups)
	if errors.Is(err, pgx.ErrNoRows) {
		return conflict("connection changed")
	}
	if err != nil {
		return err
	}
	var locked bool
	err = tx.QueryRow(ctx, `SELECT true FROM authkit.orgs WHERE id = $1 FOR SHARE`, p.OrgID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return conflict("org changed")
	}
	if err != nil {
		return err
	}
	o, err := org(ctx, tx, p.OrgID)
	if err != nil {
		return err
	}
	if p.Stale(o, c) {
		return conflict("org or connection changed")
	}
	return nil
}

func applyUser(ctx context.Context, tx pgx.Tx, p authkit.Plan) (authkit.User, error) {
	switch p.Action {
	case authkit.ActionCreate:
		u := p.User
		u.ID = authkit.UserID("usr_" + rand.Text())
		if _, err := tx.Exec(ctx, `INSERT INTO authkit.users (id, email, email_key, suspended) VALUES ($1, $2, $3, $4)`,
			u.ID, u.Email, foldKey(u.Email), u.Suspended); err != nil {
			if isUnique(err) {
				return authkit.User{}, conflict("email taken")
			}
			return authkit.User{}, err
		}
		return u, nil
	case authkit.ActionSignIn, authkit.ActionLink:
		var cur authkit.User
		err := tx.QueryRow(ctx, `SELECT id, email, suspended FROM authkit.users WHERE id = $1 FOR UPDATE`, p.User.ID).
			Scan(&cur.ID, &cur.Email, &cur.Suspended)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && cur != p.User) {
			return authkit.User{}, conflict("user changed")
		}
		return cur, err
	default:
		return authkit.User{}, fmt.Errorf("pgstore: unknown action %v", p.Action)
	}
}

func applyMembership(ctx context.Context, tx pgx.Tx, p authkit.Plan, user authkit.UserID) error {
	if p.Membership == nil {
		var suspended bool
		err := tx.QueryRow(ctx, `SELECT suspended FROM authkit.memberships WHERE user_id = $1 AND org_id = $2 FOR UPDATE`,
			user, p.OrgID).Scan(&suspended)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && suspended) {
			return conflict("membership changed")
		}
		return err
	}
	m := p.Membership
	if _, err := tx.Exec(ctx, `INSERT INTO authkit.memberships (user_id, org_id, source, suspended) VALUES ($1, $2, $3, $4)`,
		user, m.OrgID, m.Source, m.Suspended); err != nil {
		if isUnique(err) {
			return conflict("membership exists")
		}
		return err
	}
	if p.Role != "" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.role_bindings (org_id, role_id, user_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			m.OrgID, p.Role, user); err != nil {
			return err
		}
	}
	return nil
}

// syncGroups makes the user's group memberships in org synced from conn
// exactly names, creating conn's groups as needed. Memberships from other
// connections and sources are left alone, except those in groups synced
// before groups had a connection, which are removed.
func syncGroups(ctx context.Context, tx pgx.Tx, org authkit.OrgID, conn authkit.ConnectionID, user authkit.UserID, names []string) error {
	keys := make([]string, len(names))
	for i, n := range names {
		keys[i] = foldKey(n)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM authkit.group_members m USING authkit.groups g
		WHERE m.group_id = g.id AND g.org_id = $1 AND m.user_id = $2 AND m.source = $3
		  AND g.source = $3
		  AND (g.connection_id = '' OR (g.connection_id = $4 AND NOT (g.name_key = ANY($5))))`,
		org, user, authkit.SourceIDP, conn, keys); err != nil {
		return err
	}
	now := time.Now()
	for i, n := range names {
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.groups (id, org_id, connection_id, name, name_key, source, created, modified)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $7) ON CONFLICT (org_id, connection_id, name_key) DO NOTHING`,
			"grp_"+rand.Text(), org, conn, n, keys[i], authkit.SourceIDP, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.group_members (group_id, user_id, source)
			SELECT id, $4, $5 FROM authkit.groups WHERE org_id = $1 AND connection_id = $2 AND name_key = $3
			ON CONFLICT DO NOTHING`, org, conn, keys[i], user, authkit.SourceIDP); err != nil {
			return err
		}
	}
	return nil
}

// Save implements [signin.Sessions].
func (s *Store) Save(ctx context.Context, sess signin.Session) error {
	seen := sess.LastSeen
	if seen.IsZero() {
		seen = sess.Created
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.sessions (token_hash, user_id, org_id, method, connection_id, created, last_seen, expires)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		hash(sess.TokenHash), sess.UserID, sess.OrgID, sess.Method, sess.ConnectionID, sess.Created, seen, sess.Expires)
	if isUnique(err) {
		return errors.New("pgstore: duplicate session token")
	}
	return err
}

// Session implements [httpauth.Sessions].
func (s *Store) Session(ctx context.Context, h [sha256.Size]byte) (signin.Session, error) {
	sess := signin.Session{TokenHash: h}
	err := s.pool.QueryRow(ctx, `
		SELECT user_id, org_id, method, connection_id, created, last_seen, expires
		FROM authkit.sessions WHERE token_hash = $1`,
		hash(h)).Scan(&sess.UserID, &sess.OrgID, &sess.Method, &sess.ConnectionID, &sess.Created, &sess.LastSeen, &sess.Expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return signin.Session{}, httpauth.ErrNoSession
	}
	return sess, err
}

// TouchSession implements [httpauth.Sessions].
func (s *Store) TouchSession(ctx context.Context, h [sha256.Size]byte, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE authkit.sessions SET last_seen = $2 WHERE token_hash = $1`, hash(h), at)
	return err
}

// DeleteSession implements [httpauth.Sessions].
func (s *Store) DeleteSession(ctx context.Context, h [sha256.Size]byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM authkit.sessions WHERE token_hash = $1`, hash(h))
	return err
}

// RevokeSessions implements [scim.Revoker].
func (s *Store) RevokeSessions(ctx context.Context, org authkit.OrgID, user authkit.UserID) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM authkit.sessions WHERE org_id = $1 AND user_id = $2`, org, user)
	return err
}

// Member implements [signin.Members].
func (s *Store) Member(ctx context.Context, orgID authkit.OrgID, user authkit.UserID) (signin.Member, error) {
	o, err := org(ctx, s.pool, orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return signin.Member{}, fmt.Errorf("pgstore: org %q: %w", orgID, signin.ErrUnknownUser)
	}
	if err != nil {
		return signin.Member{}, err
	}
	m := signin.Member{Org: o, User: authkit.User{ID: user}}
	var source *string
	var suspended *bool
	err = s.pool.QueryRow(ctx, `
		SELECT u.email, u.suspended, m.source, m.suspended
		FROM authkit.users u LEFT JOIN authkit.memberships m ON m.user_id = u.id AND m.org_id = $2
		WHERE u.id = $1`, user, orgID).Scan(&m.User.Email, &m.User.Suspended, &source, &suspended)
	if errors.Is(err, pgx.ErrNoRows) {
		return signin.Member{}, fmt.Errorf("pgstore: user %q: %w", user, signin.ErrUnknownUser)
	}
	if err != nil {
		return signin.Member{}, err
	}
	if source != nil {
		m.Membership = &authkit.Membership{UserID: user, OrgID: orgID, Source: authkit.Source(*source), Suspended: *suspended}
	}
	return m, nil
}

// PutState implements [httpauth.StateStore].
func (s *Store) PutState(ctx context.Context, key string, val []byte, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.pending_state (key, val, expires) VALUES ($1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET val = $2, expires = $3`, key, val, expires)
	return err
}

// State implements [httpauth.StateStore].
func (s *Store) State(ctx context.Context, key string) ([]byte, error) {
	var val []byte
	var expires time.Time
	err := s.pool.QueryRow(ctx, `SELECT val, expires FROM authkit.pending_state WHERE key = $1`, key).
		Scan(&val, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpauth.ErrNoState
	}
	if err != nil {
		return nil, err
	}
	if !s.now().Before(expires) {
		return nil, httpauth.ErrNoState
	}
	return val, nil
}

// TakeState implements [httpauth.StateStore]. Deleting and returning in
// one statement makes the take atomic: of concurrent takers, one wins.
func (s *Store) TakeState(ctx context.Context, key string) ([]byte, error) {
	var val []byte
	var expires time.Time
	err := s.pool.QueryRow(ctx, `DELETE FROM authkit.pending_state WHERE key = $1 RETURNING val, expires`, key).
		Scan(&val, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpauth.ErrNoState
	}
	if err != nil {
		return nil, err
	}
	if !s.now().Before(expires) {
		return nil, httpauth.ErrNoState
	}
	return val, nil
}

// DomainOrg implements [httpauth.Discovery].
func (s *Store) DomainOrg(ctx context.Context, domain string) (authkit.Org, []authkit.Connection, error) {
	var id authkit.OrgID
	err := s.pool.QueryRow(ctx, `SELECT org_id FROM authkit.org_domains WHERE domain = $1`, foldKey(domain)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return authkit.Org{}, nil, httpauth.ErrUnknownDomain
	}
	if err != nil {
		return authkit.Org{}, nil, err
	}
	o, err := org(ctx, s.pool, id)
	if err != nil {
		return authkit.Org{}, nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, disabled, jit_enabled, jit_default_role, sync_groups
		FROM authkit.connections WHERE org_id = $1 ORDER BY id`, id)
	if err != nil {
		return authkit.Org{}, nil, err
	}
	conns, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (authkit.Connection, error) {
		var c authkit.Connection
		err := r.Scan(&c.ID, &c.OrgID, &c.Disabled, &c.JIT.Enabled, &c.JIT.DefaultRole, &c.SyncGroups)
		return c, err
	})
	return o, conns, err
}
