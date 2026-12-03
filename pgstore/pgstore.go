// Package pgstore stores authkit's data in PostgreSQL 15 or newer. It
// implements every storage interface that packages signin, httpauth, scim
// and passkey consume, and passes package storetest's conformance suite.
//
// All tables live in the "authkit" schema, created by [Migrate], so they
// never collide with an application's own.
//
//	pool, err := pgxpool.New(ctx, dsn)
//	if err := pgstore.Migrate(ctx, pool); err != nil { ... }
//	st := pgstore.New(pool)
//
// Expired sessions and pending state are refused when read but stay in
// their tables until [Store.DeleteExpired] removes them; call it
// periodically.
package pgstore

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/scim"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationLock is the advisory lock key held while migrating, so
// instances starting together migrate one at a time.
const migrationLock = 0x6175_7468_6b69_74 // "authkit"

// Migrate brings the authkit schema up to date. It is safe to call from
// every instance on startup.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(files)
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(migrationLock)); err != nil {
			return fmt.Errorf("pgstore: locking for migration: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			CREATE SCHEMA IF NOT EXISTS authkit;
			CREATE TABLE IF NOT EXISTS authkit.schema_migrations (
				version int PRIMARY KEY,
				applied timestamptz NOT NULL DEFAULT now()
			)`); err != nil {
			return fmt.Errorf("pgstore: creating schema: %w", err)
		}
		for _, f := range files {
			version, err := strconv.Atoi(strings.SplitN(strings.TrimPrefix(f, "migrations/"), "_", 2)[0])
			if err != nil {
				return fmt.Errorf("pgstore: migration %s has no version: %w", f, err)
			}
			var done bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authkit.schema_migrations WHERE version = $1)`, version).Scan(&done); err != nil {
				return err
			}
			if done {
				continue
			}
			sql, err := migrations.ReadFile(f)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("pgstore: applying %s: %w", f, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO authkit.schema_migrations (version) VALUES ($1)`, version); err != nil {
				return err
			}
		}
		return nil
	})
}

// Store is a PostgreSQL-backed store. Create one with [New]. A Store is
// safe for concurrent use.
type Store struct {
	pool *pgxpool.Pool
	// Now returns the current time, for expiring pending state and
	// sessions. Nil means time.Now.
	Now func() time.Time
}

// New returns a Store using pool. Call [Migrate] first.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// DeleteExpired removes sessions and pending state that have expired.
func (s *Store) DeleteExpired(ctx context.Context) error {
	now := s.now()
	if _, err := s.pool.Exec(ctx, `DELETE FROM authkit.sessions WHERE expires <= $1`, now); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM authkit.pending_state WHERE expires <= $1`, now)
	return err
}

// foldKey folds ASCII case only, matching package authkit's comparisons.
func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// isUnique reports whether err is a unique-constraint violation.
func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// ErrDomainTaken is returned by [Store.PutOrg] when another org has
// already verified one of the domains.
var ErrDomainTaken = errors.New("pgstore: domain verified by another org")

// PutOrg creates or replaces an org and its verified domains.
func (s *Store) PutOrg(ctx context.Context, o authkit.Org) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.orgs (id, require_sso, scim) VALUES ($1, $2, $3)
			ON CONFLICT (id) DO UPDATE SET require_sso = $2, scim = $3`,
			o.ID, o.Policy.RequireSSO, o.Policy.SCIM); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authkit.org_domains WHERE org_id = $1`, o.ID); err != nil {
			return err
		}
		for _, d := range o.Domains {
			if _, err := tx.Exec(ctx, `INSERT INTO authkit.org_domains (domain, org_id) VALUES ($1, $2)`, foldKey(d), o.ID); err != nil {
				if isUnique(err) {
					return fmt.Errorf("%w: %s", ErrDomainTaken, d)
				}
				return err
			}
		}
		return nil
	})
}

// PutConnection creates or replaces a connection.
func (s *Store) PutConnection(ctx context.Context, c authkit.Connection) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.connections (id, org_id, disabled, jit_enabled, jit_default_role, sync_groups)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET org_id = $2, disabled = $3, jit_enabled = $4, jit_default_role = $5, sync_groups = $6`,
		c.ID, c.OrgID, c.Disabled, c.JIT.Enabled, c.JIT.DefaultRole, c.SyncGroups)
	return err
}

// ErrEmailTaken is returned by [Store.PutUser] when another user has the
// email.
var ErrEmailTaken = errors.New("pgstore: email belongs to another user")

// PutUser creates or replaces a user.
func (s *Store) PutUser(ctx context.Context, u authkit.User) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.users (id, email, email_key, suspended) VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET email = $2, email_key = $3, suspended = $4`,
		u.ID, u.Email, foldKey(u.Email), u.Suspended)
	if isUnique(err) {
		return fmt.Errorf("%w: %s", ErrEmailTaken, u.Email)
	}
	return err
}

// PutMembership creates or replaces a membership.
func (s *Store) PutMembership(ctx context.Context, m authkit.Membership) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.memberships (user_id, org_id, source, suspended) VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id, org_id) DO UPDATE SET source = $3, suspended = $4`,
		m.UserID, m.OrgID, m.Source, m.Suspended)
	return err
}

// PutSCIMToken registers a SCIM bearer token for org. Only its hash is
// stored. A token makes the org SCIM-owned, so the org row is locked as
// for any other change to the org.
func (s *Store) PutSCIMToken(ctx context.Context, org authkit.OrgID, token string) error {
	h := scim.HashToken(token)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT FROM authkit.orgs WHERE id = $1 FOR UPDATE`, org); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO authkit.scim_tokens (token_hash, org_id) VALUES ($1, $2)
			ON CONFLICT (token_hash) DO UPDATE SET org_id = $2`, h[:], org)
		return err
	})
}

// DeleteSCIMToken revokes a SCIM bearer token.
func (s *Store) DeleteSCIMToken(ctx context.Context, token string) error {
	h := scim.HashToken(token)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			SELECT FROM authkit.orgs WHERE id = (SELECT org_id FROM authkit.scim_tokens WHERE token_hash = $1)
			FOR UPDATE`, h[:]); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM authkit.scim_tokens WHERE token_hash = $1`, h[:])
		return err
	})
}

// PutBinding adds a role binding; adding one that exists does nothing.
func (s *Store) PutBinding(ctx context.Context, b authkit.RoleBinding) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO authkit.role_bindings (org_id, role_id, user_id, group_id)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''))
		ON CONFLICT DO NOTHING`, b.OrgID, b.RoleID, string(b.UserID), string(b.GroupID))
	return err
}

// Bindings returns org's role bindings, for [authkit.Permissions].
func (s *Store) Bindings(ctx context.Context, org authkit.OrgID) ([]authkit.RoleBinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT role_id, coalesce(user_id, ''), coalesce(group_id, '')
		FROM authkit.role_bindings WHERE org_id = $1 ORDER BY role_id, user_id, group_id`, org)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (authkit.RoleBinding, error) {
		b := authkit.RoleBinding{OrgID: org}
		err := r.Scan(&b.RoleID, &b.UserID, &b.GroupID)
		return b, err
	})
}

// Principal returns user acting in org with the groups they belong to
// there, for [authkit.Permissions].
func (s *Store) Principal(ctx context.Context, org authkit.OrgID, user authkit.UserID) (authkit.Principal, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT g.id FROM authkit.group_members m JOIN authkit.groups g ON g.id = m.group_id
		WHERE g.org_id = $1 AND m.user_id = $2 ORDER BY g.id`, org, user)
	if err != nil {
		return authkit.Principal{}, err
	}
	groups, err := pgx.CollectRows(rows, pgx.RowTo[authkit.GroupID])
	if err != nil {
		return authkit.Principal{}, err
	}
	return authkit.Principal{OrgID: org, UserID: user, Groups: groups}, nil
}

// querier is what a pool and a transaction have in common.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// org loads an org with its verified domains, or pgx.ErrNoRows. An org
// that holds a SCIM token is SCIM-owned whatever its stored policy says.
func org(ctx context.Context, q querier, id authkit.OrgID) (authkit.Org, error) {
	o := authkit.Org{ID: id}
	err := q.QueryRow(ctx, `
		SELECT o.require_sso,
		       o.scim OR EXISTS (SELECT 1 FROM authkit.scim_tokens t WHERE t.org_id = o.id),
		       coalesce(array_agg(d.domain ORDER BY d.domain) FILTER (WHERE d.domain IS NOT NULL), '{}')
		FROM authkit.orgs o LEFT JOIN authkit.org_domains d ON d.org_id = o.id
		WHERE o.id = $1 GROUP BY o.id`, id).Scan(&o.Policy.RequireSSO, &o.Policy.SCIM, &o.Domains)
	return o, err
}

func hash(h [sha256.Size]byte) []byte { return h[:] }
