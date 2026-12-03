package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/scim"
)

// Org implements [scim.Tokens].
func (s *Store) Org(ctx context.Context, h [sha256.Size]byte) (authkit.Org, error) {
	var id authkit.OrgID
	err := s.pool.QueryRow(ctx, `SELECT org_id FROM authkit.scim_tokens WHERE token_hash = $1`, hash(h)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return authkit.Org{}, scim.ErrUnauthorized
	}
	if err != nil {
		return authkit.Org{}, err
	}
	return org(ctx, s.pool, id)
}

// page converts a query's 1-based start and count to OFFSET and LIMIT.
func page(q scim.Query) (offset, limit int) {
	return max(q.StartIndex-1, 0), max(q.Count, 0)
}

const userColumns = `
	s.user_id, s.external_id, s.user_name, s.display_name, s.given_name, s.family_name,
	u.email, NOT m.suspended, s.created, s.modified`

const userFrom = `
	FROM authkit.scim_users s
	JOIN authkit.users u ON u.id = s.user_id
	JOIN authkit.memberships m ON m.user_id = s.user_id AND m.org_id = s.org_id`

func scanUser(r pgx.CollectableRow) (scim.User, error) {
	var u scim.User
	err := r.Scan(&u.ID, &u.ExternalID, &u.UserName, &u.DisplayName, &u.GivenName, &u.FamilyName,
		&u.Email, &u.Active, &u.Created, &u.Modified)
	return u, err
}

// userFilter returns the WHERE clause and arguments for q.
func userFilter(q scim.Query) (string, []any, error) {
	where, args := ` WHERE s.org_id = $1`, []any{q.OrgID}
	if q.ID != "" {
		args = append(args, q.ID)
		where += fmt.Sprintf(` AND s.user_id = $%d`, len(args))
	}
	switch q.Attr {
	case "":
	case "userName":
		args = append(args, foldKey(q.Value))
		where += fmt.Sprintf(` AND s.user_name_key = $%d`, len(args))
	case "externalId":
		args = append(args, q.Value)
		where += fmt.Sprintf(` AND s.external_id = $%d`, len(args))
	default:
		return "", nil, fmt.Errorf("pgstore: cannot filter users on %q", q.Attr)
	}
	return where, args, nil
}

// Users implements [scim.Directory].
func (s *Store) Users(ctx context.Context, q scim.Query) ([]scim.User, int, error) {
	where, args, err := userFilter(q)
	if err != nil {
		return nil, 0, err
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+userFrom+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset, limit := page(q)
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+userFrom+where+
		fmt.Sprintf(` ORDER BY s.created, s.user_id OFFSET %d LIMIT %d`, offset, limit), args...)
	if err != nil {
		return nil, 0, err
	}
	us, err := pgx.CollectRows(rows, scanUser)
	return us, total, err
}

func userByID(ctx context.Context, q querier, org authkit.OrgID, id authkit.UserID) (scim.User, error) {
	rows, err := q.Query(ctx, `SELECT `+userColumns+userFrom+` WHERE s.org_id = $1 AND s.user_id = $2`, org, id)
	if err != nil {
		return scim.User{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanUser)
}

// ProvisionUser implements [scim.UserWriter].
func (s *Store) ProvisionUser(ctx context.Context, org authkit.OrgID, u scim.User) (scim.User, error) {
	var out scim.User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id, created := u.ID, u.Modified
		if id == "" {
			err := tx.QueryRow(ctx, `SELECT id FROM authkit.users WHERE email_key = $1 FOR UPDATE`, foldKey(u.Email)).Scan(&id)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				id = authkit.UserID("usr_" + rand.Text())
				if _, err := tx.Exec(ctx, `INSERT INTO authkit.users (id, email, email_key) VALUES ($1, $2, $3)`,
					id, u.Email, foldKey(u.Email)); err != nil {
					if isUnique(err) {
						return fmt.Errorf("pgstore: email taken: %w", scim.ErrConflict)
					}
					return err
				}
			case err != nil:
				return err
			default: // adopt the global user, unless already provisioned here
				var managed bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authkit.scim_users WHERE user_id = $1 AND org_id = $2)`,
					id, org).Scan(&managed); err != nil {
					return err
				}
				if managed {
					return fmt.Errorf("pgstore: user already provisioned: %w", scim.ErrConflict)
				}
			}
		} else {
			err := tx.QueryRow(ctx, `SELECT created FROM authkit.scim_users WHERE user_id = $1 AND org_id = $2 FOR UPDATE`,
				id, org).Scan(&created)
			if errors.Is(err, pgx.ErrNoRows) {
				return scim.ErrNotFound
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE authkit.users SET email = $2, email_key = $3 WHERE id = $1`,
				id, u.Email, foldKey(u.Email)); err != nil {
				if isUnique(err) {
					return fmt.Errorf("pgstore: email taken: %w", scim.ErrConflict)
				}
				return err
			}
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.memberships (user_id, org_id, source, suspended) VALUES ($1, $2, $3, $4)
			ON CONFLICT (user_id, org_id) DO UPDATE SET source = $3, suspended = $4`,
			id, org, authkit.SourceSCIM, !u.Active); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.scim_users
				(user_id, org_id, external_id, user_name, user_name_key, display_name, given_name, family_name, created, modified)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (user_id, org_id) DO UPDATE SET
				external_id = $3, user_name = $4, user_name_key = $5, display_name = $6,
				given_name = $7, family_name = $8, modified = $10`,
			id, org, u.ExternalID, u.UserName, foldKey(u.UserName), u.DisplayName, u.GivenName, u.FamilyName,
			created, u.Modified); err != nil {
			if isUnique(err) {
				return fmt.Errorf("pgstore: userName taken: %w", scim.ErrConflict)
			}
			return err
		}
		var err error
		out, err = userByID(ctx, tx, org, id)
		return err
	})
	return out, err
}

// DeprovisionUser implements [scim.UserWriter]. The global user remains,
// with any memberships in other orgs.
func (s *Store) DeprovisionUser(ctx context.Context, org authkit.OrgID, id authkit.UserID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM authkit.scim_users WHERE user_id = $1 AND org_id = $2`, id, org)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return scim.ErrNotFound
		}
		for _, q := range []string{
			`DELETE FROM authkit.memberships WHERE user_id = $1 AND org_id = $2`,
			`DELETE FROM authkit.group_members m USING authkit.groups g
			 WHERE m.group_id = g.id AND m.user_id = $1 AND g.org_id = $2`,
			`DELETE FROM authkit.role_bindings WHERE user_id = $1 AND org_id = $2`,
		} {
			if _, err := tx.Exec(ctx, q, id, org); err != nil {
				return err
			}
		}
		return nil
	})
}

const groupColumns = `g.id, g.external_id, g.name, g.created, g.modified`

func scanGroup(r pgx.CollectableRow) (scim.Group, error) {
	var g scim.Group
	err := r.Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.Created, &g.Modified)
	return g, err
}

// Groups implements [scim.Directory]. Only groups SCIM created are
// visible; groups synced from sign-in assertions are not SCIM's to manage.
func (s *Store) Groups(ctx context.Context, q scim.Query) ([]scim.Group, int, error) {
	where, args := ` FROM authkit.groups g WHERE g.org_id = $1 AND g.source = $2`, []any{q.OrgID, authkit.SourceSCIM}
	if q.ID != "" {
		args = append(args, q.ID)
		where += fmt.Sprintf(` AND g.id = $%d`, len(args))
	}
	switch q.Attr {
	case "":
	case "displayName":
		args = append(args, foldKey(q.Value))
		where += fmt.Sprintf(` AND g.name_key = $%d`, len(args))
	case "externalId":
		args = append(args, q.Value)
		where += fmt.Sprintf(` AND g.external_id = $%d`, len(args))
	default:
		return nil, 0, fmt.Errorf("pgstore: cannot filter groups on %q", q.Attr)
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset, limit := page(q)
	rows, err := s.pool.Query(ctx, `SELECT `+groupColumns+where+
		fmt.Sprintf(` ORDER BY g.created, g.id OFFSET %d LIMIT %d`, offset, limit), args...)
	if err != nil {
		return nil, 0, err
	}
	gs, err := pgx.CollectRows(rows, scanGroup)
	if err != nil {
		return nil, 0, err
	}
	if err := members(ctx, s.pool, gs); err != nil {
		return nil, 0, err
	}
	return gs, total, nil
}

// members fills in the members of gs.
func members(ctx context.Context, q querier, gs []scim.Group) error {
	if len(gs) == 0 {
		return nil
	}
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = string(g.ID)
	}
	rows, err := q.Query(ctx, `SELECT group_id, user_id FROM authkit.group_members WHERE group_id = ANY($1) ORDER BY user_id`, ids)
	if err != nil {
		return err
	}
	type pair struct {
		group authkit.GroupID
		user  authkit.UserID
	}
	pairs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		err := r.Scan(&p.group, &p.user)
		return p, err
	})
	if err != nil {
		return err
	}
	for i := range gs {
		gs[i].Members = []authkit.UserID{}
		for _, p := range pairs {
			if p.group == gs[i].ID {
				gs[i].Members = append(gs[i].Members, p.user)
			}
		}
	}
	return nil
}

// ProvisionGroup implements [scim.GroupWriter].
func (s *Store) ProvisionGroup(ctx context.Context, org authkit.OrgID, g scim.Group) (scim.Group, error) {
	var out scim.Group
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		id, created := g.ID, g.Modified
		if id != "" {
			err := tx.QueryRow(ctx, `SELECT created FROM authkit.groups WHERE id = $1 AND org_id = $2 AND source = $3 FOR UPDATE`,
				id, org, authkit.SourceSCIM).Scan(&created)
			if errors.Is(err, pgx.ErrNoRows) {
				return scim.ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		uniq := slices.Compact(slices.Sorted(slices.Values(g.Members)))
		ids := make([]string, len(uniq))
		for i, m := range uniq {
			ids[i] = string(m)
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM authkit.memberships WHERE org_id = $1 AND user_id = ANY($2)`,
			org, ids).Scan(&n); err != nil {
			return err
		}
		if n != len(ids) {
			return scim.ErrUnknownMember
		}

		// A SCIM group's name is unique in the org, synced groups included.
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authkit.groups WHERE org_id = $1 AND name_key = $2 AND id <> $3)`,
			org, foldKey(g.DisplayName), id).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return fmt.Errorf("pgstore: displayName taken: %w", scim.ErrConflict)
		}

		var err error
		if id == "" {
			id = authkit.GroupID("grp_" + rand.Text())
			_, err = tx.Exec(ctx, `
				INSERT INTO authkit.groups (id, org_id, name, name_key, external_id, source, created, modified)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
				id, org, g.DisplayName, foldKey(g.DisplayName), g.ExternalID, authkit.SourceSCIM, g.Modified)
		} else {
			_, err = tx.Exec(ctx, `UPDATE authkit.groups SET name = $2, name_key = $3, external_id = $4, modified = $5 WHERE id = $1`,
				id, g.DisplayName, foldKey(g.DisplayName), g.ExternalID, g.Modified)
		}
		if isUnique(err) {
			return fmt.Errorf("pgstore: displayName taken: %w", scim.ErrConflict)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM authkit.group_members WHERE group_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO authkit.group_members (group_id, user_id, source) SELECT $1, unnest($2::text[]), $3`,
			id, ids, authkit.SourceSCIM); err != nil {
			return err
		}
		out = scim.Group{ID: id, ExternalID: g.ExternalID, DisplayName: g.DisplayName, Created: created, Modified: g.Modified}
		gs := []scim.Group{out}
		if err := members(ctx, tx, gs); err != nil {
			return err
		}
		out = gs[0]
		return nil
	})
	return out, err
}

// DeprovisionGroup implements [scim.GroupWriter]. Its members and role
// bindings go with it.
func (s *Store) DeprovisionGroup(ctx context.Context, org authkit.OrgID, id authkit.GroupID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM authkit.groups WHERE id = $1 AND org_id = $2 AND source = $3`,
		id, org, authkit.SourceSCIM)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return scim.ErrNotFound
	}
	return nil
}
