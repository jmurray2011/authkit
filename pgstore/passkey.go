package pgstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/passkey"
)

const credentialColumns = `id, user_id, public_key, sign_count, backup_eligible, backup_state, transports, aaguid, created, last_used`

func scanCredential(r pgx.CollectableRow) (passkey.Credential, error) {
	var c passkey.Credential
	var count int64
	var aaguid []byte
	if err := r.Scan(&c.ID, &c.UserID, &c.PublicKey, &count, &c.BackupEligible, &c.BackupState,
		&c.Transports, &aaguid, &c.Created, &c.LastUsed); err != nil {
		return passkey.Credential{}, err
	}
	c.SignCount = uint32(count) // stored from a uint32, so it fits
	copy(c.AAGUID[:], aaguid)
	return c, nil
}

// Credential implements [passkey.Credentials].
func (s *Store) Credential(ctx context.Context, id []byte) (passkey.Credential, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+credentialColumns+` FROM authkit.passkey_credentials WHERE id = $1`, id)
	if err != nil {
		return passkey.Credential{}, err
	}
	c, err := pgx.CollectExactlyOneRow(rows, scanCredential)
	if errors.Is(err, pgx.ErrNoRows) {
		return passkey.Credential{}, passkey.ErrUnknownCredential
	}
	return c, err
}

// UserCredentials implements [passkey.Credentials].
func (s *Store) UserCredentials(ctx context.Context, user authkit.UserID) ([]passkey.Credential, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+credentialColumns+` FROM authkit.passkey_credentials
		WHERE user_id = $1 ORDER BY created, id`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCredential)
}

// AddCredential implements [passkey.CredentialWriter].
func (s *Store) AddCredential(ctx context.Context, c passkey.Credential) error {
	transports := c.Transports
	if transports == nil {
		transports = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO authkit.passkey_credentials (`+credentialColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		c.ID, c.UserID, c.PublicKey, int64(c.SignCount), c.BackupEligible, c.BackupState,
		transports, c.AAGUID[:], c.Created, c.LastUsed)
	if isUnique(err) {
		return passkey.ErrDuplicateCredential
	}
	return err
}

// UpdateCredential implements [passkey.CredentialWriter]. Only the sign
// count, backup state and last use change.
func (s *Store) UpdateCredential(ctx context.Context, c passkey.Credential) error {
	tag, err := s.pool.Exec(ctx, `UPDATE authkit.passkey_credentials
		SET sign_count = $2, backup_state = $3, last_used = $4
		WHERE id = $1 AND (sign_count < $2 OR (sign_count = 0 AND $2 = 0))`,
		c.ID, int64(c.SignCount), c.BackupState, c.LastUsed)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 0 {
		return nil
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM authkit.passkey_credentials WHERE id = $1)`, c.ID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return passkey.ErrUnknownCredential
	}
	return passkey.ErrCloned
}
