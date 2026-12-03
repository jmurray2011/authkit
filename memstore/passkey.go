package memstore

import (
	"context"
	"slices"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/passkey"
)

var (
	_ passkey.Credentials      = (*Store)(nil)
	_ passkey.CredentialWriter = (*Store)(nil)
)

func cloneCredential(c passkey.Credential) passkey.Credential {
	c.ID = slices.Clone(c.ID)
	c.PublicKey = slices.Clone(c.PublicKey)
	c.Transports = slices.Clone(c.Transports)
	return c
}

// Credential implements [passkey.Credentials].
func (s *Store) Credential(ctx context.Context, id []byte) (passkey.Credential, error) {
	if err := ctx.Err(); err != nil {
		return passkey.Credential{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	c, ok := s.credentials[string(id)]
	if !ok {
		return passkey.Credential{}, passkey.ErrUnknownCredential
	}
	return cloneCredential(c), nil
}

// UserCredentials implements [passkey.Credentials].
func (s *Store) UserCredentials(ctx context.Context, user authkit.UserID) ([]passkey.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	var out []passkey.Credential
	for _, c := range s.credentials {
		if c.UserID == user {
			out = append(out, cloneCredential(c))
		}
	}
	slices.SortFunc(out, func(a, b passkey.Credential) int { return a.Created.Compare(b.Created) })
	return out, nil
}

// AddCredential implements [passkey.CredentialWriter].
func (s *Store) AddCredential(ctx context.Context, c passkey.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if _, taken := s.credentials[string(c.ID)]; taken {
		return passkey.ErrDuplicateCredential
	}
	s.credentials[string(c.ID)] = cloneCredential(c)
	return nil
}

// UpdateCredential implements [passkey.CredentialWriter].
func (s *Store) UpdateCredential(ctx context.Context, c passkey.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	cur, ok := s.credentials[string(c.ID)]
	if !ok {
		return passkey.ErrUnknownCredential
	}
	if (c.SignCount != 0 || cur.SignCount != 0) && c.SignCount <= cur.SignCount {
		return passkey.ErrCloned
	}
	cur.SignCount, cur.BackupState, cur.LastUsed = c.SignCount, c.BackupState, c.LastUsed
	s.credentials[string(c.ID)] = cur
	return nil
}
