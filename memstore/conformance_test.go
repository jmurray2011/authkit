package memstore_test

import (
	"context"
	"testing"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/storetest"
)

// seeder adapts memstore's context-free admin methods to storetest.Seeder.
type seeder struct{ *memstore.Store }

func (s seeder) PutOrg(_ context.Context, o authkit.Org) error {
	s.Store.PutOrg(o)
	return nil
}

func (s seeder) PutConnection(_ context.Context, c authkit.Connection) error {
	s.Store.PutConnection(c)
	return nil
}

func (s seeder) PutUser(_ context.Context, u authkit.User) error { return s.Store.PutUser(u) }

func (s seeder) PutMembership(_ context.Context, m authkit.Membership) error {
	s.Store.PutMembership(m)
	return nil
}

func (s seeder) PutSCIMToken(_ context.Context, org authkit.OrgID, token string) error {
	s.Store.PutSCIMToken(org, token)
	return nil
}

func (s seeder) PutBinding(_ context.Context, b authkit.RoleBinding) error {
	s.Store.PutBinding(b)
	return nil
}

func TestConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) storetest.Store { return seeder{&memstore.Store{}} })
}
