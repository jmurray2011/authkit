package authkit_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/jmurray2011/authkit"
)

func TestPermissions(t *testing.T) {
	roles := []authkit.Role{
		{ID: "viewer", Permissions: []authkit.Permission{"invoices:read"}},
		{ID: "billing", OrgID: org, Permissions: []authkit.Permission{"invoices:read", "invoices:write"}},
		{ID: "owner", OrgID: "org_other", Permissions: []authkit.Permission{"org:delete"}},
	}
	p := authkit.Principal{OrgID: org, UserID: uid, Groups: []authkit.GroupID{"grp_finance"}}

	tests := []struct {
		name     string
		bindings []authkit.RoleBinding
		want     []authkit.Permission
	}{
		{
			name:     "no bindings",
			bindings: nil,
			want:     nil,
		},
		{
			name:     "built-in role bound to user",
			bindings: []authkit.RoleBinding{{OrgID: org, RoleID: "viewer", UserID: uid}},
			want:     []authkit.Permission{"invoices:read"},
		},
		{
			name:     "org role bound through group",
			bindings: []authkit.RoleBinding{{OrgID: org, RoleID: "billing", GroupID: "grp_finance"}},
			want:     []authkit.Permission{"invoices:read", "invoices:write"},
		},
		{
			name: "bindings for others grant nothing",
			bindings: []authkit.RoleBinding{
				{OrgID: org, RoleID: "billing", UserID: "usr_2"},
				{OrgID: org, RoleID: "billing", GroupID: "grp_sales"},
				{OrgID: "org_other", RoleID: "viewer", UserID: uid},
			},
			want: nil,
		},
		{
			name:     "role of another org grants nothing",
			bindings: []authkit.RoleBinding{{OrgID: org, RoleID: "owner", UserID: uid}},
			want:     nil,
		},
		{
			name:     "missing role grants nothing",
			bindings: []authkit.RoleBinding{{OrgID: org, RoleID: "ghost", UserID: uid}},
			want:     nil,
		},
		{
			name: "malformed bindings grant nothing",
			bindings: []authkit.RoleBinding{
				{OrgID: org, RoleID: "viewer"},
				{OrgID: org, RoleID: "viewer", UserID: uid, GroupID: "grp_finance"},
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := slices.Sorted(maps.Keys(authkit.Permissions(p, roles, tt.bindings)))
			if !slices.Equal(got, tt.want) {
				t.Errorf("Permissions() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPermissionSetZeroValue(t *testing.T) {
	var s authkit.PermissionSet
	if s.Has("anything") {
		t.Error("zero PermissionSet has a permission")
	}
}
