package authkit

// Permission names an action an application allows, such as
// "invoices:write". Applications define their own permissions.
type Permission string

// Role is a named set of permissions. A role with an empty OrgID is built in
// and available to every org; any other role exists only in its org.
type Role struct {
	ID          RoleID
	OrgID       OrgID
	Name        string
	Permissions []Permission
}

// RoleBinding grants a role in an org to a user, or to every member of a
// group. Exactly one of UserID and GroupID is set.
type RoleBinding struct {
	OrgID   OrgID
	RoleID  RoleID
	UserID  UserID
	GroupID GroupID
}

// Principal is a user acting in one org, with the groups they belong to
// there.
type Principal struct {
	OrgID  OrgID
	UserID UserID
	Groups []GroupID
}

// PermissionSet is a set of permissions. The zero value is an empty set.
type PermissionSet map[Permission]struct{}

// Has reports whether s contains p.
func (s PermissionSet) Has(p Permission) bool {
	_, ok := s[p]
	return ok
}

// Permissions returns the permissions p holds through bindings. Bindings for
// other orgs, bindings that name neither or both of a user and a group, and
// bindings to roles that are missing or belong to another org grant nothing.
//
// Permissions does not check membership; the caller must only pass a
// principal whose membership in the org is active.
func Permissions(p Principal, roles []Role, bindings []RoleBinding) PermissionSet {
	byID := make(map[RoleID]Role, len(roles))
	for _, r := range roles {
		if r.OrgID == "" || r.OrgID == p.OrgID {
			byID[r.ID] = r
		}
	}
	inGroup := make(map[GroupID]bool, len(p.Groups))
	for _, g := range p.Groups {
		inGroup[g] = true
	}

	set := PermissionSet{}
	for _, b := range bindings {
		if b.OrgID != p.OrgID || !b.grants(p.UserID, inGroup) {
			continue
		}
		r, ok := byID[b.RoleID]
		if !ok {
			continue
		}
		for _, perm := range r.Permissions {
			set[perm] = struct{}{}
		}
	}
	return set
}

func (b RoleBinding) grants(user UserID, inGroup map[GroupID]bool) bool {
	switch {
	case b.UserID != "" && b.GroupID != "":
		return false
	case b.UserID != "":
		return b.UserID == user
	case b.GroupID != "":
		return inGroup[b.GroupID]
	default:
		return false
	}
}
