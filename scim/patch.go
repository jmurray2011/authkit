package scim

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/jmurray2011/authkit"
)

type patchRequest struct {
	Schemas    []string  `json:"schemas"`
	Operations []patchOp `json:"Operations"`
}

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// maxPatchOps bounds the operations in one PATCH request.
const maxPatchOps = 1000

// opKind normalizes an operation name; Entra ID sends "Replace" and "Add".
func opKind(op string) (string, error) {
	switch k := strings.ToLower(op); k {
	case "add", "replace", "remove":
		return k, nil
	default:
		return "", badf(typeInvalidSyn, "unknown PATCH op %q", op)
	}
}

func checkPatch(req patchRequest) error {
	if !slices.Contains(req.Schemas, schemaPatch) {
		return badf(typeInvalidSyn, "request is not a PatchOp")
	}
	if len(req.Operations) == 0 {
		return badf(typeInvalidSyn, "PatchOp has no operations")
	}
	if len(req.Operations) > maxPatchOps {
		return badf(typeTooMany, "PatchOp has more than %d operations", maxPatchOps)
	}
	return nil
}

// normPath lower-cases a path and drops a core schema URN prefix.
func normPath(path, schema string) string {
	p := strings.ToLower(strings.TrimSpace(path))
	return strings.TrimPrefix(p, strings.ToLower(schema)+":")
}

// applyUserPatch applies PATCH operations to u. Attributes outside the
// model, such as title or the enterprise extension, are discarded, as on
// create.
func applyUserPatch(u User, ops []patchOp) (User, error) {
	for _, o := range ops {
		kind, err := opKind(o.Op)
		if err != nil {
			return User{}, err
		}
		path := normPath(o.Path, schemaUser)
		if path == "" {
			if kind == "remove" {
				return User{}, badf(typeNoTarget, "remove needs a path")
			}
			var attrs map[string]json.RawMessage
			if err := json.Unmarshal(o.Value, &attrs); err != nil {
				return User{}, badf(typeInvalidValue, "value of a path-less %s must be an object", kind)
			}
			for k, v := range attrs {
				if err := setUserAttr(&u, strings.ToLower(k), v); err != nil {
					return User{}, err
				}
			}
			continue
		}
		if kind == "remove" {
			if err := removeUserAttr(&u, path); err != nil {
				return User{}, err
			}
			continue
		}
		if err := setUserAttr(&u, path, o.Value); err != nil {
			return User{}, err
		}
	}
	return u, nil
}

func setUserAttr(u *User, path string, v json.RawMessage) error {
	str := func(dst *string) error {
		if err := json.Unmarshal(v, dst); err != nil {
			return badf(typeInvalidValue, "%s must be a string", path)
		}
		return nil
	}
	switch {
	case path == "active":
		var b flexBool
		if err := json.Unmarshal(v, &b); err != nil {
			return badf(typeInvalidValue, "active: %v", err)
		}
		u.Active = bool(b)
	case path == "username":
		return str(&u.UserName)
	case path == "externalid":
		return str(&u.ExternalID)
	case path == "displayname":
		return str(&u.DisplayName)
	case path == "name.givenname":
		return str(&u.GivenName)
	case path == "name.familyname":
		return str(&u.FamilyName)
	case path == "name":
		var n wireName
		if err := json.Unmarshal(v, &n); err != nil {
			return badf(typeInvalidValue, "name must be an object")
		}
		u.GivenName, u.FamilyName = n.GivenName, n.FamilyName
	case path == "emails":
		var es []wireEmail
		if err := json.Unmarshal(v, &es); err != nil {
			return badf(typeInvalidValue, "emails must be a list")
		}
		if e := primaryEmail(es); e != "" {
			u.Email = e
		}
	case strings.HasPrefix(path, "emails[") && strings.HasSuffix(path, "].value"):
		// Entra ID: emails[type eq "work"].value. Only one email is
		// kept, so whichever filter is given selects it.
		return str(&u.Email)
	case strings.HasPrefix(path, "emails["):
		// Only an email's value is kept, so other email paths cannot be
		// honored.
		return badf(typeInvalidPath, "unsupported path %q", path)
	}
	// Anything else is an attribute outside the model, filtered or not,
	// such as Entra ID's addresses[type eq "work"].region: discarded.
	return nil
}

func removeUserAttr(u *User, path string) error {
	switch path {
	case "externalid":
		u.ExternalID = ""
	case "displayname":
		u.DisplayName = ""
	case "name.givenname":
		u.GivenName = ""
	case "name.familyname":
		u.FamilyName = ""
	case "name":
		u.GivenName, u.FamilyName = "", ""
	case "active", "username", "emails":
		return badf(typeInvalidValue, "%s cannot be removed", path)
	}
	return nil
}

// applyGroupPatch applies PATCH operations to g, leaving the caller's
// member slice untouched.
func applyGroupPatch(g Group, ops []patchOp) (Group, error) {
	g.Members = slices.Clone(g.Members)
	for _, o := range ops {
		kind, err := opKind(o.Op)
		if err != nil {
			return Group{}, err
		}
		path := normPath(o.Path, schemaGroup)
		switch {
		case path == "":
			if kind == "remove" {
				return Group{}, badf(typeNoTarget, "remove needs a path")
			}
			var attrs map[string]json.RawMessage
			if err := json.Unmarshal(o.Value, &attrs); err != nil {
				return Group{}, badf(typeInvalidValue, "value of a path-less %s must be an object", kind)
			}
			for k, v := range attrs {
				if err := setGroupAttr(&g, kind, strings.ToLower(k), v); err != nil {
					return Group{}, err
				}
			}
		case path == "members" && kind == "remove":
			// Entra ID removes members by value list; with no value,
			// every member goes.
			if len(o.Value) == 0 || string(o.Value) == "null" {
				g.Members = nil
				continue
			}
			ids, err := memberIDs(o.Value)
			if err != nil {
				return Group{}, err
			}
			g.Members = slices.DeleteFunc(g.Members, func(m authkit.UserID) bool { return slices.Contains(ids, m) })
		case strings.HasPrefix(path, "members[") && kind == "remove":
			// Okta: members[value eq "id"].
			id, err := memberFilter(o.Path)
			if err != nil {
				return Group{}, err
			}
			g.Members = slices.DeleteFunc(g.Members, func(m authkit.UserID) bool { return m == id })
		case kind == "remove":
			switch path {
			case "externalid":
				g.ExternalID = ""
			case "displayname":
				return Group{}, badf(typeInvalidValue, "displayName cannot be removed")
			default:
				return Group{}, badf(typeInvalidPath, "unsupported path %q", o.Path)
			}
		default:
			if err := setGroupAttr(&g, kind, path, o.Value); err != nil {
				return Group{}, err
			}
		}
	}
	return g, nil
}

func setGroupAttr(g *Group, kind, path string, v json.RawMessage) error {
	switch path {
	case "displayname":
		if err := json.Unmarshal(v, &g.DisplayName); err != nil {
			return badf(typeInvalidValue, "displayName must be a string")
		}
	case "externalid":
		if err := json.Unmarshal(v, &g.ExternalID); err != nil {
			return badf(typeInvalidValue, "externalId must be a string")
		}
	case "members":
		ids, err := memberIDs(v)
		if err != nil {
			return err
		}
		if kind == "replace" {
			g.Members = nil
		}
		seen := make(map[authkit.UserID]bool, len(g.Members)+len(ids))
		for _, id := range g.Members {
			seen[id] = true
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				g.Members = append(g.Members, id)
			}
		}
	case "id", "schemas", "meta":
		// Okta echoes these in path-less replaces; they are read-only.
	default:
		return badf(typeInvalidPath, "unsupported path %q", path)
	}
	return nil
}

func memberIDs(v json.RawMessage) ([]authkit.UserID, error) {
	var ms []wireMember
	if err := json.Unmarshal(v, &ms); err != nil {
		return nil, badf(typeInvalidValue, "members must be a list of {\"value\": id}")
	}
	ids := make([]authkit.UserID, 0, len(ms))
	for _, m := range ms {
		if m.Value == "" {
			return nil, badf(typeInvalidValue, "member has no value")
		}
		ids = append(ids, authkit.UserID(m.Value))
	}
	return ids, nil
}

// memberFilter extracts the ID from members[value eq "id"].
func memberFilter(path string) (authkit.UserID, error) {
	inner, ok := strings.CutPrefix(strings.TrimSpace(path), "members[")
	if !ok {
		inner, ok = strings.CutPrefix(strings.TrimSpace(path), "Members[")
	}
	inner, ok2 := strings.CutSuffix(inner, "]")
	if !ok || !ok2 {
		return "", badf(typeInvalidPath, "unsupported path %q", path)
	}
	attr, value, err := parseFilter(inner, map[string]string{"value": "value"}, "")
	if err != nil || attr != "value" {
		return "", badf(typeInvalidPath, "unsupported path %q", path)
	}
	return authkit.UserID(value), nil
}
