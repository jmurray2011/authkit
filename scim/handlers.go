package scim

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jmurray2011/authkit"
)

// fail writes err as a SCIM error response.
func fail(w http.ResponseWriter, err error) {
	var br badRequest
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &br):
		writeError(w, http.StatusBadRequest, br.scimType, br.detail)
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "", "request body too large")
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "", "resource not found")
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, typeUniqueness, "conflicts with an existing resource")
	case errors.Is(err, ErrUnknownMember):
		writeError(w, http.StatusBadRequest, typeInvalidValue, "group member is not a user in this organization")
	default:
		writeError(w, http.StatusInternalServerError, "", "internal error")
	}
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return badf(typeInvalidSyn, "request body is not valid JSON: %v", err)
	}
	return nil
}

// query reads paging and filter parameters.
func query(r *http.Request, org authkit.OrgID, allowed map[string]string, schema string) (Query, error) {
	q := Query{OrgID: org, StartIndex: 1, Count: DefaultCount}
	v := r.URL.Query()
	if f := v.Get("filter"); f != "" {
		attr, value, err := parseFilter(f, allowed, schema)
		if err != nil {
			return Query{}, err
		}
		q.Attr, q.Value = attr, value
	}
	if s := v.Get("startIndex"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return Query{}, badf(typeInvalidValue, "startIndex must be an integer")
		}
		q.StartIndex = max(n, 1) // RFC 7644: values below 1 mean 1
	}
	if s := v.Get("count"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return Query{}, badf(typeInvalidValue, "count must be an integer")
		}
		q.Count = min(max(n, 0), MaxCount)
	}
	return q, nil
}

func list(w http.ResponseWriter, q Query, total int, resources []any) {
	if resources == nil {
		resources = []any{}
	}
	writeJSON(w, http.StatusOK, wireList{
		Schemas:      []string{schemaList},
		TotalResults: total,
		StartIndex:   q.StartIndex,
		ItemsPerPage: len(resources),
		Resources:    resources,
	})
}

// validUser checks what the trust model needs: a userName, and an email
// in one of the org's verified domains. The userName serves as the email
// when no email is given and it is one.
func validUser(u *User, org authkit.Org) error {
	if strings.TrimSpace(u.UserName) == "" {
		return badf(typeInvalidValue, "userName is required")
	}
	if u.Email == "" && org.ControlsEmail(u.UserName) {
		u.Email = u.UserName
	}
	if !org.ControlsEmail(u.Email) {
		return badf(typeInvalidValue, "email %q is not in a domain verified by this organization", u.Email)
	}
	return nil
}

func (s *Server) lookupUser(r *http.Request, org authkit.OrgID) (User, error) {
	us, _, err := s.Directory.Users(r.Context(), Query{OrgID: org, ID: r.PathValue("id"), StartIndex: 1, Count: 1})
	if err != nil {
		return User{}, err
	}
	if len(us) == 0 {
		return User{}, ErrNotFound
	}
	return us[0], nil
}

func (s *Server) lookupGroup(r *http.Request, org authkit.OrgID) (Group, error) {
	gs, _, err := s.Directory.Groups(r.Context(), Query{OrgID: org, ID: r.PathValue("id"), StartIndex: 1, Count: 1})
	if err != nil {
		return Group{}, err
	}
	if len(gs) == 0 {
		return Group{}, ErrNotFound
	}
	return gs[0], nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	q, err := query(r, org.ID, userFilterAttrs, schemaUser)
	if err != nil {
		fail(w, err)
		return
	}
	us, total, err := s.Directory.Users(r.Context(), q)
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]any, 0, len(us))
	for _, u := range us {
		out = append(out, s.userJSON(u))
	}
	list(w, q, total, out)
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	u, err := s.lookupUser(r, org.ID)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.userJSON(u))
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var in wireUser
	if err := decode(r, &in); err != nil {
		fail(w, err)
		return
	}
	u := fromWireUser(in)
	if err := validUser(&u, org); err != nil {
		fail(w, err)
		return
	}
	u.Modified = s.now()
	stored, err := s.Users.ProvisionUser(r.Context(), org.ID, u)
	if err != nil {
		fail(w, err)
		return
	}
	// Creating can adopt a user who already signed in.
	if !stored.Active {
		if err := s.Sessions.RevokeSessions(r.Context(), org.ID, stored.ID); err != nil {
			fail(w, err)
			return
		}
	}
	if loc := s.location("Users", string(stored.ID)); loc != "" {
		w.Header().Set("Location", loc)
	}
	writeJSON(w, http.StatusCreated, s.userJSON(stored))
}

func (s *Server) replaceUser(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var in wireUser
	if err := decode(r, &in); err != nil {
		fail(w, err)
		return
	}
	u := fromWireUser(in)
	u.ID = authkit.UserID(r.PathValue("id"))
	s.storeUser(w, r, org, u)
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var req patchRequest
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := checkPatch(req); err != nil {
		fail(w, err)
		return
	}
	cur, err := s.lookupUser(r, org.ID)
	if err != nil {
		fail(w, err)
		return
	}
	u, err := applyUserPatch(cur, req.Operations)
	if err != nil {
		fail(w, err)
		return
	}
	s.storeUser(w, r, org, u)
}

// storeUser validates and replaces u, then revokes the user's sessions in
// the org if u is inactive.
func (s *Server) storeUser(w http.ResponseWriter, r *http.Request, org authkit.Org, u User) {
	if err := validUser(&u, org); err != nil {
		fail(w, err)
		return
	}
	u.Modified = s.now()
	stored, err := s.Users.ProvisionUser(r.Context(), org.ID, u)
	if err != nil {
		fail(w, err)
		return
	}
	if !stored.Active {
		if err := s.Sessions.RevokeSessions(r.Context(), org.ID, stored.ID); err != nil {
			fail(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, s.userJSON(stored))
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	id := authkit.UserID(r.PathValue("id"))
	// Revoke first: once the user is deprovisioned, a retry finds nothing
	// and could not revoke what a failed attempt left behind.
	if err := s.Sessions.RevokeSessions(r.Context(), org.ID, id); err != nil {
		fail(w, err)
		return
	}
	if err := s.Users.DeprovisionUser(r.Context(), org.ID, id); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	q, err := query(r, org.ID, groupFilterAttrs, schemaGroup)
	if err != nil {
		fail(w, err)
		return
	}
	gs, total, err := s.Directory.Groups(r.Context(), q)
	if err != nil {
		fail(w, err)
		return
	}
	withMembers := !excludesMembers(r)
	out := make([]any, 0, len(gs))
	for _, g := range gs {
		out = append(out, s.groupJSON(g, withMembers))
	}
	list(w, q, total, out)
}

// excludesMembers reports whether the client asked to leave members out,
// as Entra ID does when looking groups up.
func excludesMembers(r *http.Request) bool {
	for a := range strings.SplitSeq(r.URL.Query().Get("excludedAttributes"), ",") {
		if equalFoldASCII(strings.TrimSpace(a), "members") {
			return true
		}
	}
	return false
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	g, err := s.lookupGroup(r, org.ID)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.groupJSON(g, !excludesMembers(r)))
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var in wireGroup
	if err := decode(r, &in); err != nil {
		fail(w, err)
		return
	}
	g := fromWireGroup(in)
	if strings.TrimSpace(g.DisplayName) == "" {
		fail(w, badf(typeInvalidValue, "displayName is required"))
		return
	}
	g.Modified = s.now()
	stored, err := s.Groups.ProvisionGroup(r.Context(), org.ID, g)
	if err != nil {
		fail(w, err)
		return
	}
	if loc := s.location("Groups", string(stored.ID)); loc != "" {
		w.Header().Set("Location", loc)
	}
	writeJSON(w, http.StatusCreated, s.groupJSON(stored, true))
}

func (s *Server) replaceGroup(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var in wireGroup
	if err := decode(r, &in); err != nil {
		fail(w, err)
		return
	}
	g := fromWireGroup(in)
	g.ID = authkit.GroupID(r.PathValue("id"))
	s.storeGroup(w, r, org, g)
}

func (s *Server) patchGroup(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	var req patchRequest
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := checkPatch(req); err != nil {
		fail(w, err)
		return
	}
	cur, err := s.lookupGroup(r, org.ID)
	if err != nil {
		fail(w, err)
		return
	}
	g, err := applyGroupPatch(cur, req.Operations)
	if err != nil {
		fail(w, err)
		return
	}
	s.storeGroup(w, r, org, g)
}

func (s *Server) storeGroup(w http.ResponseWriter, r *http.Request, org authkit.Org, g Group) {
	if strings.TrimSpace(g.DisplayName) == "" {
		fail(w, badf(typeInvalidValue, "displayName is required"))
		return
	}
	g.Modified = s.now()
	stored, err := s.Groups.ProvisionGroup(r.Context(), org.ID, g)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.groupJSON(stored, !excludesMembers(r)))
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request, org authkit.Org) {
	if err := s.Groups.DeprovisionGroup(r.Context(), org.ID, authkit.GroupID(r.PathValue("id"))); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) serviceProviderConfig(w http.ResponseWriter, _ *http.Request, _ authkit.Org) {
	type supported struct {
		Supported bool `json:"supported"`
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemas":        []string{schemaSPConfig},
		"patch":          supported{true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": MaxCount},
		"changePassword": supported{false},
		"sort":           supported{false},
		"etag":           supported{false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer token",
			"description": "A per-organization bearer token.", "primary": true,
		}},
	})
}

func (s *Server) resourceTypes(w http.ResponseWriter, _ *http.Request, _ authkit.Org) {
	q := Query{StartIndex: 1}
	list(w, q, 2, []any{
		map[string]any{"schemas": []string{schemaResType}, "id": "User", "name": "User", "endpoint": "/Users", "schema": schemaUser},
		map[string]any{"schemas": []string{schemaResType}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": schemaGroup},
	})
}

func (s *Server) schemas(w http.ResponseWriter, _ *http.Request, _ authkit.Org) {
	q := Query{StartIndex: 1}
	list(w, q, 2, []any{
		map[string]any{"schemas": []string{schemaSchema}, "id": schemaUser, "name": "User"},
		map[string]any{"schemas": []string{schemaSchema}, "id": schemaGroup, "name": "Group"},
	})
}
