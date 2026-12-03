package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jmurray2011/authkit"
)

// SCIM schema and message URNs.
const (
	schemaUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaList       = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaError      = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaPatch      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaSPConfig   = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaResType    = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema     = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	contentType      = "application/scim+json"
	typeInvalidValue = "invalidValue"
	typeInvalidPath  = "invalidPath"
	typeInvalidSyn   = "invalidSyntax"
	typeInvalidFilt  = "invalidFilter"
	typeUniqueness   = "uniqueness"
	typeTooMany      = "tooMany"
	typeNoTarget     = "noTarget"
)

// flexBool accepts a JSON boolean or the strings "true" and "false" in any
// case. Microsoft Entra ID sends "True" and "False".
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	var v bool
	if err := json.Unmarshal(data, &v); err == nil {
		*b = flexBool(v)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("%s is not a boolean", data)
	}
	switch {
	case equalFoldASCII(s, "true"):
		*b = true
	case equalFoldASCII(s, "false"):
		*b = false
	default:
		return fmt.Errorf("%q is not a boolean", s)
	}
	return nil
}

type wireName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type wireEmail struct {
	Value   string    `json:"value"`
	Type    string    `json:"type,omitempty"`
	Primary *flexBool `json:"primary,omitempty"`
}

type wireMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created"`
	LastModified string `json:"lastModified"`
	Location     string `json:"location,omitempty"`
}

type wireUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	DisplayName string      `json:"displayName,omitempty"`
	Name        *wireName   `json:"name,omitempty"`
	Emails      []wireEmail `json:"emails,omitempty"`
	Active      *flexBool   `json:"active,omitempty"`
	Meta        *wireMeta   `json:"meta,omitempty"`
}

type wireMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

type wireGroup struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id,omitempty"`
	ExternalID  string       `json:"externalId,omitempty"`
	DisplayName string       `json:"displayName"`
	Members     []wireMember `json:"members,omitempty"`
	Meta        *wireMeta    `json:"meta,omitempty"`
}

type wireList struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

type wireError struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// badRequest is a client error with its SCIM error type.
type badRequest struct {
	scimType string
	detail   string
}

func (e badRequest) Error() string { return e.detail }

func badf(scimType, format string, args ...any) error {
	return badRequest{scimType: scimType, detail: fmt.Sprintf(format, args...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the status is already sent
}

func writeError(w http.ResponseWriter, status int, scimType, detail string) {
	writeJSON(w, status, wireError{
		Schemas:  []string{schemaError},
		Status:   strconv.Itoa(status),
		ScimType: scimType,
		Detail:   detail,
	})
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (s *Server) userJSON(u User) wireUser {
	active := flexBool(u.Active)
	out := wireUser{
		Schemas:     []string{schemaUser},
		ID:          string(u.ID),
		ExternalID:  u.ExternalID,
		UserName:    u.UserName,
		DisplayName: u.DisplayName,
		Active:      &active,
		Meta: &wireMeta{
			ResourceType: "User",
			Created:      timestamp(u.Created),
			LastModified: timestamp(u.Modified),
			Location:     s.location("Users", string(u.ID)),
		},
	}
	if u.GivenName != "" || u.FamilyName != "" {
		out.Name = &wireName{GivenName: u.GivenName, FamilyName: u.FamilyName}
	}
	if u.Email != "" {
		primary := flexBool(true)
		out.Emails = []wireEmail{{Value: u.Email, Type: "work", Primary: &primary}}
	}
	return out
}

func (s *Server) groupJSON(g Group, withMembers bool) wireGroup {
	out := wireGroup{
		Schemas:     []string{schemaGroup},
		ID:          string(g.ID),
		ExternalID:  g.ExternalID,
		DisplayName: g.DisplayName,
		Meta: &wireMeta{
			ResourceType: "Group",
			Created:      timestamp(g.Created),
			LastModified: timestamp(g.Modified),
			Location:     s.location("Groups", string(g.ID)),
		},
	}
	if withMembers {
		for _, m := range g.Members {
			out.Members = append(out.Members, wireMember{Value: string(m), Ref: s.location("Users", string(m))})
		}
	}
	return out
}

func (s *Server) location(kind, id string) string {
	if s.BaseURL == "" {
		return ""
	}
	return strings.TrimSuffix(s.BaseURL, "/") + "/" + kind + "/" + id
}

// fromWireUser converts a client's user into a User, defaulting active to
// true as RFC 7643 does.
func fromWireUser(in wireUser) User {
	u := User{
		ExternalID:  in.ExternalID,
		UserName:    in.UserName,
		DisplayName: in.DisplayName,
		Email:       primaryEmail(in.Emails),
		Active:      in.Active == nil || bool(*in.Active),
	}
	if in.Name != nil {
		u.GivenName, u.FamilyName = in.Name.GivenName, in.Name.FamilyName
	}
	return u
}

// primaryEmail picks the primary email, else the first work email, else
// the first email.
func primaryEmail(emails []wireEmail) string {
	for _, e := range emails {
		if e.Primary != nil && bool(*e.Primary) {
			return e.Value
		}
	}
	for _, e := range emails {
		if strings.EqualFold(e.Type, "work") {
			return e.Value
		}
	}
	if len(emails) > 0 {
		return emails[0].Value
	}
	return ""
}

func fromWireGroup(in wireGroup) Group {
	g := Group{ExternalID: in.ExternalID, DisplayName: in.DisplayName}
	for _, m := range in.Members {
		g.Members = append(g.Members, authkit.UserID(m.Value))
	}
	return g
}

func splitAuth(h string) (scheme, credentials string, ok bool) {
	scheme, credentials, ok = strings.Cut(h, " ")
	return scheme, strings.TrimSpace(credentials), ok
}

// equalFoldASCII reports whether s and t are equal under ASCII case
// folding, never folding non-ASCII runes (see package authkit).
func equalFoldASCII(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := range len(s) {
		if lowerASCII(s[i]) != lowerASCII(t[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
