package scim

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/jmurray2011/authkit"
)

func TestParseFilter(t *testing.T) {
	tests := []struct {
		in        string
		attr, val string
		wantErr   bool
	}{
		{`userName eq "ann@acme.com"`, "userName", "ann@acme.com", false},
		{`USERNAME EQ "x"`, "userName", "x", false},
		{`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "x"`, "userName", "x", false},
		{`externalId eq "a \"quoted\" id"`, "externalId", `a "quoted" id`, false},
		{`  userName   eq "x"  `, "userName", "x", false},
		{`userName eq x`, "", "", true},
		{`userName ne "x"`, "", "", true},
		{`userName eq "x" and active eq true`, "", "", true},
		{`emails.value eq "x"`, "", "", true},
		{`userName`, "", "", true},
		{``, "", "", true},
	}
	for _, tt := range tests {
		attr, val, err := parseFilter(tt.in, userFilterAttrs, schemaUser)
		if (err != nil) != tt.wantErr || attr != tt.attr || val != tt.val {
			t.Errorf("parseFilter(%q) = %q, %q, %v", tt.in, attr, val, err)
		}
	}
}

func ops(t *testing.T, s string) []patchOp {
	t.Helper()
	var o []patchOp
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestApplyUserPatch(t *testing.T) {
	base := User{UserName: "ann@acme.com", Email: "ann@acme.com", Active: true, ExternalID: "x", GivenName: "Ann"}
	tests := []struct {
		name    string
		ops     string
		check   func(User) bool
		wantErr bool
	}{
		{
			"path-less object", `[{"op":"replace","value":{"active":false,"displayName":"A","name":{"givenName":"B"}}}]`,
			func(u User) bool { return !u.Active && u.DisplayName == "A" && u.GivenName == "B" }, false,
		},
		{"string boolean", `[{"op":"Replace","path":"active","value":"FALSE"}]`, func(u User) bool { return !u.Active }, false},
		{
			"email by filter path", `[{"op":"add","path":"emails[type eq \"work\"].value","value":"a@acme.com"}]`,
			func(u User) bool { return u.Email == "a@acme.com" }, false,
		},
		{
			"schema-qualified path", `[{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:externalId","value":"y"}]`,
			func(u User) bool { return u.ExternalID == "y" }, false,
		},
		{"remove externalId", `[{"op":"remove","path":"externalId"}]`, func(u User) bool { return u.ExternalID == "" }, false},
		{"unknown attribute discarded", `[{"op":"add","path":"title","value":"Boss"}]`, func(u User) bool { return u == base }, false},
		// Entra ID's default mapping sends these; like other attributes
		// outside the model, they are discarded.
		{"filtered phone discarded", `[{"op":"add","path":"phoneNumbers[type eq \"work\"].value","value":"1"}]`, func(u User) bool { return u == base }, false},
		{
			"filtered addresses discarded",
			`[{"op":"Add","path":"addresses[type eq \"work\"].region","value":"US"},{"op":"Replace","path":"preferredLanguage","value":"en-US"},` +
				`{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Support"}]`,
			func(u User) bool { return u == base }, false,
		},
		{"remove filtered phone", `[{"op":"remove","path":"phoneNumbers[type eq \"fax\"].value"}]`, func(u User) bool { return u == base }, false},
		// Only an email's value is kept; other email paths cannot be honored.
		{"email sub-attribute refused", `[{"op":"replace","path":"emails[type eq \"work\"].primary","value":true}]`, nil, true},
		{"remove without path", `[{"op":"remove"}]`, nil, true},
		{"remove active", `[{"op":"remove","path":"active"}]`, nil, true},
		{"non-string userName", `[{"op":"replace","path":"userName","value":7}]`, nil, true},
		{"path-less non-object", `[{"op":"replace","value":"x"}]`, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyUserPatch(base, ops(t, tt.ops))
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.check != nil && !tt.check(got) {
				t.Errorf("result = %+v", got)
			}
		})
	}
}

func TestApplyGroupPatch(t *testing.T) {
	base := Group{DisplayName: "Eng", Members: []authkit.UserID{"a", "b"}}
	tests := []struct {
		name    string
		ops     string
		want    []authkit.UserID
		wantErr bool
	}{
		{"add dedupes", `[{"op":"add","path":"members","value":[{"value":"b"},{"value":"c"}]}]`, []authkit.UserID{"a", "b", "c"}, false},
		{"replace members", `[{"op":"replace","path":"members","value":[{"value":"c"}]}]`, []authkit.UserID{"c"}, false},
		{"remove by filter", `[{"op":"remove","path":"members[value eq \"a\"]"}]`, []authkit.UserID{"b"}, false},
		{"remove by list", `[{"op":"remove","path":"members","value":[{"value":"b"}]}]`, []authkit.UserID{"a"}, false},
		{"remove all", `[{"op":"remove","path":"members"}]`, nil, false},
		{"member without value", `[{"op":"add","path":"members","value":[{}]}]`, nil, true},
		{"add by filter path", `[{"op":"add","path":"members[value eq \"a\"]","value":"x"}]`, nil, true},
		{"remove displayName", `[{"op":"remove","path":"displayName"}]`, nil, true},
		{"unknown path", `[{"op":"replace","path":"owner","value":"x"}]`, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyGroupPatch(base, ops(t, tt.ops))
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !slices.Equal(got.Members, tt.want) {
				t.Errorf("members = %v, want %v", got.Members, tt.want)
			}
		})
	}
	if base.Members[0] != "a" || len(base.Members) != 2 {
		t.Error("applyGroupPatch mutated its input")
	}
}
