package scim_test

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jmurray2011/authkit"
)

// TestEntraRequestSequence replays, in order, the requests Microsoft Entra
// ID's provisioning service sent to this server in a live test, scrubbed in
// testdata/entra-requests.jsonl: test connection, provisioning on demand,
// a sync cycle, a disabled user, and an email change. Placeholders such as
// {user:ann} stand for IDs the server assigns on creation.
func TestEntraRequestSequence(t *testing.T) {
	e := setup(t)
	// Ann signed in just in time before provisioning began, so Entra's
	// first POST must adopt her rather than create a second user.
	jit := authkit.User{ID: "usr_ann_jit", Email: "ann@acme.com"}
	if err := e.st.PutUser(jit); err != nil {
		t.Fatal(err)
	}
	e.st.PutMembership(authkit.Membership{UserID: jit.ID, OrgID: acme, Source: authkit.SourceJIT})

	raw, err := os.ReadFile("testdata/entra-requests.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	resolve := func(s string) string {
		for k, v := range ids {
			s = strings.ReplaceAll(s, k, v)
		}
		return s
	}
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		n := i + 1
		var rec struct {
			Method, Path, Query, Body string
			Status                    int
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		path := resolve(rec.Path)
		if rec.Query != "" {
			path += "?" + rec.Query
		}
		res := e.do(rec.Method, path, acmeToken, resolve(rec.Body))
		if res.status != rec.Status {
			t.Fatalf("request %d: %s %s = %d, want %d; body %v", n, rec.Method, path, res.status, rec.Status, res.body)
		}
		if rec.Method == http.MethodPost {
			switch rec.Path {
			case "/Users":
				ids["{user:"+res.str("externalId")+"}"] = res.str("id")
			case "/Groups":
				ids["{group:"+res.str("displayName")+"}"] = res.str("id")
			}
		}
	}
	ann, bob := ids["{user:ann}"], ids["{user:bob}"]
	if authkit.UserID(ann) != jit.ID {
		t.Errorf("Entra's POST for ann created %q, want the JIT user %q adopted", ann, jit.ID)
	}
	if a := e.do("GET", "/Users/"+ann, acmeToken, "").must(t, http.StatusOK); a.body["active"] != false {
		t.Errorf("ann active = %v, want false after Entra disabled her", a.body["active"])
	}
	b := e.do("GET", "/Users/"+bob, acmeToken, "").must(t, http.StatusOK)
	if b.body["active"] != true {
		t.Errorf("bob active = %v, want true after Entra re-enabled him", b.body["active"])
	}
	if emails, _ := b.body["emails"].([]any); len(emails) != 1 || emails[0].(map[string]any)["value"] != "bob@acme.com" {
		t.Errorf("bob emails = %v, want bob@acme.com restored", b.body["emails"])
	}
	g := e.do("GET", "/Groups/"+ids["{group:acme-eng}"], acmeToken, "").must(t, http.StatusOK)
	members, _ := g.body["members"].([]any)
	if len(members) != 1 || members[0].(map[string]any)["value"] != ann {
		t.Errorf("acme-eng members = %v, want only ann", g.body["members"])
	}
}
