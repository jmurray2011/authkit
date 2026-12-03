package scim_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/scim"
	"github.com/jmurray2011/authkit/signin"
)

const (
	acme      authkit.OrgID = "org_acme"
	other     authkit.OrgID = "org_other"
	acmeToken               = "tok-acme"
	otherTok                = "tok-other"
	base                    = "https://app.example/scim/v2"
)

var epoch = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

type env struct {
	t   *testing.T
	st  *memstore.Store
	srv *httptest.Server
	// failRevoke makes session revocation fail, as a store outage would.
	failRevoke atomic.Bool
}

// RevokeSessions implements [scim.Revoker] over the store, failing while
// failRevoke is set.
func (e *env) RevokeSessions(ctx context.Context, org authkit.OrgID, user authkit.UserID) error {
	if e.failRevoke.Load() {
		return errors.New("session store unavailable")
	}
	return e.st.RevokeSessions(ctx, org, user)
}

func setup(t *testing.T) *env {
	t.Helper()
	st := &memstore.Store{}
	st.PutOrg(authkit.Org{ID: acme, Domains: []string{"acme.com"}, Policy: authkit.Policy{SCIM: true}})
	st.PutOrg(authkit.Org{ID: other, Domains: []string{"other.example"}, Policy: authkit.Policy{SCIM: true}})
	st.PutSCIMToken(acme, acmeToken)
	st.PutSCIMToken(other, otherTok)
	e := &env{t: t, st: st}
	var mu sync.Mutex
	tick := epoch
	s := &scim.Server{
		Tokens: st, Directory: st, Users: st, Groups: st, Sessions: e,
		BaseURL: base,
		// Each call is a second later, so creation order is stable.
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			tick = tick.Add(time.Second)
			return tick
		},
	}
	e.srv = httptest.NewServer(http.StripPrefix("/scim/v2", s))
	t.Cleanup(e.srv.Close)
	return e
}

type response struct {
	status int
	header http.Header
	body   map[string]any
}

func (e *env) do(method, path, token, body string) response {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(e.t.Context(), method, e.srv.URL+"/scim/v2"+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/scim+json")
	res, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := res.Body.Close(); err != nil {
		e.t.Fatal(err)
	}
	out := response{status: res.StatusCode, header: res.Header}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			e.t.Fatalf("%s %s: body is not JSON: %s", method, path, raw)
		}
	}
	return out
}

// must fails the test unless the response has the given status.
func (r response) must(t *testing.T, status int) response {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body %v", r.status, status, r.body)
	}
	return r
}

func (r response) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

func (r response) num(key string) int {
	f, _ := r.body[key].(float64)
	return int(f)
}

// scimError checks a SCIM error response.
func (r response) scimError(t *testing.T, status int, scimType string) {
	t.Helper()
	r.must(t, status)
	if r.str("status") != fmt.Sprint(status) || r.str("scimType") != scimType {
		t.Fatalf("error body = %v, want status %d, scimType %q", r.body, status, scimType)
	}
	if s, _ := r.body["schemas"].([]any); len(s) != 1 || s[0] != "urn:ietf:params:scim:api:messages:2.0:Error" {
		t.Fatalf("error body has schemas %v", r.body["schemas"])
	}
}

func user(userName, extra string) string {
	return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q%s}`, userName, extra)
}

func patch(ops string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":` + ops + `}`
}

func (e *env) create(userName string) string {
	e.t.Helper()
	return e.do("POST", "/Users", acmeToken, user(userName, "")).must(e.t, http.StatusCreated).str("id")
}

func TestAuth(t *testing.T) {
	e := setup(t)
	r := e.do("GET", "/Users", "", "")
	r.must(t, http.StatusUnauthorized)
	if r.header.Get("WWW-Authenticate") == "" {
		t.Error("401 without WWW-Authenticate")
	}
	e.do("GET", "/Users", "wrong", "").must(t, http.StatusUnauthorized)

	req, _ := http.NewRequestWithContext(t.Context(), "GET", e.srv.URL+"/scim/v2/Users", nil)
	req.Header.Set("Authorization", "bearer "+acmeToken)
	res, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Errorf("lower-case scheme: status %d", res.StatusCode)
	}
}

// TestOktaUserLifecycle follows the requests Okta makes.
func TestOktaUserLifecycle(t *testing.T) {
	e := setup(t)
	q := `/Users?filter=userName%20eq%20%22ann%40acme.com%22&startIndex=1&count=100`
	if n := e.do("GET", q, acmeToken, "").must(t, http.StatusOK).num("totalResults"); n != 0 {
		t.Fatalf("totalResults before create = %d", n)
	}

	r := e.do("POST", "/Users", acmeToken, user("ann@acme.com",
		`,"name":{"givenName":"Ann","familyName":"Lee"},"emails":[{"primary":true,"value":"ann@acme.com","type":"work"}],"active":true,"password":"ignored"`)).
		must(t, http.StatusCreated)
	id := r.str("id")
	if id == "" || r.header.Get("Location") != base+"/Users/"+id || r.body["active"] != true {
		t.Fatalf("create = %v, Location %q", r.body, r.header.Get("Location"))
	}
	if meta, _ := r.body["meta"].(map[string]any); meta["location"] != base+"/Users/"+id || meta["resourceType"] != "User" {
		t.Errorf("meta = %v", r.body["meta"])
	}

	if n := e.do("GET", q, acmeToken, "").must(t, http.StatusOK).num("totalResults"); n != 1 {
		t.Fatalf("totalResults after create = %d", n)
	}
	// userName compares case-insensitively.
	if n := e.do("GET", strings.Replace(q, "ann", "ANN", 1), acmeToken, "").num("totalResults"); n != 1 {
		t.Errorf("case-insensitive filter found %d", n)
	}

	// Okta deactivates with a path-less replace.
	r = e.do("PATCH", "/Users/"+id, acmeToken, patch(`[{"op":"replace","value":{"active":false}}]`)).must(t, http.StatusOK)
	if r.body["active"] != false {
		t.Fatalf("after deactivate active = %v", r.body["active"])
	}
	// And reactivates with PUT.
	r = e.do("PUT", "/Users/"+id, acmeToken, user("ann@acme.com", `,"active":true,"name":{"givenName":"Annie"}`)).must(t, http.StatusOK)
	if r.body["active"] != true || r.body["name"].(map[string]any)["givenName"] != "Annie" {
		t.Fatalf("after PUT = %v", r.body)
	}
}

// TestEntraUserLifecycle follows the requests Microsoft Entra ID makes,
// quirks included.
func TestEntraUserLifecycle(t *testing.T) {
	e := setup(t)
	r := e.do("POST", "/Users", acmeToken, `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
		"externalId":"0a21f0f2-8d2a-4f8e-bf98-7a2c8c1a7f9b",
		"userName":"Ann.Lee@acme.com",
		"active":true,
		"displayName":"Ann Lee",
		"title":"Engineer",
		"emails":[{"primary":true,"type":"work","value":"ann.lee@acme.com"}],
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"}
	}`).must(t, http.StatusCreated)
	id := r.str("id")

	filter := `/Users?filter=externalId+eq+%220a21f0f2-8d2a-4f8e-bf98-7a2c8c1a7f9b%22`
	if n := e.do("GET", filter, acmeToken, "").must(t, http.StatusOK).num("totalResults"); n != 1 {
		t.Fatalf("externalId filter found %d", n)
	}

	r = e.do("PATCH", "/Users/"+id, acmeToken, patch(`[
		{"op":"Replace","path":"displayName","value":"Ann Smith"},
		{"op":"Add","path":"emails[type eq \"work\"].value","value":"ann.smith@acme.com"},
		{"op":"Replace","path":"name.familyName","value":"Smith"},
		{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Ops"}
	]`)).must(t, http.StatusOK)
	emails, _ := r.body["emails"].([]any)
	if r.str("displayName") != "Ann Smith" || len(emails) != 1 || emails[0].(map[string]any)["value"] != "ann.smith@acme.com" {
		t.Fatalf("after PATCH = %v", r.body)
	}

	// Entra deactivates with "False" as a string.
	r = e.do("PATCH", "/Users/"+id, acmeToken, patch(`[{"op":"Replace","path":"active","value":"False"}]`)).must(t, http.StatusOK)
	if r.body["active"] != false {
		t.Fatalf("after deactivate active = %v", r.body["active"])
	}
	e.do("DELETE", "/Users/"+id, acmeToken, "").must(t, http.StatusNoContent)
	e.do("GET", "/Users/"+id, acmeToken, "").scimError(t, http.StatusNotFound, "")
}

// TestDeactivationEndsAccess shows SCIM deactivation reaching sign-in: the
// user's sessions in the org go at once, and SSO refuses them after.
func TestDeactivationEndsAccess(t *testing.T) {
	e := setup(t)
	e.st.PutConnection(authkit.Connection{ID: "conn_okta", OrgID: acme})
	svc := &signin.Service{Store: e.st, Sessions: e.st}
	a := authkit.Assertion{ConnectionID: "conn_okta", Subject: "00u1", Email: "ann@acme.com", EmailVerified: true}

	id := authkit.UserID(e.create("ann@acme.com"))
	if _, _, err := svc.Complete(t.Context(), a); err != nil {
		t.Fatalf("sign-in before deactivation: %v", err)
	}
	if n := e.st.NumSessions(id, acme); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}

	e.do("PATCH", "/Users/"+string(id), acmeToken, patch(`[{"op":"replace","path":"active","value":false}]`)).must(t, http.StatusOK)
	if n := e.st.NumSessions(id, acme); n != 0 {
		t.Errorf("sessions after deactivation = %d, want 0", n)
	}
	if _, _, err := svc.Complete(t.Context(), a); !errors.Is(err, authkit.ErrMembershipSuspended) {
		t.Fatalf("sign-in after deactivation: %v, want %v", err, authkit.ErrMembershipSuspended)
	}
}

func TestDeleteRevokesSessions(t *testing.T) {
	e := setup(t)
	e.st.PutConnection(authkit.Connection{ID: "conn_okta", OrgID: acme})
	svc := &signin.Service{Store: e.st, Sessions: e.st}
	id := authkit.UserID(e.create("ann@acme.com"))
	a := authkit.Assertion{ConnectionID: "conn_okta", Subject: "00u1", Email: "ann@acme.com", EmailVerified: true}
	if _, _, err := svc.Complete(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	e.do("DELETE", "/Users/"+string(id), acmeToken, "").must(t, http.StatusNoContent)
	if n := e.st.NumSessions(id, acme); n != 0 {
		t.Errorf("sessions after delete = %d", n)
	}
	if _, _, err := svc.Complete(t.Context(), a); !errors.Is(err, authkit.ErrNotProvisioned) {
		t.Errorf("sign-in after delete: %v, want %v", err, authkit.ErrNotProvisioned)
	}
	if e.st.NumUsers() != 1 {
		t.Error("delete removed the global user")
	}
}

// TestInactiveAdoptionRevokesSessions covers a POST that adopts a user who
// signed in just in time and marks them inactive in the same request.
func TestInactiveAdoptionRevokesSessions(t *testing.T) {
	e := setup(t)
	// Ann joined just in time before the org was given a SCIM token.
	if err := e.st.PutUser(authkit.User{ID: "usr_jit", Email: "ann@acme.com"}); err != nil {
		t.Fatal(err)
	}
	e.st.PutMembership(authkit.Membership{UserID: "usr_jit", OrgID: acme, Source: authkit.SourceJIT})
	svc := &signin.Service{Store: e.st, Sessions: e.st, Members: e.st}
	s, _, err := svc.Admit(t.Context(), acme, "usr_jit", authkit.MethodSSO)
	if err != nil {
		t.Fatal(err)
	}
	r := e.do("POST", "/Users", acmeToken, user("ann@acme.com", `,"active":false`)).must(t, http.StatusCreated)
	if r.str("id") != string(s.UserID) {
		t.Fatalf("POST created %q, want the JIT user %q adopted", r.str("id"), s.UserID)
	}
	if n := e.st.NumSessions(s.UserID, acme); n != 0 {
		t.Errorf("sessions after inactive adoption = %d, want 0", n)
	}
}

// TestDeleteRetriesRevocation checks that a DELETE whose session
// revocation failed can be retried until the sessions are gone.
func TestDeleteRetriesRevocation(t *testing.T) {
	e := setup(t)
	e.st.PutConnection(authkit.Connection{ID: "conn_okta", OrgID: acme})
	svc := &signin.Service{Store: e.st, Sessions: e.st}
	id := authkit.UserID(e.create("ann@acme.com"))
	if _, _, err := svc.Complete(t.Context(), authkit.Assertion{ConnectionID: "conn_okta", Subject: "00u1", Email: "ann@acme.com", EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	e.failRevoke.Store(true)
	e.do("DELETE", "/Users/"+string(id), acmeToken, "").must(t, http.StatusInternalServerError)
	e.failRevoke.Store(false)
	e.do("DELETE", "/Users/"+string(id), acmeToken, "").must(t, http.StatusNoContent)
	if n := e.st.NumSessions(id, acme); n != 0 {
		t.Errorf("sessions after retried delete = %d, want 0", n)
	}
}

// TestDomainRule shows an org can provision only emails in its verified
// domains, so one tenant cannot claim or rewrite another tenant's user.
func TestDomainRule(t *testing.T) {
	e := setup(t)
	id := e.create("ann@acme.com")

	tests := []struct {
		name, method, path, token, body string
	}{
		{"create outside the domain", "POST", "/Users", acmeToken, user("bob@evil.example", "")},
		{"create a subdomain address", "POST", "/Users", acmeToken, user("bob@eu.acme.com", "")},
		{"userName not an email and no email", "POST", "/Users", acmeToken, user("bob", "")},
		{"another org claims acme's user", "POST", "/Users", otherTok, user("ann@acme.com", "")},
		{"another org claims via emails", "POST", "/Users", otherTok, user("x@other.example", `,"emails":[{"value":"ann@acme.com","primary":true}]`)},
		{"PUT moves email out of the domain", "PUT", "/Users/" + id, acmeToken, user("ann@acme.com", `,"emails":[{"value":"ann@evil.example","primary":true}]`)},
		{"PATCH moves email out of the domain", "PATCH", "/Users/" + id, acmeToken, patch(`[{"op":"replace","path":"emails[type eq \"work\"].value","value":"ann@evil.example"}]`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.do(tt.method, tt.path, tt.token, tt.body).scimError(t, http.StatusBadRequest, "invalidValue")
		})
	}
	if got := e.do("GET", "/Users/"+id, acmeToken, "").must(t, http.StatusOK); got.body["emails"].([]any)[0].(map[string]any)["value"] != "ann@acme.com" {
		t.Errorf("refused changes still changed the user: %v", got.body)
	}
}

// TestTenantIsolation shows one org's token cannot see or touch another
// org's resources.
func TestTenantIsolation(t *testing.T) {
	e := setup(t)
	uid := e.create("ann@acme.com")
	gid := e.do("POST", "/Groups", acmeToken, `{"displayName":"Eng","members":[{"value":"`+uid+`"}]}`).must(t, http.StatusCreated).str("id")

	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/Users/" + uid, ""},
		{"PUT", "/Users/" + uid, user("x@other.example", "")},
		{"PATCH", "/Users/" + uid, patch(`[{"op":"replace","path":"active","value":false}]`)},
		{"DELETE", "/Users/" + uid, ""},
		{"GET", "/Groups/" + gid, ""},
		{"PATCH", "/Groups/" + gid, patch(`[{"op":"replace","path":"displayName","value":"pwned"}]`)},
		{"PUT", "/Groups/" + gid, `{"displayName":"pwned"}`},
		{"DELETE", "/Groups/" + gid, ""},
	} {
		e.do(tc.method, tc.path, otherTok, tc.body).scimError(t, http.StatusNotFound, "")
	}
	if n := e.do("GET", "/Users", otherTok, "").must(t, http.StatusOK).num("totalResults"); n != 0 {
		t.Errorf("other org lists %d users", n)
	}
	if n := e.do("GET", "/Groups", otherTok, "").num("totalResults"); n != 0 {
		t.Errorf("other org lists %d groups", n)
	}
	// Another org may not put acme's user in its group either.
	e.do("POST", "/Groups", otherTok, `{"displayName":"X","members":[{"value":"`+uid+`"}]}`).scimError(t, http.StatusBadRequest, "invalidValue")
	if e.do("GET", "/Users/"+uid, acmeToken, "").must(t, http.StatusOK).body["active"] != true {
		t.Error("other org's requests changed acme's user")
	}
}

func TestUniquenessAndAdoption(t *testing.T) {
	e := setup(t)
	e.create("ann@acme.com")
	e.do("POST", "/Users", acmeToken, user("ANN@acme.com", "")).scimError(t, http.StatusConflict, "uniqueness")
	// The same userName with a different email still clashes.
	e.do("POST", "/Users", acmeToken, user("ann@acme.com", `,"emails":[{"value":"ann2@acme.com","primary":true}]`)).scimError(t, http.StatusConflict, "uniqueness")

	// A user who signed in before SCIM was set up is adopted, not copied.
	if err := e.st.PutUser(authkit.User{ID: "usr_jit", Email: "bob@acme.com"}); err != nil {
		t.Fatal(err)
	}
	e.st.PutMembership(authkit.Membership{UserID: "usr_jit", OrgID: acme, Source: authkit.SourceJIT})
	if id := e.create("bob@acme.com"); id != "usr_jit" {
		t.Errorf("adopted user id = %q, want usr_jit", id)
	}
}

func TestGroups(t *testing.T) {
	e := setup(t)
	ann, bob := e.create("ann@acme.com"), e.create("bob@acme.com")

	r := e.do("POST", "/Groups", acmeToken, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Eng","externalId":"g1","members":[{"value":"`+ann+`"}]}`).must(t, http.StatusCreated)
	gid := r.str("id")
	members := func() []string {
		t.Helper()
		var ids []string
		ms, _ := e.do("GET", "/Groups/"+gid, acmeToken, "").must(t, http.StatusOK).body["members"].([]any)
		for _, m := range ms {
			ids = append(ids, m.(map[string]any)["value"].(string))
		}
		return ids
	}
	if got := members(); len(got) != 1 || got[0] != ann {
		t.Fatalf("members after create = %v", got)
	}

	// Okta adds and removes members by filter path.
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"add","path":"members","value":[{"value":"`+bob+`"}]}]`)).must(t, http.StatusOK)
	if got := members(); len(got) != 2 {
		t.Fatalf("members after add = %v", got)
	}
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"remove","path":"members[value eq \"`+ann+`\"]"}]`)).must(t, http.StatusOK)
	if got := members(); len(got) != 1 || got[0] != bob {
		t.Fatalf("members after Okta remove = %v", got)
	}
	// Entra removes by value list, and renames with a capitalized op.
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"Remove","path":"members","value":[{"value":"`+bob+`"}]},{"op":"Replace","path":"displayName","value":"Engineering"}]`)).must(t, http.StatusOK)
	if got := members(); len(got) != 0 {
		t.Fatalf("members after Entra remove = %v", got)
	}
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"add","path":"members","value":[{"value":"`+bob+`"}]}]`)).must(t, http.StatusOK)
	r = e.do("GET", "/Groups?filter=displayName%20eq%20%22engineering%22&excludedAttributes=members", acmeToken, "").must(t, http.StatusOK)
	res, _ := r.body["Resources"].([]any)
	if r.num("totalResults") != 1 || len(res) != 1 || res[0].(map[string]any)["members"] != nil {
		t.Fatalf("filtered list = %v", r.body)
	}

	if ms, _ := e.do("GET", "/Groups/"+gid, acmeToken, "").body["members"].([]any); len(ms) != 1 {
		t.Fatalf("members without excludedAttributes = %v", ms)
	}
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"remove","path":"members"}]`)).must(t, http.StatusOK)

	// Okta's path-less replace echoes the id, which is read-only.
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"replace","value":{"id":"`+gid+`","displayName":"Eng"}}]`)).must(t, http.StatusOK)

	e.do("POST", "/Groups", acmeToken, `{"displayName":"eng"}`).scimError(t, http.StatusConflict, "uniqueness")
	e.do("POST", "/Groups", acmeToken, `{"displayName":"Ghosts","members":[{"value":"usr_nobody"}]}`).scimError(t, http.StatusBadRequest, "invalidValue")
	e.do("POST", "/Groups", acmeToken, `{"displayName":""}`).scimError(t, http.StatusBadRequest, "invalidValue")

	// Deleting a user takes them out of groups.
	e.do("PATCH", "/Groups/"+gid, acmeToken, patch(`[{"op":"add","path":"members","value":[{"value":"`+ann+`"}]}]`)).must(t, http.StatusOK)
	e.do("DELETE", "/Users/"+ann, acmeToken, "").must(t, http.StatusNoContent)
	if got := members(); len(got) != 0 {
		t.Errorf("members after user delete = %v", got)
	}
	e.do("DELETE", "/Groups/"+gid, acmeToken, "").must(t, http.StatusNoContent)
	e.do("GET", "/Groups/"+gid, acmeToken, "").scimError(t, http.StatusNotFound, "")
}

// TestSyncedGroupsAreNotSCIMs shows groups copied from sign-in assertions
// stay out of SCIM's reach: invisible, and not addressable by ID.
func TestSyncedGroupsAreNotSCIMs(t *testing.T) {
	e := setup(t)
	// The org synced groups from sign-in before it was given a SCIM token.
	const late authkit.OrgID = "org_late"
	e.st.PutOrg(authkit.Org{ID: late, Domains: []string{"late.example"}})
	e.st.PutConnection(authkit.Connection{ID: "conn_okta", OrgID: late, SyncGroups: true, JIT: authkit.JIT{Enabled: true}})
	svc := &signin.Service{Store: e.st, Sessions: e.st}
	a := authkit.Assertion{ConnectionID: "conn_okta", Subject: "s", Email: "zoe@late.example", EmailVerified: true, Groups: []string{"admins"}}
	if _, _, err := svc.Complete(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	const lateTok = "tok-late"
	e.st.PutSCIMToken(late, lateTok)
	if n := e.do("GET", "/Groups", lateTok, "").must(t, http.StatusOK).num("totalResults"); n != 0 {
		t.Fatalf("SCIM lists %d synced groups", n)
	}
	// Creating a SCIM group with the synced group's name conflicts rather
	// than taking it over.
	e.do("POST", "/Groups", lateTok, `{"displayName":"admins"}`).scimError(t, http.StatusConflict, "uniqueness")
}

func TestPagination(t *testing.T) {
	e := setup(t)
	var ids []string
	for _, n := range []string{"a", "b", "c"} {
		ids = append(ids, e.create(n+"@acme.com"))
	}
	r := e.do("GET", "/Users?startIndex=2&count=1", acmeToken, "").must(t, http.StatusOK)
	res, _ := r.body["Resources"].([]any)
	if r.num("totalResults") != 3 || r.num("startIndex") != 2 || r.num("itemsPerPage") != 1 || len(res) != 1 || res[0].(map[string]any)["id"] != ids[1] {
		t.Fatalf("page = %v", r.body)
	}
	if r := e.do("GET", "/Users?startIndex=10", acmeToken, "").must(t, http.StatusOK); r.num("totalResults") != 3 || r.num("itemsPerPage") != 0 {
		t.Errorf("page past the end = %v", r.body)
	}
	if r := e.do("GET", "/Users?count=0", acmeToken, "").must(t, http.StatusOK); r.num("itemsPerPage") != 0 || r.num("totalResults") != 3 {
		t.Errorf("count=0 = %v", r.body)
	}
}

func TestBadRequests(t *testing.T) {
	e := setup(t)
	id := e.create("ann@acme.com")
	tests := []struct {
		name, method, path, body string
		status                   int
		scimType                 string
	}{
		{"malformed JSON", "POST", "/Users", `{"userName":`, 400, "invalidSyntax"},
		{"missing userName", "POST", "/Users", `{"emails":[{"value":"x@acme.com"}]}`, 400, "invalidValue"},
		{"unsupported filter attribute", "GET", "/Users?filter=name.givenName%20eq%20%22Ann%22", "", 400, "invalidFilter"},
		{"unsupported filter operator", "GET", "/Users?filter=userName%20co%20%22ann%22", "", 400, "invalidFilter"},
		{"unquoted filter value", "GET", "/Users?filter=userName%20eq%20ann", "", 400, "invalidFilter"},
		{"filter with trailing clause", "GET", "/Users?filter=userName%20eq%20%22a%22%20or%20userName%20eq%20%22b%22", "", 400, "invalidFilter"},
		{"bad startIndex", "GET", "/Users?startIndex=x", "", 400, "invalidValue"},
		{"PATCH without PatchOp schema", "PATCH", "/Users/" + id, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 400, "invalidSyntax"},
		{"PATCH with unknown op", "PATCH", "/Users/" + id, patch(`[{"op":"move","path":"active"}]`), 400, "invalidSyntax"},
		{"PATCH active to non-boolean", "PATCH", "/Users/" + id, patch(`[{"op":"replace","path":"active","value":"maybe"}]`), 400, "invalidValue"},
		{"PATCH removing userName", "PATCH", "/Users/" + id, patch(`[{"op":"remove","path":"userName"}]`), 400, "invalidValue"},
		{"PATCH unknown user", "PATCH", "/Users/usr_nope", patch(`[{"op":"replace","path":"active","value":false}]`), 404, ""},
		{"PUT unknown user", "PUT", "/Users/usr_nope", user("x@acme.com", ""), 404, ""},
		{"oversized body", "POST", "/Users", user("big@acme.com", `,"displayName":"`+strings.Repeat("x", scim.MaxBodySize)+`"`), 413, ""},
		{"unknown endpoint", "GET", "/Things", "", 404, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.do(tt.method, tt.path, acmeToken, tt.body).scimError(t, tt.status, tt.scimType)
		})
	}
}

func TestDiscovery(t *testing.T) {
	e := setup(t)
	r := e.do("GET", "/ServiceProviderConfig", acmeToken, "").must(t, http.StatusOK)
	if p, _ := r.body["patch"].(map[string]any); p["supported"] != true {
		t.Errorf("ServiceProviderConfig = %v", r.body)
	}
	if b, _ := r.body["bulk"].(map[string]any); b["supported"] != false {
		t.Errorf("ServiceProviderConfig claims bulk: %v", r.body)
	}
	if r := e.do("GET", "/ResourceTypes", acmeToken, "").must(t, http.StatusOK); r.num("totalResults") != 2 {
		t.Errorf("ResourceTypes = %v", r.body)
	}
	e.do("GET", "/Schemas", acmeToken, "").must(t, http.StatusOK)
	e.do("GET", "/ServiceProviderConfig", "", "").must(t, http.StatusUnauthorized)
}
