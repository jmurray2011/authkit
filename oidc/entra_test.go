package oidc_test

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/jmurray2011/authkit/oidc"
)

// entraClaims returns the claims of an ID token Microsoft Entra ID issued
// in a live test, scrubbed in testdata/file. Entra sends no email_verified
// claim, and its groups are object IDs. entra-id-token-edov.json is from an
// app with the xms_edov optional claim configured.
func entraClaims(t *testing.T, file string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var fx struct{ Claims map[string]any }
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx.Claims
}

func TestEntraIDToken(t *testing.T) {
	tests := []struct {
		name         string
		trustEmail   bool
		wantVerified bool
	}{
		{"without TrustEmail", false, false},
		{"with TrustEmail", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := entraProvider(t, "entra-id-token.json")
			c := connector(t, p, func(cfg *oidc.Config) { cfg.TrustEmail = tt.trustEmail })
			pending, q := authorize(t, c, p)
			a, err := c.Finish(t.Context(), pending, q)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if a.Subject != "pairwise-ann-oidc" || a.Email != "ann@acme.com" || a.EmailVerified != tt.wantVerified {
				t.Errorf("Finish = %+v", a)
			}
			if want := []string{"7c6d5e4f-3a2b-4c1d-8e9f-0a1b2c3d4e5f"}; !slices.Equal(a.Groups, want) {
				t.Errorf("Groups = %v, want %v", a.Groups, want)
			}
		})
	}
}

// entraProvider returns a test provider that issues the scrubbed Entra
// claims in testdata/file, keeping only the values this sign-in needs.
func entraProvider(t *testing.T, file string) *fakeProvider {
	t.Helper()
	entra := entraClaims(t, file)
	return newProvider(t, withClaims(func(c map[string]any) {
		keep := map[string]any{"iss": c["iss"], "aud": c["aud"], "nonce": c["nonce"], "iat": c["iat"], "nbf": c["iat"], "exp": c["exp"]}
		clear(c)
		maps.Copy(c, entra)
		maps.Copy(c, keep)
	}))
}

// TestEntraEmailDomainOwnerVerified checks the xms_edov claim as Entra
// sends it: a JSON boolean, true when the email's domain is verified in
// the user's tenant.
func TestEntraEmailDomainOwnerVerified(t *testing.T) {
	tests := []struct {
		name         string
		claim        string
		wantVerified bool
	}{
		{"xms_edov read", "xms_edov", true},
		{"xms_edov ignored", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := entraProvider(t, "entra-id-token-edov.json")
			c := connector(t, p, func(cfg *oidc.Config) { cfg.EmailVerifiedClaim = tt.claim })
			pending, q := authorize(t, c, p)
			a, err := c.Finish(t.Context(), pending, q)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if a.Email != "ann@acme.com" || a.EmailVerified != tt.wantVerified {
				t.Errorf("Finish = %+v, want ann@acme.com verified %v", a, tt.wantVerified)
			}
		})
	}
}
