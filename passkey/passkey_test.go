package passkey_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/internal/passkeytest"
	"github.com/jmurray2011/authkit/memstore"
	"github.com/jmurray2011/authkit/passkey"
	"github.com/jmurray2011/authkit/signin"
)

const (
	rpID   = "example.com"
	origin = "https://app.example.com"
	org    = authkit.OrgID("org_acme")
	uid    = authkit.UserID("usr_ann")
)

var (
	epoch = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	enc   = base64.RawURLEncoding
)

func newAuthenticator(t *testing.T, alg int64) *passkeytest.Authenticator {
	t.Helper()
	return passkeytest.New(t, alg, rpID, origin)
}

type fixture struct {
	t   *testing.T
	st  *memstore.Store
	rp  *passkey.RelyingParty
	now time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, st: &memstore.Store{}, now: epoch}
	f.st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}})
	if err := f.st.PutUser(authkit.User{ID: uid, Email: "ann@acme.com"}); err != nil {
		t.Fatal(err)
	}
	f.st.PutMembership(authkit.Membership{UserID: uid, OrgID: org, Source: authkit.SourceInvite})
	rp, err := passkey.New(passkey.Config{
		RPID: rpID, RPName: "Example", Origins: []string{origin},
		Now: func() time.Time { return f.now },
	}, f.st, f.st)
	if err != nil {
		t.Fatal(err)
	}
	f.rp = rp
	return f
}

// register runs a registration ceremony with a.
func (f *fixture) register(a *passkeytest.Authenticator) (passkey.Credential, error) {
	f.t.Helper()
	opts, p, err := f.rp.BeginRegistration(f.t.Context(), authkit.User{ID: uid, Email: "ann@acme.com"}, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return f.rp.FinishRegistration(f.t.Context(), p, a.Register(f.t, opts))
}

func (f *fixture) mustRegister(a *passkeytest.Authenticator) {
	f.t.Helper()
	if _, err := f.register(a); err != nil {
		f.t.Fatalf("registration: %v", err)
	}
}

// login runs a sign-in ceremony with a.
func (f *fixture) login(a *passkeytest.Authenticator) (passkey.Credential, error) {
	f.t.Helper()
	opts, p, err := f.rp.BeginLogin()
	if err != nil {
		f.t.Fatal(err)
	}
	return f.rp.FinishLogin(f.t.Context(), p, a.Login(f.t, opts))
}

func TestRegisterAndLogin(t *testing.T) {
	for name, alg := range map[string]int64{"ES256": passkeytest.ES256, "EdDSA": passkeytest.EdDSA, "RS256": passkeytest.RS256} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			a := newAuthenticator(t, alg)
			c, err := f.register(a)
			if err != nil {
				t.Fatalf("FinishRegistration: %v", err)
			}
			if c.UserID != uid || !c.BackupEligible || !c.BackupState || len(c.Transports) != 2 {
				t.Errorf("credential = %+v", c)
			}

			f.now = f.now.Add(time.Hour)
			got, err := f.login(a)
			if err != nil {
				t.Fatalf("FinishLogin: %v", err)
			}
			if got.UserID != uid || !got.LastUsed.Equal(f.now) {
				t.Errorf("login credential = %+v", got)
			}

			// The verified user can now be admitted to an org.
			svc := &signin.Service{Sessions: f.st, Members: f.st}
			s, _, err := svc.Admit(t.Context(), org, got.UserID, authkit.MethodPasskey)
			if err != nil || s.Method != authkit.MethodPasskey {
				t.Fatalf("Admit = %+v, %v", s, err)
			}
		})
	}
}

func TestBeginRegistrationExcludesExisting(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)
	f.mustRegister(a)
	opts, _, err := f.rp.BeginRegistration(t.Context(), authkit.User{ID: uid, Email: "ann@acme.com"}, "Ann")
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		Exclude []struct{ ID string } `json:"excludeCredentials"`
		Sel     struct {
			ResidentKey, UserVerification string
		} `json:"authenticatorSelection"`
		Attestation string
		User        struct{ DisplayName string }
	}
	if err := json.Unmarshal(opts, &o); err != nil {
		t.Fatal(err)
	}
	if len(o.Exclude) != 1 || o.Exclude[0].ID != enc.EncodeToString(a.CredID) {
		t.Errorf("excludeCredentials = %+v", o.Exclude)
	}
	if o.Sel.ResidentKey != "required" || o.Sel.UserVerification != "required" || o.Attestation != "none" || o.User.DisplayName != "Ann" {
		t.Errorf("options = %s", opts)
	}
	// Registering the same authenticator again is refused.
	if _, err := f.register(a); !errors.Is(err, passkey.ErrDuplicateCredential) {
		t.Errorf("second registration: %v, want %v", err, passkey.ErrDuplicateCredential)
	}
}

// ed25519Key encodes x as an Ed25519 COSE key.
func ed25519Key(x []byte) []byte {
	return passkeytest.CBORMap(1, passkeytest.CBORInt(1), 3, passkeytest.CBORInt(passkeytest.EdDSA), -1, passkeytest.CBORInt(6), -2, passkeytest.CBORBytes(x))
}

func TestRegistrationRefusals(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testing.T, *passkeytest.Authenticator)
	}{
		{"wrong origin", func(_ *testing.T, a *passkeytest.Authenticator) { a.Origin = "https://evil.example" }},
		{"wrong ceremony type", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["type"] = "webauthn.get" }
		}},
		{"other challenge", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["challenge"] = enc.EncodeToString(make([]byte, 32)) }
		}},
		{"cross-origin iframe", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["crossOrigin"] = true }
		}},
		{"other RP ID", func(_ *testing.T, a *passkeytest.Authenticator) { a.RPID = "evil.example" }},
		{"user not verified", func(_ *testing.T, a *passkeytest.Authenticator) { a.Flags = passkeytest.FlagUP }},
		{"user not present", func(_ *testing.T, a *passkeytest.Authenticator) { a.Flags = passkeytest.FlagUV }},
		{"backed up but not eligible", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.Flags = passkeytest.FlagUP | passkeytest.FlagUV | passkeytest.FlagBS
		}},
		{"unsupported algorithm", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.COSEKey = passkeytest.CBORMap(1, passkeytest.CBORInt(2), 3, passkeytest.CBORInt(-35), -1, passkeytest.CBORInt(2), -2, passkeytest.CBORBytes(make([]byte, 48)), -3, passkeytest.CBORBytes(make([]byte, 48)))
		}},
		{"point not on curve", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.COSEKey = passkeytest.CBORMap(1, passkeytest.CBORInt(2), 3, passkeytest.CBORInt(passkeytest.ES256), -1, passkeytest.CBORInt(1), -2, passkeytest.CBORBytes(make([]byte, 32)), -3, passkeytest.CBORBytes(make([]byte, 32)))
		}},
		{"weak RSA key", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.COSEKey = passkeytest.CBORMap(1, passkeytest.CBORInt(3), 3, passkeytest.CBORInt(passkeytest.RS256), -1, passkeytest.CBORBytes(make([]byte, 128)), -2, passkeytest.CBORBytes([]byte{1, 0, 1}))
		}},
		{"identity Ed25519 key", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.COSEKey = ed25519Key(append([]byte{1}, make([]byte, 31)...))
		}},
		{"order-2 Ed25519 key", func(_ *testing.T, a *passkeytest.Authenticator) {
			k := bytes.Repeat([]byte{0xff}, 32)
			k[0], k[31] = 0xec, 0x7f // y = p - 1
			a.COSEKey = ed25519Key(k)
		}},
		{"order-4 Ed25519 key", func(_ *testing.T, a *passkeytest.Authenticator) {
			k := make([]byte, 32)
			k[31] = 0x80 // y = 0, x negative
			a.COSEKey = ed25519Key(k)
		}},
		{"non-canonical Ed25519 key", func(_ *testing.T, a *passkeytest.Authenticator) {
			k := bytes.Repeat([]byte{0xff}, 32)
			k[0], k[31] = 0xee, 0x7f // y = p + 1
			a.COSEKey = ed25519Key(k)
		}},
		{"oversized RSA key", func(_ *testing.T, a *passkeytest.Authenticator) {
			n := bytes.Repeat([]byte{0xff}, 1024) // 8192 bits, odd
			a.COSEKey = passkeytest.CBORMap(1, passkeytest.CBORInt(3), 3, passkeytest.CBORInt(passkeytest.RS256), -1, passkeytest.CBORBytes(n), -2, passkeytest.CBORBytes([]byte{1, 0, 1}))
		}},
		{"rawId differs from the attested credential", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.RawID = []byte("some-other-credential-id")
		}},
		{"trailing bytes", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.AuthData = func(b []byte) []byte { return append(b, 0) }
		}},
		{"extension flag without extensions", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.AuthData = func(b []byte) []byte { b[32] |= passkeytest.FlagED; return b }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			a := newAuthenticator(t, passkeytest.ES256)
			tt.edit(t, a)
			if _, err := f.register(a); !errors.Is(err, passkey.ErrInvalidResponse) {
				t.Fatalf("FinishRegistration: %v, want %v", err, passkey.ErrInvalidResponse)
			}
			if cs, _ := f.st.UserCredentials(t.Context(), uid); len(cs) != 0 {
				t.Error("refused registration stored a credential")
			}
		})
	}
}

func TestRegistrationWithExtensions(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)
	a.AuthData = func(b []byte) []byte {
		b[32] |= passkeytest.FlagED
		return append(b, passkeytest.CBORMap("credProtect", passkeytest.CBORInt(2))...)
	}
	f.mustRegister(a)
}

func TestLoginRefusals(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testing.T, *passkeytest.Authenticator)
		want error
	}{
		{"wrong origin", func(_ *testing.T, a *passkeytest.Authenticator) { a.Origin = "https://evil.example" }, passkey.ErrInvalidResponse},
		{"subdomain not listed", func(_ *testing.T, a *passkeytest.Authenticator) { a.Origin = "https://other.example.com" }, passkey.ErrInvalidResponse},
		{"wrong ceremony type", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["type"] = "webauthn.create" }
		}, passkey.ErrInvalidResponse},
		{"other challenge", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["challenge"] = enc.EncodeToString(make([]byte, 32)) }
		}, passkey.ErrInvalidResponse},
		{"cross-origin iframe", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.ClientData = func(cd map[string]any) { cd["crossOrigin"] = true }
		}, passkey.ErrInvalidResponse},
		{"other RP ID", func(_ *testing.T, a *passkeytest.Authenticator) { a.RPID = "evil.example" }, passkey.ErrInvalidResponse},
		{"user not verified", func(_ *testing.T, a *passkeytest.Authenticator) {
			a.Flags = passkeytest.FlagUP | passkeytest.FlagBE | passkeytest.FlagBS
		}, passkey.ErrInvalidResponse},
		{"backup eligibility changed", func(_ *testing.T, a *passkeytest.Authenticator) { a.Flags = passkeytest.FlagUP | passkeytest.FlagUV }, passkey.ErrInvalidResponse},
		{"attested data in assertion", func(_ *testing.T, a *passkeytest.Authenticator) { a.Flags |= passkeytest.FlagAT }, passkey.ErrInvalidResponse},
		{"signed by another key", func(t *testing.T, a *passkeytest.Authenticator) {
			a.Signer = newAuthenticator(t, passkeytest.ES256).Signer
		}, passkey.ErrInvalidResponse},
		{"other user's handle", func(_ *testing.T, a *passkeytest.Authenticator) { a.User = []byte("usr_mallory") }, passkey.ErrInvalidResponse},
		{"unknown credential", func(_ *testing.T, a *passkeytest.Authenticator) { a.CredID = []byte("never-registered") }, passkey.ErrUnknownCredential},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			a := newAuthenticator(t, passkeytest.ES256)
			f.mustRegister(a)
			tt.edit(t, a)
			if _, err := f.login(a); !errors.Is(err, tt.want) {
				t.Fatalf("FinishLogin: %v, want %v", err, tt.want)
			}
		})
	}
}

// TestClonedAuthenticator: a counting authenticator whose counter falls
// behind the stored one has been cloned, and is refused.
func TestClonedAuthenticator(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)
	a.Counts = true
	f.mustRegister(a) // count 1
	clone := *a
	if _, err := f.login(a); err != nil { // count 2
		t.Fatalf("first login: %v", err)
	}
	if _, err := f.login(&clone); !errors.Is(err, passkey.ErrCloned) { // clone also says 2
		t.Fatalf("clone login: %v, want %v", err, passkey.ErrCloned)
	}
	if _, err := f.login(a); err != nil { // count 3
		t.Fatalf("original after clone: %v", err)
	}
}

func TestLoginReplay(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)
	f.mustRegister(a)
	opts, p, err := f.rp.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	resp := a.Login(t, opts)
	if _, err := f.rp.FinishLogin(t.Context(), p, resp); err != nil {
		t.Fatal(err)
	}
	_, next, err := f.rp.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.rp.FinishLogin(t.Context(), next, resp); !errors.Is(err, passkey.ErrInvalidResponse) {
		t.Fatalf("replayed assertion: %v, want %v", err, passkey.ErrInvalidResponse)
	}
}

func TestPendingChecks(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)

	regOpts, reg, err := f.rp.BeginRegistration(t.Context(), authkit.User{ID: uid, Email: "ann@acme.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	regResp := a.Register(t, regOpts)
	logOpts, log, err := f.rp.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.rp.FinishLogin(t.Context(), reg, regResp); !errors.Is(err, passkey.ErrWrongCeremony) {
		t.Errorf("registration pending used for login: %v", err)
	}
	if _, err := f.rp.FinishRegistration(t.Context(), log, regResp); !errors.Is(err, passkey.ErrWrongCeremony) {
		t.Errorf("login pending used for registration: %v", err)
	}
	f.now = f.now.Add(passkey.DefaultTimeout)
	if _, err := f.rp.FinishRegistration(t.Context(), reg, regResp); !errors.Is(err, passkey.ErrExpired) {
		t.Errorf("expired registration: %v", err)
	}
	if _, err := f.rp.FinishLogin(t.Context(), log, a.Login(t, logOpts)); !errors.Is(err, passkey.ErrExpired) {
		t.Errorf("expired login: %v", err)
	}
	if _, err := f.rp.FinishLogin(t.Context(), passkey.Pending{Expires: f.now.Add(time.Hour)}, a.Login(t, logOpts)); !errors.Is(err, passkey.ErrInvalidResponse) {
		t.Errorf("pending without challenge: %v", err)
	}
}

func TestAdmitRespectsPolicy(t *testing.T) {
	f := setup(t)
	a := newAuthenticator(t, passkeytest.ES256)
	f.mustRegister(a)
	c, err := f.login(a)
	if err != nil {
		t.Fatal(err)
	}
	f.st.PutOrg(authkit.Org{ID: org, Domains: []string{"acme.com"}, Policy: authkit.Policy{RequireSSO: true}})
	svc := &signin.Service{Sessions: f.st, Members: f.st}
	if _, _, err := svc.Admit(t.Context(), org, c.UserID, authkit.MethodPasskey); !errors.Is(err, authkit.ErrSSORequired) {
		t.Fatalf("Admit in SSO-only org: %v, want %v", err, authkit.ErrSSORequired)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	st := &memstore.Store{}
	tests := map[string]passkey.Config{
		"no RP ID":          {RPName: "x", Origins: []string{origin}},
		"no origins":        {RPID: rpID, RPName: "x"},
		"origin outside RP": {RPID: rpID, RPName: "x", Origins: []string{"https://example.org"}},
		"look-alike origin": {RPID: rpID, RPName: "x", Origins: []string{"https://evilexample.com"}},
		"plain http":        {RPID: rpID, RPName: "x", Origins: []string{"http://app.example.com"}},
		"origin with path":  {RPID: rpID, RPName: "x", Origins: []string{"https://app.example.com/login"}},
	}
	for name, cfg := range tests {
		if _, err := passkey.New(cfg, st, st); err == nil {
			t.Errorf("New accepted config with %s", name)
		}
	}
	if _, err := passkey.New(passkey.Config{RPID: "localhost", RPName: "x", Origins: []string{"http://localhost:8080"}}, st, st); err != nil {
		t.Errorf("New rejected localhost development config: %v", err)
	}
}
