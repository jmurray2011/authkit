// Package passkey registers passkeys and signs users in with them, as a
// WebAuthn relying party.
//
// It is narrow by design and uses only the standard library. Passkeys are
// discoverable credentials that require user verification, so a passkey
// sign-in is multi-factor on its own. Attestation is not requested and
// attestation statements are not trusted: a credential is trusted because
// a signed-in user registered it, not because of who made the
// authenticator. Keys may be EdDSA (Ed25519), ES256 (P-256) or RS256
// (at least 2048 bits).
//
// The package is headless. Each ceremony has a Begin method that returns
// options for the browser, in the JSON form that
// PublicKeyCredential.parseCreationOptionsFromJSON and
// parseRequestOptionsFromJSON accept, plus a [Pending] value the caller
// keeps for that browser. The Finish methods take the browser's response,
// as produced by PublicKeyCredential.toJSON, and the Pending value, which
// the caller deletes first so each challenge is used once.
//
// Registering a passkey requires a user who is already signed in; that is
// the caller's to check. Signing in with one returns the verified
// credential, whose user the caller then admits to an org with
// signin.Service.Admit.
package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jmurray2011/authkit"
)

// DefaultTimeout is how long a ceremony may take when [Config.Timeout] is
// zero.
const DefaultTimeout = 5 * time.Minute

// Errors returned by the ceremonies and by storage implementations.
var (
	ErrExpired             = errors.New("passkey: ceremony expired")
	ErrWrongCeremony       = errors.New("passkey: pending value is for another ceremony")
	ErrInvalidResponse     = errors.New("passkey: invalid response")
	ErrUnknownCredential   = errors.New("passkey: unknown credential")
	ErrDuplicateCredential = errors.New("passkey: credential already registered")
	// ErrCloned reports a signature counter that did not increase: a sign
	// of a cloned authenticator.
	ErrCloned = errors.New("passkey: signature counter did not increase")
)

// Credential is a registered passkey.
type Credential struct {
	ID     []byte
	UserID authkit.UserID
	// PublicKey is the credential's COSE_Key, as the authenticator
	// encoded it.
	PublicKey []byte
	// SignCount is the authenticator's signature counter; zero for
	// authenticators, such as synced passkeys, that do not count.
	SignCount uint32
	// BackupEligible can never change for a credential; BackupState
	// reports whether it is currently backed up, as synced passkeys are.
	BackupEligible bool
	BackupState    bool
	Transports     []string
	AAGUID         [16]byte
	Created        time.Time
	LastUsed       time.Time
}

// Credentials reads registered passkeys.
type Credentials interface {
	// Credential returns the credential with id, or an error wrapping
	// ErrUnknownCredential.
	Credential(ctx context.Context, id []byte) (Credential, error)
	// UserCredentials returns user's credentials.
	UserCredentials(ctx context.Context, user authkit.UserID) ([]Credential, error)
}

// CredentialWriter records passkeys.
type CredentialWriter interface {
	// AddCredential stores a new credential. If its ID is taken it
	// returns an error wrapping ErrDuplicateCredential.
	AddCredential(ctx context.Context, c Credential) error
	// UpdateCredential records a sign-in: the sign count, backup state
	// and last use of the credential with c.ID. It must check the count
	// atomically with the update and return ErrCloned unless the stored
	// count is lower than c.SignCount or both are zero.
	UpdateCredential(ctx context.Context, c Credential) error
}

// Config describes the relying party.
type Config struct {
	// RPID is the relying party ID: a registrable domain such as
	// "example.com". Passkeys are bound to it.
	RPID string
	// RPName is shown by the browser when creating a passkey.
	RPName string
	// Origins are the exact origins ceremonies may come from, such as
	// "https://app.example.com". Each must use https (or http on
	// localhost) and have RPID as its host or a parent of its host.
	Origins []string
	// Timeout bounds each ceremony. Zero means DefaultTimeout.
	Timeout time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// RelyingParty runs passkey ceremonies. Create one with [New]. A
// RelyingParty is safe for concurrent use.
type RelyingParty struct {
	cfg   Config
	creds Credentials
	w     CredentialWriter
}

// New returns a RelyingParty for cfg that stores credentials with creds
// and w.
func New(cfg Config, creds Credentials, w CredentialWriter) (*RelyingParty, error) {
	if cfg.RPID == "" || cfg.RPName == "" || len(cfg.Origins) == 0 {
		return nil, errors.New("passkey: RPID, RPName and Origins are required")
	}
	if creds == nil || w == nil {
		return nil, errors.New("passkey: credential storage is required")
	}
	for _, o := range cfg.Origins {
		if err := checkOrigin(o, cfg.RPID); err != nil {
			return nil, err
		}
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Origins = slices.Clone(cfg.Origins)
	return &RelyingParty{cfg: cfg, creds: creds, w: w}, nil
}

func checkOrigin(origin, rpID string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("passkey: origin %q is not scheme://host[:port]", origin)
	}
	host := u.Hostname()
	localDev := u.Scheme == "http" && (host == "localhost" || net.ParseIP(host).IsLoopback())
	if u.Scheme != "https" && !localDev {
		return fmt.Errorf("passkey: origin %q must use https", origin)
	}
	if host != rpID && !strings.HasSuffix(host, "."+rpID) {
		return fmt.Errorf("passkey: origin %q is not within RP ID %q", origin, rpID)
	}
	return nil
}

// Pending is a ceremony in progress. Keep it for the browser that started
// the ceremony and use it once.
type Pending struct {
	Challenge []byte
	// UserID is the user registering a passkey; empty for sign-in.
	UserID  authkit.UserID
	Expires time.Time
}

func (rp *RelyingParty) pending(user authkit.UserID) Pending {
	c := make([]byte, 32)
	_, _ = rand.Read(c) // crypto/rand.Read never fails
	return Pending{Challenge: c, UserID: user, Expires: rp.cfg.Now().Add(rp.cfg.Timeout)}
}

var enc = base64.RawURLEncoding

type descriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

func descriptors(cs []Credential) []descriptor {
	out := make([]descriptor, 0, len(cs))
	for _, c := range cs {
		out = append(out, descriptor{Type: "public-key", ID: enc.EncodeToString(c.ID), Transports: c.Transports})
	}
	return out
}

// BeginRegistration starts registering a passkey for user, who must be
// signed in. displayName is shown by the browser; empty means the email.
// Credentials the user already has are excluded, so one authenticator is
// not registered twice.
func (rp *RelyingParty) BeginRegistration(ctx context.Context, user authkit.User, displayName string) ([]byte, Pending, error) {
	if n := len(user.ID); n == 0 || n > 64 {
		return nil, Pending{}, fmt.Errorf("passkey: user ID must be 1 to 64 bytes, is %d", n)
	}
	existing, err := rp.creds.UserCredentials(ctx, user.ID)
	if err != nil {
		return nil, Pending{}, fmt.Errorf("passkey: loading credentials: %w", err)
	}
	if displayName == "" {
		displayName = user.Email
	}
	p := rp.pending(user.ID)
	params := make([]map[string]any, 0, len(supportedAlgs))
	for _, a := range supportedAlgs {
		params = append(params, map[string]any{"type": "public-key", "alg": a})
	}
	opts, err := json.Marshal(map[string]any{
		"rp":                 map[string]string{"id": rp.cfg.RPID, "name": rp.cfg.RPName},
		"user":               map[string]string{"id": enc.EncodeToString([]byte(user.ID)), "name": user.Email, "displayName": displayName},
		"challenge":          enc.EncodeToString(p.Challenge),
		"pubKeyCredParams":   params,
		"timeout":            rp.cfg.Timeout.Milliseconds(),
		"excludeCredentials": descriptors(existing),
		"authenticatorSelection": map[string]any{
			"residentKey": "required", "requireResidentKey": true, "userVerification": "required",
		},
		"attestation": "none",
	})
	if err != nil {
		return nil, Pending{}, err
	}
	return opts, p, nil
}

type registrationJSON struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports"`
	} `json:"response"`
}

// credentialID checks a response's id, rawId and type, and returns the ID.
func credentialID(id, rawID, typ string) ([]byte, error) {
	if typ != "public-key" {
		return nil, invalid("credential type %q", typ)
	}
	raw, err := b64(rawID)
	if err != nil || len(raw) == 0 || len(raw) > maxCredentialIDLen {
		return nil, invalid("bad rawId")
	}
	if fromID, err := b64(id); err != nil || !bytes.Equal(fromID, raw) {
		return nil, invalid("id and rawId differ")
	}
	return raw, nil
}

func (rp *RelyingParty) live(p Pending) error {
	if len(p.Challenge) < 16 {
		return invalid("pending ceremony has no challenge")
	}
	if !rp.cfg.Now().Before(p.Expires) {
		return ErrExpired
	}
	return nil
}

// FinishRegistration verifies the browser's response to the registration
// p and stores the new credential.
func (rp *RelyingParty) FinishRegistration(ctx context.Context, p Pending, response []byte) (Credential, error) {
	if p.UserID == "" {
		return Credential{}, ErrWrongCeremony
	}
	if err := rp.live(p); err != nil {
		return Credential{}, err
	}
	var r registrationJSON
	if err := json.Unmarshal(response, &r); err != nil {
		return Credential{}, invalid("response is not JSON")
	}
	id, err := credentialID(r.ID, r.RawID, r.Type)
	if err != nil {
		return Credential{}, err
	}
	cdj, err := b64(r.Response.ClientDataJSON)
	if err != nil {
		return Credential{}, invalid("bad clientDataJSON encoding")
	}
	if err := rp.checkClientData(cdj, "webauthn.create", p.Challenge); err != nil {
		return Credential{}, err
	}
	attObj, err := b64(r.Response.AttestationObject)
	if err != nil {
		return Credential{}, invalid("bad attestationObject encoding")
	}
	ad, err := parseAttestation(attObj)
	if err != nil {
		return Credential{}, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return Credential{}, err
	}
	if !bytes.Equal(ad.credID, id) {
		return Credential{}, invalid("credential ID in authenticator data differs from rawId")
	}
	if _, err := parseCOSEKey(ad.publicKey); err != nil {
		return Credential{}, err
	}

	now := rp.cfg.Now()
	c := Credential{
		ID:             id,
		UserID:         p.UserID,
		PublicKey:      ad.publicKey,
		SignCount:      ad.signCount,
		BackupEligible: ad.flags&flagBE != 0,
		BackupState:    ad.flags&flagBS != 0,
		Transports:     r.Response.Transports,
		AAGUID:         ad.aaguid,
		Created:        now,
		LastUsed:       now,
	}
	if err := rp.w.AddCredential(ctx, c); err != nil {
		return Credential{}, fmt.Errorf("passkey: storing credential: %w", err)
	}
	return c, nil
}

// parseAttestation reads the authenticator data out of an attestation
// object. The attestation statement is ignored: trust in a credential
// comes from the signed-in user who registered it, not from the
// authenticator's maker, so whatever format the browser reports is
// treated as "none".
func parseAttestation(b []byte) (authData, error) {
	v, n, err := decodeCBOR(b)
	if err != nil || n != len(b) {
		return authData{}, invalid("attestation object is not a single CBOR item")
	}
	m, ok := v.(map[any]any)
	if !ok {
		return authData{}, invalid("attestation object is not a map")
	}
	if _, ok := m["fmt"].(string); !ok {
		return authData{}, invalid("attestation object has no fmt")
	}
	raw, ok := m["authData"].([]byte)
	if !ok {
		return authData{}, invalid("attestation object has no authData")
	}
	return parseAuthData(raw, true)
}

// BeginLogin starts a sign-in with any passkey for this relying party;
// the browser lets the user choose one.
func (rp *RelyingParty) BeginLogin() ([]byte, Pending, error) {
	p := rp.pending("")
	opts, err := json.Marshal(map[string]any{
		"challenge":        enc.EncodeToString(p.Challenge),
		"rpId":             rp.cfg.RPID,
		"timeout":          rp.cfg.Timeout.Milliseconds(),
		"userVerification": "required",
		"allowCredentials": []descriptor{},
	})
	if err != nil {
		return nil, Pending{}, err
	}
	return opts, p, nil
}

type assertionJSON struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

// FinishLogin verifies the browser's response to the sign-in p. It
// returns the credential used, with its counter and last use updated; the
// credential's UserID is the verified user.
func (rp *RelyingParty) FinishLogin(ctx context.Context, p Pending, response []byte) (Credential, error) {
	if p.UserID != "" {
		return Credential{}, ErrWrongCeremony
	}
	if err := rp.live(p); err != nil {
		return Credential{}, err
	}
	var r assertionJSON
	if err := json.Unmarshal(response, &r); err != nil {
		return Credential{}, invalid("response is not JSON")
	}
	id, err := credentialID(r.ID, r.RawID, r.Type)
	if err != nil {
		return Credential{}, err
	}
	c, err := rp.creds.Credential(ctx, id)
	if err != nil {
		return Credential{}, fmt.Errorf("passkey: loading credential: %w", err)
	}
	handle, err := b64(r.Response.UserHandle)
	if err != nil || string(handle) != string(c.UserID) {
		return Credential{}, invalid("user handle does not match the credential's user")
	}

	cdj, err := b64(r.Response.ClientDataJSON)
	if err != nil {
		return Credential{}, invalid("bad clientDataJSON encoding")
	}
	if err := rp.checkClientData(cdj, "webauthn.get", p.Challenge); err != nil {
		return Credential{}, err
	}
	rawAD, err := b64(r.Response.AuthenticatorData)
	if err != nil {
		return Credential{}, invalid("bad authenticatorData encoding")
	}
	ad, err := parseAuthData(rawAD, false)
	if err != nil {
		return Credential{}, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return Credential{}, err
	}
	if (ad.flags&flagBE != 0) != c.BackupEligible {
		return Credential{}, invalid("backup eligibility changed")
	}
	sig, err := b64(r.Response.Signature)
	if err != nil {
		return Credential{}, invalid("bad signature encoding")
	}
	pk, err := parseCOSEKey(c.PublicKey)
	if err != nil {
		return Credential{}, err
	}
	if err := pk.verify(rawAD, cdj, sig); err != nil {
		return Credential{}, err
	}
	// A counting authenticator must count up; a cloned one falls behind.
	if (ad.signCount != 0 || c.SignCount != 0) && ad.signCount <= c.SignCount {
		return Credential{}, ErrCloned
	}

	c.SignCount = ad.signCount
	c.BackupState = ad.flags&flagBS != 0
	c.LastUsed = rp.cfg.Now()
	if err := rp.w.UpdateCredential(ctx, c); err != nil {
		return Credential{}, fmt.Errorf("passkey: updating credential: %w", err)
	}
	return c, nil
}
