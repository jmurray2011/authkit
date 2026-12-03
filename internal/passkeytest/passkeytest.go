// Package passkeytest is a software passkey Authenticator for tests. It
// builds real WebAuthn responses, signed with real keys, and exposes every
// field so tests can imitate broken or malicious clients.
package passkeytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"testing"
)

var enc = base64.RawURLEncoding

// COSE algorithm identifiers.
const (
	ES256 = -7
	EdDSA = -8
	RS256 = -257
)

// Flags are the authenticator data flags.
const (
	FlagUP = 1 << 0
	FlagUV = 1 << 2
	FlagBE = 1 << 3
	FlagBS = 1 << 4
	FlagAT = 1 << 6
	FlagED = 1 << 7
)

// Authenticator is a software passkey. Its fields are the knobs tests
// turn to imitate broken or malicious clients.
type Authenticator struct {
	Alg    int64
	Signer crypto.Signer
	CredID []byte
	User   []byte // user handle, set on registration
	Count  uint32 // incremented before each use if counting
	Counts bool

	Flags      byte   // flags for the next ceremony; defaults set by New
	RPID       string // RP ID hashed into authenticator data
	Origin     string
	ClientData func(map[string]any) // edits client data before signing
	AuthData   func([]byte) []byte  // edits authenticator data before signing
	COSEKey    []byte               // overrides the encoded public key
	RawID      []byte               // overrides the id reported to the browser
}

func (a *Authenticator) reportedID() string {
	if a.RawID != nil {
		return enc.EncodeToString(a.RawID)
	}
	return enc.EncodeToString(a.CredID)
}

// New returns an authenticator with a fresh key for alg, reporting the
// given RP ID and origin. Its flags claim a verified user and a synced
// (backed-up) passkey.
func New(t *testing.T, alg int64, rpID, origin string) *Authenticator {
	t.Helper()
	a := &Authenticator{Alg: alg, Flags: FlagUP | FlagUV | FlagBE | FlagBS, RPID: rpID, Origin: origin}
	var err error
	switch alg {
	case ES256:
		a.Signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EdDSA:
		_, a.Signer, err = ed25519.GenerateKey(rand.Reader)
	case RS256:
		a.Signer, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	a.CredID = make([]byte, 32)
	_, _ = rand.Read(a.CredID)
	return a
}

// cose encodes the public key as a COSE_Key.
func (a *Authenticator) cose() []byte {
	if a.COSEKey != nil {
		return a.COSEKey
	}
	switch k := a.Signer.Public().(type) {
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		return CBORMap(1, CBORInt(2), 3, CBORInt(ES256), -1, CBORInt(1), -2, CBORBytes(b[1:33]), -3, CBORBytes(b[33:]))
	case ed25519.PublicKey:
		return CBORMap(1, CBORInt(1), 3, CBORInt(EdDSA), -1, CBORInt(6), -2, CBORBytes(k))
	case *rsa.PublicKey:
		return CBORMap(1, CBORInt(3), 3, CBORInt(RS256), -1, CBORBytes(k.N.Bytes()), -2, CBORBytes(big.NewInt(int64(k.E)).Bytes()))
	}
	panic("unknown key")
}

func (a *Authenticator) clientDataJSON(typ, challenge string) []byte {
	cd := map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false}
	if a.ClientData != nil {
		a.ClientData(cd)
	}
	b, _ := json.Marshal(cd)
	return b
}

func (a *Authenticator) header(flags byte) []byte {
	if a.Counts {
		a.Count++
	}
	h := sha256.Sum256([]byte(a.RPID))
	out := append(h[:], flags)
	return binary.BigEndian.AppendUint32(out, a.Count)
}

// Register answers creation options with a registration response.
func (a *Authenticator) Register(t *testing.T, options []byte) []byte {
	t.Helper()
	var o struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	a.User, _ = enc.DecodeString(o.User.ID)
	ad := a.header(a.Flags | FlagAT)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.CredID)))
	ad = append(ad, a.CredID...)
	ad = append(ad, a.cose()...)
	if a.AuthData != nil {
		ad = a.AuthData(ad)
	}
	att := CBORMap("fmt", CBORText("none"), "attStmt", CBORMap(), "authData", CBORBytes(ad))
	return mustJSON(t, map[string]any{
		"id": a.reportedID(), "rawId": a.reportedID(), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc.EncodeToString(a.clientDataJSON("webauthn.create", o.Challenge)),
			"attestationObject": enc.EncodeToString(att),
			"transports":        []string{"internal", "hybrid"},
		},
	})
}

// Login answers request options with an assertion.
func (a *Authenticator) Login(t *testing.T, options []byte) []byte {
	t.Helper()
	var o struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	ad := a.header(a.Flags)
	if a.AuthData != nil {
		ad = a.AuthData(ad)
	}
	cdj := a.clientDataJSON("webauthn.get", o.Challenge)
	return mustJSON(t, map[string]any{
		"id": enc.EncodeToString(a.CredID), "rawId": enc.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc.EncodeToString(cdj),
			"authenticatorData": enc.EncodeToString(ad),
			"signature":         enc.EncodeToString(a.sign(t, ad, cdj)),
			"userHandle":        enc.EncodeToString(a.User),
		},
	})
}

func (a *Authenticator) sign(t *testing.T, ad, cdj []byte) []byte {
	t.Helper()
	cdh := sha256.Sum256(cdj)
	msg := append(append([]byte(nil), ad...), cdh[:]...)
	var sig []byte
	var err error
	switch a.Alg {
	case EdDSA:
		sig, err = a.Signer.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		h := sha256.Sum256(msg)
		sig, err = a.Signer.Sign(rand.Reader, h[:], crypto.SHA256)
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A minimal CBOR encoder, for building Authenticator output.

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
}

// CBORInt encodes an integer.
func CBORInt(n int64) []byte {
	if n >= 0 {
		return cborHead(0, uint64(n))
	}
	return cborHead(1, uint64(-1-n))
}

// CBORBytes encodes a byte string.
func CBORBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }

// CBORText encodes a text string.
func CBORText(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }

// CBORMap encodes alternating keys (int or string) and encoded values.
func CBORMap(kv ...any) []byte {
	out := cborHead(5, uint64(len(kv)/2))
	for i := 0; i < len(kv); i += 2 {
		switch k := kv[i].(type) {
		case int:
			out = append(out, CBORInt(int64(k))...)
		case string:
			out = append(out, CBORText(k)...)
		}
		out = append(out, kv[i+1].([]byte)...)
	}
	return out
}
