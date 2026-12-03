package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// COSE algorithm identifiers accepted for credential keys, in order of
// preference.
const (
	algEdDSA = -8
	algES256 = -7
	algRS256 = -257
)

var supportedAlgs = []int64{algEdDSA, algES256, algRS256}

// Authenticator data flags (WebAuthn §6.1).
const (
	flagUP = 1 << 0 // user present
	flagUV = 1 << 2 // user verified
	flagBE = 1 << 3 // backup eligible
	flagBS = 1 << 4 // backed up
	flagAT = 1 << 6 // attested credential data included
	flagED = 1 << 7 // extension data included
)

// maxCredentialIDLen is the limit WebAuthn sets on credential IDs.
const maxCredentialIDLen = 1023

// b64 decodes base64url, with or without padding, as browsers' toJSON and
// older libraries produce.
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// checkClientData verifies the client data JSON for a ceremony of kind
// ("webauthn.create" or "webauthn.get"): its type, that it carries
// exactly the challenge we issued, and that it comes from one of our
// origins, not from inside a cross-origin frame.
func (rp *RelyingParty) checkClientData(raw []byte, kind string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return invalid("client data is not JSON")
	}
	if cd.Type != kind {
		return invalid("client data type %q, want %q", cd.Type, kind)
	}
	got, err := b64(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return invalid("challenge does not match")
	}
	if !rp.allowedOrigin(cd.Origin) {
		return invalid("origin %q is not allowed", cd.Origin)
	}
	if cd.CrossOrigin {
		return invalid("cross-origin ceremonies are not allowed")
	}
	return nil
}

func (rp *RelyingParty) allowedOrigin(o string) bool {
	for _, a := range rp.cfg.Origins {
		if o == a {
			return true
		}
	}
	return false
}

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	aaguid    [16]byte
	credID    []byte
	publicKey []byte // COSE_Key, as encoded
}

// parseAuthData parses authenticator data. Attested credential data must
// be present exactly when attested is true, and nothing may follow the
// last field.
func parseAuthData(b []byte, attested bool) (authData, error) {
	if len(b) < 37 {
		return authData{}, invalid("authenticator data too short")
	}
	ad := authData{
		rpIDHash:  b[:32],
		flags:     b[32],
		signCount: binary.BigEndian.Uint32(b[33:37]),
	}
	rest := b[37:]
	if (ad.flags&flagAT != 0) != attested {
		return authData{}, invalid("attested credential data present=%v, want %v", ad.flags&flagAT != 0, attested)
	}
	if attested {
		if len(rest) < 18 {
			return authData{}, invalid("attested credential data too short")
		}
		copy(ad.aaguid[:], rest[:16])
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > maxCredentialIDLen || n > len(rest) {
			return authData{}, invalid("bad credential ID length %d", n)
		}
		ad.credID, rest = rest[:n], rest[n:]
		_, used, err := decodeCBOR(rest)
		if err != nil {
			return authData{}, invalid("credential public key: %v", err)
		}
		ad.publicKey, rest = rest[:used], rest[used:]
	}
	if ad.flags&flagED != 0 {
		ext, used, err := decodeCBOR(rest)
		if err != nil {
			return authData{}, invalid("extensions: %v", err)
		}
		if _, ok := ext.(map[any]any); !ok {
			return authData{}, invalid("extensions are not a map")
		}
		rest = rest[used:]
	}
	if len(rest) != 0 {
		return authData{}, invalid("%d trailing bytes in authenticator data", len(rest))
	}
	return ad, nil
}

// checkAuthData applies the checks common to both ceremonies: the RP ID
// hash, user presence and verification, and backup flag consistency.
func (rp *RelyingParty) checkAuthData(ad authData) error {
	want := sha256.Sum256([]byte(rp.cfg.RPID))
	if subtle.ConstantTimeCompare(ad.rpIDHash, want[:]) != 1 {
		return invalid("RP ID hash does not match %q", rp.cfg.RPID)
	}
	if ad.flags&flagUP == 0 {
		return invalid("user not present")
	}
	if ad.flags&flagUV == 0 {
		return invalid("user not verified")
	}
	if ad.flags&flagBS != 0 && ad.flags&flagBE == 0 {
		return invalid("backed up but not backup eligible")
	}
	return nil
}

// publicKey is a parsed credential public key.
type publicKey struct {
	alg int64
	key crypto.PublicKey
}

// parseCOSEKey parses a COSE_Key, accepting only the algorithms we offer,
// each with its required key type and curve.
func parseCOSEKey(b []byte) (publicKey, error) {
	v, n, err := decodeCBOR(b)
	if err != nil {
		return publicKey{}, invalid("public key: %v", err)
	}
	m, ok := v.(map[any]any)
	if !ok || n != len(b) {
		return publicKey{}, invalid("public key is not a single COSE map")
	}
	integer := func(k int64) (int64, bool) { x, ok := m[k].(int64); return x, ok }
	bytesOf := func(k int64) ([]byte, bool) { x, ok := m[k].([]byte); return x, ok }

	kty, _ := integer(1)
	alg, _ := integer(3)
	switch alg {
	case algES256:
		crv, _ := integer(-1)
		x, okx := bytesOf(-2)
		y, oky := bytesOf(-3)
		if kty != 2 || crv != 1 || !okx || !oky || len(x) != 32 || len(y) != 32 {
			return publicKey{}, invalid("malformed ES256 key")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return publicKey{}, invalid("ES256 key: %v", err)
		}
		return publicKey{alg: alg, key: pub}, nil
	case algEdDSA:
		crv, _ := integer(-1)
		x, ok := bytesOf(-2)
		if kty != 1 || crv != 6 || !ok || len(x) != ed25519.PublicKeySize {
			return publicKey{}, invalid("malformed Ed25519 key")
		}
		if smallOrder(x) {
			return publicKey{}, invalid("degenerate Ed25519 key")
		}
		return publicKey{alg: alg, key: ed25519.PublicKey(x)}, nil
	case algRS256:
		nb, okn := bytesOf(-1)
		eb, oke := bytesOf(-2)
		if kty != 3 || !okn || !oke || len(eb) == 0 || len(eb) > 4 {
			return publicKey{}, invalid("malformed RS256 key")
		}
		mod := new(big.Int).SetBytes(nb)
		exp := new(big.Int).SetBytes(eb).Int64()
		if mod.BitLen() < 2048 || exp < 3 || exp%2 == 0 {
			return publicKey{}, invalid("weak RS256 key")
		}
		// Verifying costs grow with the modulus, and the key is attacker-chosen.
		if mod.BitLen() > maxRSABits {
			return publicKey{}, invalid("oversized RS256 key")
		}
		return publicKey{alg: alg, key: &rsa.PublicKey{N: mod, E: int(exp)}}, nil
	default:
		return publicKey{}, invalid("unsupported algorithm %d", alg)
	}
}

// field25519 is the prime 2^255 - 19 of the curve25519 field.
var field25519 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// x25519Scalar is any X25519 private key; clamping makes it a multiple of
// the cofactor 8, which is what smallOrder relies on.
var x25519Scalar = bytes.Repeat([]byte{9}, 32)

// smallOrder reports whether the Ed25519 public key encoded in pub is
// non-canonical or a point of small order, such as the identity. With such
// a key Go's verifier accepts signatures made without any secret. It maps
// the point to the Montgomery form, where X25519 by a multiple of the
// cofactor sends exactly the small-order points to zero, which crypto/ecdh
// refuses.
func smallOrder(pub []byte) bool {
	le := slices.Clone(pub)
	le[31] &^= 0x80 // the sign of x
	slices.Reverse(le)
	y := new(big.Int).SetBytes(le)
	one := big.NewInt(1)
	if y.Cmp(field25519) >= 0 || y.Cmp(one) == 0 {
		return true
	}
	// u = (1 + y) / (1 - y)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, field25519)
	u := new(big.Int).Add(one, y)
	u.Mul(u, den.ModInverse(den, field25519))
	u.Mod(u, field25519)
	ub := u.FillBytes(make([]byte, 32))
	slices.Reverse(ub)

	curve := ecdh.X25519()
	peer, err := curve.NewPublicKey(ub)
	if err != nil {
		return true
	}
	priv, err := curve.NewPrivateKey(x25519Scalar)
	if err != nil {
		return true
	}
	_, err = priv.ECDH(peer)
	return err != nil
}

// maxRSABits is the largest RS256 modulus accepted. Authenticators use
// 2048 bits.
const maxRSABits = 4096

// verify checks sig over authenticator data and the client data hash.
func (pk publicKey) verify(authData, clientDataJSON, sig []byte) error {
	cdh := sha256.Sum256(clientDataJSON)
	msg := append(append([]byte(nil), authData...), cdh[:]...)
	ok := false
	switch k := pk.key.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		ok = ecdsa.VerifyASN1(k, h[:], sig)
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, msg, sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	if !ok {
		return invalid("signature does not verify")
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidResponse, fmt.Sprintf(format, args...))
}
