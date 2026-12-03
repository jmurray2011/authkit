package saml

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// XML Encryption namespaces and algorithms.
const (
	nsXENC   = "http://www.w3.org/2001/04/xmlenc#"
	nsXENC11 = "http://www.w3.org/2009/xmlenc11#"

	algAES128GCM = nsXENC11 + "aes128-gcm"
	algAES256GCM = nsXENC11 + "aes256-gcm"
	algAES128CBC = nsXENC + "aes128-cbc"
	algAES256CBC = nsXENC + "aes256-cbc"

	algRSAOAEPMGF1P = nsXENC + "rsa-oaep-mgf1p"
	algRSAOAEP      = nsXENC11 + "rsa-oaep"

	digestSHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
	digestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
	mgf1SHA1     = nsXENC11 + "mgf1sha1"
	mgf1SHA256   = nsXENC11 + "mgf1sha256"
)

// contentKeySize is the AES key size each content algorithm needs.
var contentKeySize = map[string]int{
	algAES128GCM: 16, algAES256GCM: 32,
	algAES128CBC: 16, algAES256CBC: 32,
}

// KeyPair is a service provider key for decrypting assertions, with the
// certificate that publishes it.
type KeyPair struct {
	Certificate *x509.Certificate
	Key         *rsa.PrivateKey
}

func (kp KeyPair) check() error {
	if kp.Key == nil || kp.Certificate == nil {
		return errors.New("saml: encryption key pair needs Key and Certificate")
	}
	if !kp.Key.PublicKey.Equal(kp.Certificate.PublicKey) {
		return errors.New("saml: encryption certificate does not match its key")
	}
	if kp.Key.N.BitLen() < 2048 {
		return errors.New("saml: encryption key is shorter than 2048 bits")
	}
	return nil
}

// errDecrypt is the one error for every failure to decrypt, so that the
// failures cannot be told apart.
var errDecrypt = fmt.Errorf("%w: cannot decrypt assertion", ErrInvalidResponse)

// decryptAssertion decrypts an EncryptedAssertion and returns the
// assertion inside, parsed with the same rules as any response.
//
// Key transport must be RSA-OAEP: PKCS#1 v1.5 is open to Bleichenbacher's
// attack. Content may be AES-GCM, which authenticates the ciphertext, or
// AES-CBC only if authenticated is true, meaning a verified signature
// already covers the ciphertext: an attacker who can alter CBC ciphertext
// can use decryption errors as a padding oracle (Jager and Somorovsky,
// "How to Break XML Encryption", 2011). Every algorithm is checked before
// any decryption, and every decryption failure returns the same error.
func decryptAssertion(ea *etree.Element, keys []KeyPair, authenticated bool) (*etree.Element, error) {
	ed, err := one(ea, nsXENC, "EncryptedData")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if t := ed.SelectAttrValue("Type", ""); t != "" && t != nsXENC+"Element" {
		return nil, fmt.Errorf("%w: EncryptedData type %q", ErrUnsupported, t)
	}
	alg, err := encryptionMethod(ed)
	if err != nil {
		return nil, err
	}
	switch alg {
	case algAES128GCM, algAES256GCM:
	case algAES128CBC, algAES256CBC:
		if !authenticated {
			return nil, fmt.Errorf("%w: AES-CBC is accepted only in a signed response", ErrUnsupported)
		}
	default:
		return nil, fmt.Errorf("%w: content encryption %q", ErrUnsupported, alg)
	}
	ek, err := encryptedKey(ea, ed)
	if err != nil {
		return nil, err
	}
	opts, err := oaepOptions(ek)
	if err != nil {
		return nil, err
	}
	wrapped, err := cipherValue(ek)
	if err != nil {
		return nil, err
	}
	ct, err := cipherValue(ed)
	if err != nil {
		return nil, err
	}

	cek, err := unwrap(wrapped, keys, opts)
	if err != nil || len(cek) != contentKeySize[alg] {
		return nil, errDecrypt
	}
	pt, err := decryptContent(alg, cek, ct)
	if err != nil {
		return nil, errDecrypt
	}
	doc, err := parseXML(pt)
	if err != nil {
		return nil, err
	}
	if !is(doc.Root(), nsAssertion, "Assertion") {
		return nil, fmt.Errorf("%w: encrypted data is not an assertion", ErrInvalidResponse)
	}
	return doc.Root(), nil
}

func encryptionMethod(el *etree.Element) (string, error) {
	em, err := one(el, nsXENC, "EncryptionMethod")
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return em.SelectAttrValue("Algorithm", ""), nil
}

// encryptedKey finds the one EncryptedKey, inside the EncryptedData's
// KeyInfo or beside the EncryptedData; providers use both.
func encryptedKey(ea, ed *etree.Element) (*etree.Element, error) {
	found := children(ea, nsXENC, "EncryptedKey")
	for _, ki := range children(ed, nsDSig, "KeyInfo") {
		found = append(found, children(ki, nsXENC, "EncryptedKey")...)
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("%w: want exactly one EncryptedKey, found %d", ErrMalformed, len(found))
	}
	return found[0], nil
}

// oaepOptions reads the key transport algorithm, refusing anything but
// RSA-OAEP with SHA-1 or SHA-256. SHA-1 is sound inside OAEP, which does
// not rely on collision resistance.
func oaepOptions(ek *etree.Element) (*rsa.OAEPOptions, error) {
	em, err := one(ek, nsXENC, "EncryptionMethod")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	alg := em.SelectAttrValue("Algorithm", "")
	if alg != algRSAOAEPMGF1P && alg != algRSAOAEP {
		return nil, fmt.Errorf("%w: key transport %q", ErrUnsupported, alg)
	}
	if len(children(em, nsXENC, "OAEPparams")) > 0 {
		return nil, fmt.Errorf("%w: OAEP parameters", ErrUnsupported)
	}
	hashOf := map[string]crypto.Hash{"": crypto.SHA1, digestSHA1: crypto.SHA1, digestSHA256: crypto.SHA256}
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	if dm, err := optional(em, nsDSig, "DigestMethod"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	} else if dm != nil {
		h, ok := hashOf[dm.SelectAttrValue("Algorithm", "")]
		if !ok {
			return nil, fmt.Errorf("%w: OAEP digest %q", ErrUnsupported, dm.SelectAttrValue("Algorithm", ""))
		}
		opts.Hash = h
	}
	mgf, err := optional(em, nsXENC11, "MGF")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if mgf != nil {
		if alg != algRSAOAEP {
			return nil, fmt.Errorf("%w: MGF with %q", ErrMalformed, alg)
		}
		switch mgf.SelectAttrValue("Algorithm", "") {
		case mgf1SHA1:
		case mgf1SHA256:
			opts.MGFHash = crypto.SHA256
		default:
			return nil, fmt.Errorf("%w: MGF %q", ErrUnsupported, mgf.SelectAttrValue("Algorithm", ""))
		}
	}
	return opts, nil
}

func cipherValue(el *etree.Element) ([]byte, error) {
	cd, err := one(el, nsXENC, "CipherData")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	cv, err := one(cd, nsXENC, "CipherValue")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	s, err := text(cv)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: CipherValue is not base64", ErrMalformed)
	}
	return b, nil
}

// unwrap decrypts the content key with whichever of keys it was
// encrypted to.
func unwrap(wrapped []byte, keys []KeyPair, opts *rsa.OAEPOptions) ([]byte, error) {
	for _, kp := range keys {
		if cek, err := kp.Key.Decrypt(nil, wrapped, opts); err == nil {
			return cek, nil
		}
	}
	return nil, errDecrypt
}

func decryptContent(alg string, key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	switch alg {
	case algAES128GCM, algAES256GCM:
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		if len(ct) < aead.NonceSize()+aead.Overhead() {
			return nil, errDecrypt
		}
		return aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], nil)
	default: // CBC, only ever reached with authenticated ciphertext
		bs := block.BlockSize()
		if len(ct) < 2*bs || len(ct)%bs != 0 {
			return nil, errDecrypt
		}
		out := make([]byte, len(ct)-bs)
		cipher.NewCBCDecrypter(block, ct[:bs]).CryptBlocks(out, ct[bs:])
		// XML Encryption padding: the last byte counts the padding bytes,
		// whose other values are arbitrary.
		pad := int(out[len(out)-1])
		if pad < 1 || pad > bs {
			return nil, errDecrypt
		}
		return out[:len(out)-pad], nil
	}
}
