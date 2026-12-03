package saml_test

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"github.com/jmurray2011/authkit/saml"
)

const (
	xenc   = "http://www.w3.org/2001/04/xmlenc#"
	xenc11 = "http://www.w3.org/2009/xmlenc11#"
	gcm128 = xenc11 + "aes128-gcm"
	gcm256 = xenc11 + "aes256-gcm"
	cbc256 = xenc + "aes256-cbc"
	oaep   = xenc + "rsa-oaep-mgf1p"
	oaep11 = xenc11 + "rsa-oaep"
	rsa15  = xenc + "rsa-1_5"
	sha256 = "http://www.w3.org/2001/04/xmlenc#sha256"
)

// encryption describes how the fake IdP encrypts an assertion.
type encryption struct {
	content   string
	transport string
	digest    string // DigestMethod, if any
	mgf       string // xenc11 MGF, if any
	to        *rsa.PublicKey
	sibling   bool                // EncryptedKey beside, not inside, EncryptedData
	plaintext func([]byte) []byte // edits the plaintext before encryption
	tamper    bool                // flips a ciphertext bit afterwards
	keySize   int                 // overrides the content key size
}

// encryptAssertion replaces the response's assertion with an
// EncryptedAssertion holding it.
func (b *build) encryptAssertion(e encryption) *build {
	b.t.Helper()
	a := b.assertion()
	ctx, err := etreeutils.NSBuildParentContext(a)
	if err != nil {
		b.t.Fatal(err)
	}
	detached, err := etreeutils.NSDetatch(ctx, a)
	if err != nil {
		b.t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(detached)
	pt, err := doc.WriteToBytes()
	if err != nil {
		b.t.Fatal(err)
	}
	if e.plaintext != nil {
		pt = e.plaintext(pt)
	}

	size := 32
	if e.content == gcm128 {
		size = 16
	}
	if e.keySize != 0 {
		size = e.keySize
	}
	cek := make([]byte, size)
	_, _ = rand.Read(cek)
	block, err := aes.NewCipher(cek)
	if err != nil {
		b.t.Fatal(err)
	}
	var ct []byte
	switch e.content {
	case cbc256:
		pad := 16 - len(pt)%16
		padded := append(pt, bytes.Repeat([]byte{byte(pad)}, pad)...)
		iv := make([]byte, 16)
		_, _ = rand.Read(iv)
		ct = make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
		ct = append(iv, ct...)
	default:
		aead, _ := cipher.NewGCM(block)
		nonce := make([]byte, aead.NonceSize())
		_, _ = rand.Read(nonce)
		ct = aead.Seal(nonce, nonce, pt, nil)
	}
	if e.tamper {
		ct[len(ct)/2] ^= 1
	}

	var wrapped []byte
	if e.transport == rsa15 {
		// PKCS#1 v1.5 is refused by name before any decryption, so the
		// bytes need not be a real ciphertext.
		wrapped = make([]byte, e.to.Size())
		_, _ = rand.Read(wrapped)
	} else {
		opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
		if e.digest == sha256 {
			opts.Hash = crypto.SHA256
		}
		if e.mgf == xenc11+"mgf1sha256" {
			opts.MGFHash = crypto.SHA256
		}
		wrapped, err = rsa.EncryptOAEPWithOptions(rand.Reader, e.to, cek, opts)
	}
	if err != nil {
		b.t.Fatal(err)
	}

	ea := etree.NewElement("saml:EncryptedAssertion")
	ed := ea.CreateElement("xenc:EncryptedData")
	ed.CreateAttr("xmlns:xenc", xenc)
	ed.CreateAttr("Type", xenc+"Element")
	ed.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", e.content)
	ek := etree.NewElement("xenc:EncryptedKey")
	em := ek.CreateElement("xenc:EncryptionMethod")
	em.CreateAttr("Algorithm", e.transport)
	if e.digest != "" {
		dm := em.CreateElement("ds:DigestMethod")
		dm.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
		dm.CreateAttr("Algorithm", e.digest)
	}
	if e.mgf != "" {
		m := em.CreateElement("xenc11:MGF")
		m.CreateAttr("xmlns:xenc11", xenc11)
		m.CreateAttr("Algorithm", e.mgf)
	}
	ek.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
	if e.sibling {
		ek.CreateAttr("xmlns:xenc", xenc)
		ea.AddChild(ek)
	} else {
		ki := ed.CreateElement("ds:KeyInfo")
		ki.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
		ki.AddChild(ek)
	}
	ed.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(ct))

	root := b.root()
	var kids []etree.Token
	for _, c := range root.Child {
		if c == a {
			kids = append(kids, ea)
			continue
		}
		kids = append(kids, c)
	}
	root.Child = kids
	return b
}

func spKeys(t *testing.T) saml.KeyPair {
	t.Helper()
	k := newIDP(t, epoch.Add(24*time.Hour))
	return saml.KeyPair{Certificate: k.cert, Key: k.key}
}

func TestEncryptedAssertions(t *testing.T) {
	sp := spKeys(t)
	other := spKeys(t)
	signedAssertion := func(b *build) { b.signAssertion(dsig.RSASHA256SignatureMethod) }
	tests := []struct {
		name       string
		signA      bool // sign the assertion before encrypting
		signR      bool // sign the response after encrypting
		enc        encryption
		want       error
		wantResult bool
	}{
		{"GCM, OAEP-SHA1, signed assertion", true, false, encryption{content: gcm256, transport: oaep}, nil, true},
		{"GCM-128, OAEP explicit SHA1 digest", true, false, encryption{content: gcm128, transport: oaep, digest: "http://www.w3.org/2000/09/xmldsig#sha1"}, nil, true},
		{"xmlenc11 OAEP, SHA-256 digest and MGF", true, false, encryption{content: gcm256, transport: oaep11, digest: sha256, mgf: xenc11 + "mgf1sha256"}, nil, true},
		{"EncryptedKey beside EncryptedData", true, false, encryption{content: gcm256, transport: oaep, sibling: true}, nil, true},
		{"CBC under a signed response", false, true, encryption{content: cbc256, transport: oaep}, nil, true},
		{"CBC in an unsigned response", true, false, encryption{content: cbc256, transport: oaep}, saml.ErrUnsupported, false},
		{"RSA PKCS#1 v1.5 key transport", true, false, encryption{content: gcm256, transport: rsa15}, saml.ErrUnsupported, false},
		{"unsigned assertion, unsigned response", false, false, encryption{content: gcm256, transport: oaep}, saml.ErrInvalidSignature, false},
		{"tampered GCM ciphertext", true, false, encryption{content: gcm256, transport: oaep, tamper: true}, saml.ErrInvalidResponse, false},
		{"encrypted to another key", true, false, encryption{content: gcm256, transport: oaep, to: &other.Key.PublicKey}, saml.ErrInvalidResponse, false},
		{"AES-128 key under an AES-256 label", true, false, encryption{content: gcm256, transport: oaep, keySize: 16}, saml.ErrInvalidResponse, false},
		{"MGF with the 2001 algorithm", true, false, encryption{content: gcm256, transport: oaep, mgf: xenc11 + "mgf1sha256"}, saml.ErrMalformed, false},
		{"DOCTYPE inside the plaintext", true, false, encryption{content: gcm256, transport: oaep, plaintext: func(b []byte) []byte {
			return append([]byte(`<!DOCTYPE x [<!ENTITY e "x">]>`), b...)
		}}, saml.ErrMalformed, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t, func(c *saml.Config) { c.EncryptionKeys = []saml.KeyPair{sp} })
			p := f.begin()
			b := f.idp.respond(t, p, f.now)
			if tt.signA {
				signedAssertion(b)
			}
			if tt.enc.to == nil {
				tt.enc.to = &sp.Key.PublicKey
			}
			b.encryptAssertion(tt.enc)
			if tt.signR {
				b.signResponse()
			}
			got, err := f.c.Finish(p, b.form(p))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Finish = %+v, %v; want %v", got, err, tt.want)
			}
			if tt.wantResult && (got.Subject != "u-123" || got.Email != "ann@acme.com") {
				t.Errorf("Finish = %+v", got)
			}
		})
	}
}

func TestEncryptedAssertionKeyRotation(t *testing.T) {
	old, current := spKeys(t), spKeys(t)
	f := setup(t, func(c *saml.Config) { c.EncryptionKeys = []saml.KeyPair{current, old} })
	for _, to := range []*rsa.PublicKey{&current.Key.PublicKey, &old.Key.PublicKey} {
		p := f.begin()
		b := f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).
			encryptAssertion(encryption{content: gcm256, transport: oaep, to: to})
		if _, err := f.c.Finish(p, b.form(p)); err != nil {
			t.Fatalf("Finish with a configured key: %v", err)
		}
	}
}

func TestEncryptedAssertionWithoutKeys(t *testing.T) {
	f := setup(t)
	p := f.begin()
	sp := spKeys(t)
	b := f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).
		encryptAssertion(encryption{content: gcm256, transport: oaep, to: &sp.Key.PublicKey})
	if _, err := f.c.Finish(p, b.form(p)); !errors.Is(err, saml.ErrUnsupported) {
		t.Fatalf("Finish = %v, want %v", err, saml.ErrUnsupported)
	}
}

func TestPlainAndEncryptedAssertionTogether(t *testing.T) {
	sp := spKeys(t)
	f := setup(t, func(c *saml.Config) { c.EncryptionKeys = []saml.KeyPair{sp} })
	p := f.begin()
	b := f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
	plain := b.assertion().Copy()
	b.encryptAssertion(encryption{content: gcm256, transport: oaep, to: &sp.Key.PublicKey})
	b.root().AddChild(plain)
	if _, err := f.c.Finish(p, b.form(p)); !errors.Is(err, saml.ErrInvalidResponse) {
		t.Fatalf("Finish = %v, want %v", err, saml.ErrInvalidResponse)
	}
}

func TestEncryptionKeyValidation(t *testing.T) {
	a, b := spKeys(t), spKeys(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024) // deliberately weak, to be refused
	if err != nil {
		t.Fatal(err)
	}
	for name, kp := range map[string]saml.KeyPair{
		"mismatched certificate": {Certificate: a.Certificate, Key: b.Key},
		"missing certificate":    {Key: a.Key},
		"short key":              {Certificate: a.Certificate, Key: small},
	} {
		idp := newIDP(t, epoch.Add(24*time.Hour))
		_, err := saml.New(saml.Config{ConnectionID: conn, EntityID: spEntity, ACSURL: acsURL, Provider: idp.provider(), EncryptionKeys: []saml.KeyPair{kp}})
		if err == nil {
			t.Errorf("New accepted %s", name)
		}
	}
}

func TestMetadataPublishesEncryptionKey(t *testing.T) {
	sp := spKeys(t)
	f := setup(t, func(c *saml.Config) { c.EncryptionKeys = []saml.KeyPair{sp, spKeys(t)} })
	md, err := f.c.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(md); err != nil {
		t.Fatal(err)
	}
	kds := doc.Root().FindElements(".//KeyDescriptor")
	if len(kds) != 1 || kds[0].SelectAttrValue("use", "") != "encryption" {
		t.Fatalf("KeyDescriptors:\n%s", md)
	}
	cert := kds[0].FindElement(".//X509Certificate")
	if cert == nil || cert.Text() != base64.StdEncoding.EncodeToString(sp.Certificate.Raw) {
		t.Errorf("published certificate is not the first key's:\n%s", md)
	}
}
