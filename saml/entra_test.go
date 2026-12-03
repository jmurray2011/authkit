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
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/saml"
)

// Microsoft Entra ID's responses, captured from a live tenant and scrubbed
// in testdata/entra, keep Entra's layout: a samlp-prefixed Response around
// an Assertion in the default namespace, its claims named by URI, and for
// encryption an EncryptedKey inside KeyInfo naming the SP key through a
// WS-Security SecurityTokenReference. The tests sign and encrypt them with
// their own keys.

const entraGroups = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"

// entraResponse builds Entra's response to p, unsigned.
func (i *fakeIDP) entraResponse(t *testing.T, p saml.Pending, now time.Time) *build {
	t.Helper()
	raw, err := os.ReadFile("testdata/entra/response.xml")
	if err != nil {
		t.Fatal(err)
	}
	ts := func(d time.Duration) string { return now.Add(d).UTC().Format("2006-01-02T15:04:05.000Z") }
	xml := strings.NewReplacer(
		"$REQUEST_ID", p.RequestID, "$ACS", acsURL, "$AUDIENCE", spEntity, "$ISSUER", idpEntity,
		"$NOW", ts(0), "$NOT_BEFORE", ts(-5*time.Minute), "$NOT_ON_OR_AFTER", ts(time.Hour),
	).Replace(string(raw))
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return &build{t: t, idp: i, doc: doc}
}

func (b *build) entraAssertion() *etree.Element {
	b.t.Helper()
	a := b.root().FindElement("./Assertion")
	if a == nil {
		b.t.Fatal("response has no assertion")
	}
	return a
}

// signAfterIssuer moves the enveloped signature to follow el's Issuer, where
// Entra puts it.
func signAfterIssuer(el *etree.Element) {
	sig := el.FindElement("./ds:Signature")
	var kids []etree.Token
	for _, c := range el.Child {
		if c == sig {
			continue
		}
		kids = append(kids, c)
		if e, ok := c.(*etree.Element); ok && e.Tag == "Issuer" {
			kids = append(kids, sig)
		}
	}
	el.Child = kids
}

func (b *build) entraSignAssertion() *build {
	b.t.Helper()
	a := b.entraAssertion()
	signed, err := b.signer(dsig.RSASHA256SignatureMethod).SignEnveloped(a)
	if err != nil {
		b.t.Fatal(err)
	}
	signAfterIssuer(signed)
	parent := a.Parent()
	parent.InsertChildAt(a.Index(), signed)
	parent.RemoveChild(a)
	return b
}

func (b *build) entraSignResponse() *build {
	b.t.Helper()
	signed, err := b.signer(dsig.RSASHA256SignatureMethod).SignEnveloped(b.root())
	if err != nil {
		b.t.Fatal(err)
	}
	signAfterIssuer(signed)
	b.doc.SetRoot(signed)
	return b
}

// entraEncrypt replaces the assertion with an EncryptedAssertion as Entra
// builds it: AES-256-CBC content, its key wrapped with RSA-OAEP (SHA-1).
func (b *build) entraEncrypt(to *rsa.PublicKey) *build {
	b.t.Helper()
	a := b.entraAssertion()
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
	cek := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(cek)
	_, _ = rand.Read(iv)
	block, err := aes.NewCipher(cek)
	if err != nil {
		b.t.Fatal(err)
	}
	pad := aes.BlockSize - len(pt)%aes.BlockSize
	padded := append(pt, bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	wrapped, err := rsa.EncryptOAEPWithOptions(rand.Reader, to, cek, &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1})
	if err != nil {
		b.t.Fatal(err)
	}

	raw, err := os.ReadFile("testdata/entra/encrypted-assertion.xml")
	if err != nil {
		b.t.Fatal(err)
	}
	xml := strings.NewReplacer(
		"$KEY_CIPHER", base64.StdEncoding.EncodeToString(wrapped),
		"$CONTENT_CIPHER", base64.StdEncoding.EncodeToString(append(iv, ct...)),
	).Replace(string(raw))
	ea := etree.NewDocument()
	if err := ea.ReadFromString(xml); err != nil {
		b.t.Fatal(err)
	}
	parent := a.Parent()
	parent.InsertChildAt(a.Index(), ea.Root())
	parent.RemoveChild(a)
	return b
}

func TestEntraResponses(t *testing.T) {
	sp := spKeys(t)
	tests := []struct {
		name  string
		build func(*build)
		want  error
	}{
		{"assertion signed", func(b *build) { b.entraSignAssertion() }, nil},
		{"encrypted, response and assertion signed", func(b *build) {
			b.entraSignAssertion().entraEncrypt(&sp.Key.PublicKey).entraSignResponse()
		}, nil},
		// Entra's default signing option leaves the response unsigned, and
		// unauthenticated CBC is accepted only under a signed response.
		{"encrypted, assertion signed only", func(b *build) {
			b.entraSignAssertion().entraEncrypt(&sp.Key.PublicKey)
		}, saml.ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t, func(c *saml.Config) {
				c.EncryptionKeys = []saml.KeyPair{sp}
				c.GroupsAttribute = entraGroups
				c.TrustEmail = true
			})
			p := f.begin()
			b := f.idp.entraResponse(t, p, f.now)
			tt.build(b)
			got, err := f.c.Finish(p, b.form(p))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Finish = %+v, %v; want %v", got, err, tt.want)
			}
			if tt.want != nil {
				return
			}
			want := authkit.Assertion{
				ConnectionID: conn, Subject: "pairwise-ann-saml", Email: "ann@acme.com", EmailVerified: true,
				Groups: []string{"7c6d5e4f-3a2b-4c1d-8e9f-0a1b2c3d4e5f"},
			}
			if got.ConnectionID != want.ConnectionID || got.Subject != want.Subject || got.Email != want.Email ||
				got.EmailVerified != want.EmailVerified || !slices.Equal(got.Groups, want.Groups) {
				t.Errorf("Finish = %+v, want %+v", got, want)
			}
		})
	}
}

// TestEntraResponseWithoutEmailClaim covers an app whose claims lack
// emailaddress, as Entra sends when its default claims were never set up:
// the UPN in the name claim is not an email address and must not be used
// as one.
func TestEntraResponseWithoutEmailClaim(t *testing.T) {
	f := setup(t, func(c *saml.Config) { c.GroupsAttribute = entraGroups; c.TrustEmail = true })
	p := f.begin()
	b := f.idp.entraResponse(t, p, f.now)
	for _, at := range b.entraAssertion().FindElements("./AttributeStatement/Attribute") {
		if strings.HasSuffix(at.SelectAttrValue("Name", ""), "/emailaddress") {
			at.Parent().RemoveChild(at)
		}
	}
	b.entraSignAssertion()
	got, err := f.c.Finish(p, b.form(p))
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got.Email != "" || got.Subject != "pairwise-ann-saml" {
		t.Errorf("Finish = %+v, want the subject with no email", got)
	}
}
