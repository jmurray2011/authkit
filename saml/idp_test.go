package saml_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"github.com/jmurray2011/authkit/saml"
)

const (
	spEntity  = "https://app.example/saml"
	acsURL    = "https://app.example/saml/acs"
	idpEntity = "https://idp.example/entity"
	ssoURL    = "https://idp.example/sso"
)

// fakeIDP signs SAML responses the way a real identity provider does.
type fakeIDP struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

func newIDP(t *testing.T, notAfter time.Time) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example"},
		NotBefore:    notAfter.Add(-48 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeIDP{key: key, cert: cert, der: der}
}

// GetKeyPair implements dsig.X509KeyStore.
func (i *fakeIDP) GetKeyPair() (*rsa.PrivateKey, []byte, error) { return i.key, i.der, nil }

// build is a response under construction.
type build struct {
	t   *testing.T
	idp *fakeIDP
	doc *etree.Document
}

// respond builds the default successful response to p at now.
func (i *fakeIDP) respond(t *testing.T, p saml.Pending, now time.Time) *build {
	t.Helper()
	ts := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	xml := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="%[1]s" Destination="%[2]s" InResponseTo="%[3]s">
  <saml:Issuer>%[4]s</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_assert1" Version="2.0" IssueInstant="%[1]s">
    <saml:Issuer>%[4]s</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">u-123</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="%[2]s" InResponseTo="%[3]s" NotOnOrAfter="%[6]s"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="%[7]s" NotOnOrAfter="%[6]s">
      <saml:AudienceRestriction><saml:Audience>%[5]s</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="%[1]s"/>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>ann@acme.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue>eng</saml:AttributeValue><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`, ts(0), acsURL, p.RequestID, idpEntity, spEntity, ts(5*time.Minute), ts(-time.Minute))
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return &build{t: t, idp: i, doc: doc}
}

func (b *build) root() *etree.Element { return b.doc.Root() }

func (b *build) assertion() *etree.Element {
	b.t.Helper()
	a := b.root().FindElement("./saml:Assertion")
	if a == nil {
		b.t.Fatal("response has no assertion")
	}
	return a
}

// find returns the first element matching an etree path, relative to the
// assertion.
func (b *build) find(path string) *etree.Element {
	b.t.Helper()
	el := b.assertion().FindElement(path)
	if el == nil {
		b.t.Fatalf("no element at %s", path)
	}
	return el
}

func (b *build) signer(method string) *dsig.SigningContext {
	b.t.Helper()
	ctx := dsig.NewDefaultSigningContext(b.idp)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(method); err != nil {
		b.t.Fatal(err)
	}
	return ctx
}

// signAssertion signs the assertion in place, the way an IdP that declares
// the saml prefix only on the Response would: the signed assertion relies
// on the inherited declaration.
func (b *build) signAssertion(method string) *build {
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
	signed, err := b.signer(method).SignEnveloped(detached)
	if err != nil {
		b.t.Fatal(err)
	}
	moveSignatureAfterIssuer(signed)
	signed.RemoveAttr("xmlns:saml") // inherited from the Response
	parent := a.Parent()
	parent.InsertChildAt(a.Index(), signed)
	parent.RemoveChild(a)
	return b
}

// signResponse signs the whole response.
func (b *build) signResponse() *build {
	b.t.Helper()
	signed, err := b.signer(dsig.RSASHA256SignatureMethod).SignEnveloped(b.root())
	if err != nil {
		b.t.Fatal(err)
	}
	moveSignatureAfterIssuer(signed)
	b.doc.SetRoot(signed)
	return b
}

// moveSignatureAfterIssuer puts the signature where the SAML schema wants
// it. Its position does not affect the digest.
func moveSignatureAfterIssuer(el *etree.Element) {
	sig := el.FindElement("./ds:Signature")
	issuer := el.FindElement("./saml:Issuer")
	var kids []etree.Token
	for _, c := range el.Child {
		if c == sig {
			continue
		}
		kids = append(kids, c)
		if c == issuer {
			kids = append(kids, sig)
		}
	}
	el.Child = kids
}

func (b *build) bytes() []byte {
	b.t.Helper()
	out, err := b.doc.WriteToBytes()
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// form encodes the response as the provider's POST to the ACS URL.
func (b *build) form(p saml.Pending) url.Values {
	return post(b.bytes(), p)
}

func post(raw []byte, p saml.Pending) url.Values {
	return url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)},
		"RelayState":   {p.RelayState},
	}
}

func (i *fakeIDP) provider() saml.Provider {
	return saml.Provider{EntityID: idpEntity, SSOURL: ssoURL, Certificates: []*x509.Certificate{i.cert}}
}

func (i *fakeIDP) metadata() string {
	cert := base64.StdEncoding.EncodeToString(i.der)
	return fmt.Sprintf(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>bm90IGEgY2VydA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
%s
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, idpEntity, wrap(cert, 64), ssoURL)
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}
