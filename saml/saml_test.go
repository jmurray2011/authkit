package saml_test

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/jmurray2011/authkit"
	"github.com/jmurray2011/authkit/saml"
)

const conn authkit.ConnectionID = "conn_adfs"

var epoch = time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

type fixture struct {
	t   *testing.T
	idp *fakeIDP
	c   *saml.Connector
	now time.Time
}

func setup(t *testing.T, edit ...func(*saml.Config)) *fixture {
	t.Helper()
	f := &fixture{t: t, idp: newIDP(t, epoch.Add(24*time.Hour)), now: epoch}
	cfg := saml.Config{
		ConnectionID:    conn,
		EntityID:        spEntity,
		ACSURL:          acsURL,
		Provider:        f.idp.provider(),
		GroupsAttribute: "groups",
		Now:             func() time.Time { return f.now },
	}
	for _, e := range edit {
		e(&cfg)
	}
	c, err := saml.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.c = c
	return f
}

func (f *fixture) begin() saml.Pending {
	f.t.Helper()
	_, p, err := f.c.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func TestFinish(t *testing.T) {
	tests := []struct {
		name string
		sign func(*build)
	}{
		{"signed assertion", func(b *build) { b.signAssertion(dsig.RSASHA256SignatureMethod) }},
		{"signed response", func(b *build) { b.signResponse() }},
		{"both signed", func(b *build) { b.signAssertion(dsig.RSASHA512SignatureMethod).signResponse() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			p := f.begin()
			b := f.idp.respond(t, p, f.now)
			tt.sign(b)
			got, err := f.c.Finish(p, b.form(p))
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}
			if got.ConnectionID != conn || got.Subject != "u-123" || got.Email != "ann@acme.com" ||
				got.EmailVerified || !slices.Equal(got.Groups, []string{"eng", "admins"}) {
				t.Errorf("Finish = %+v", got)
			}
		})
	}
}

func TestFinishEmail(t *testing.T) {
	t.Run("TrustEmail marks it verified", func(t *testing.T) {
		f := setup(t, func(c *saml.Config) { c.TrustEmail = true })
		p := f.begin()
		got, err := f.c.Finish(p, f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p))
		if err != nil || !got.EmailVerified {
			t.Fatalf("Finish = %+v, %v; want verified email", got, err)
		}
	})
	t.Run("falls back to an emailAddress NameID", func(t *testing.T) {
		f := setup(t, func(c *saml.Config) { c.TrustEmail = true })
		p := f.begin()
		b := f.idp.respond(t, p, f.now)
		b.find("./saml:AttributeStatement").Parent().RemoveChild(b.find("./saml:AttributeStatement"))
		id := b.find("./saml:Subject/saml:NameID")
		id.SetText("bob@acme.com")
		id.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
		got, err := f.c.Finish(p, b.signAssertion(dsig.RSASHA256SignatureMethod).form(p))
		if err != nil || got.Email != "bob@acme.com" || !got.EmailVerified {
			t.Fatalf("Finish = %+v, %v; want bob@acme.com, verified", got, err)
		}
	})
}

// TestFinishSignatureAttacks covers attacks on the signature: missing,
// broken, weak, foreign, and the signature-wrapping family.
func TestFinishSignatureAttacks(t *testing.T) {
	tests := []struct {
		name string
		make func(*fixture, saml.Pending) []byte
		want error
	}{
		{
			name: "unsigned",
			make: func(f *fixture, p saml.Pending) []byte { return f.idp.respond(f.t, p, f.now).bytes() },
			want: saml.ErrInvalidSignature,
		},
		{
			name: "NameID changed after signing",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				b.find("./saml:Subject/saml:NameID").SetText("admin")
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "SHA-1 signature",
			make: func(f *fixture, p saml.Pending) []byte {
				return f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA1SignatureMethod).bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "signed by an untrusted key",
			make: func(f *fixture, p saml.Pending) []byte {
				other := newIDP(f.t, epoch.Add(24*time.Hour))
				return other.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "reference by empty URI",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				b.find("./ds:Signature/ds:SignedInfo/ds:Reference").CreateAttr("URI", "")
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			// The digest never covers the Signature element itself, so a
			// second signature hidden inside the first is invisible to the
			// cryptography; goxmldsig verifies the outer one and ignores it.
			// Two candidate signatures is ambiguity, and is refused.
			name: "second signature hidden in the first's KeyInfo",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				b.find("./ds:Signature/ds:KeyInfo").AddChild(b.find("./ds:Signature").Copy())
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			// The enveloped transform removes the signature wherever it
			// sits, so this still verifies cryptographically. The schema
			// puts it directly under the signed element; anything else is
			// refused as ambiguous.
			name: "signature nested below the signed element",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				sig := b.find("./ds:Signature")
				b.assertion().RemoveChild(sig)
				b.find("./saml:Subject").AddChild(sig)
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "XSW: unsigned assertion beside the signed one",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				evil := b.assertion().Copy()
				evil.RemoveChild(evil.FindElement("./ds:Signature"))
				evil.FindElement("./saml:Subject/saml:NameID").SetText("admin")
				b.root().InsertChildAt(b.assertion().Index(), evil)
				return b.bytes()
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "XSW: evil assertion wrapping the signed one",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				legit := b.assertion()
				evil := legit.Copy()
				evil.RemoveChild(evil.FindElement("./ds:Signature"))
				evil.FindElement("./saml:Subject/saml:NameID").SetText("admin")
				advice := evil.CreateElement("saml:Advice")
				b.root().RemoveChild(legit)
				advice.AddChild(legit)
				b.root().AddChild(evil)
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "XSW: signed assertion's signature moved onto an evil one",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				legit := b.assertion()
				evil := legit.Copy()
				evil.FindElement("./saml:Subject/saml:NameID").SetText("admin")
				legit.RemoveChild(legit.FindElement("./ds:Signature"))
				b.root().RemoveChild(legit)
				evil.CreateElement("saml:Advice").AddChild(legit)
				b.root().AddChild(evil)
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "XSW: signature copied onto an evil assertion that also wraps the original",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod)
				legit := b.assertion()
				evil := legit.Copy()
				evil.FindElement("./saml:Subject/saml:NameID").SetText("admin")
				b.root().RemoveChild(legit)
				evil.CreateElement("saml:Advice").AddChild(legit)
				b.root().AddChild(evil)
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "XSW: signed response wrapped in an unsigned one",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signResponse()
				outer := f.idp.respond(f.t, p, f.now)
				outer.assertion().FindElement("./saml:Subject/saml:NameID").SetText("admin")
				outer.root().CreateElement("samlp:Extensions").AddChild(b.root().Copy())
				return outer.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
		{
			name: "assertion added to a signed response",
			make: func(f *fixture, p saml.Pending) []byte {
				b := f.idp.respond(f.t, p, f.now).signResponse()
				b.root().AddChild(b.assertion().Copy())
				return b.bytes()
			},
			want: saml.ErrInvalidSignature,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			p := f.begin()
			got, err := f.c.Finish(p, post(tt.make(f, p), p))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Finish = %+v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

// TestFinishCommentTruncation inserts a comment into signed values after
// signing. Exclusive canonicalization ignores comments, so the signature
// still verifies; a library that reads only the text before the comment
// would see "ann@acme.com" instead of the signed value.
func TestFinishCommentTruncation(t *testing.T) {
	f := setup(t)
	p := f.begin()
	b := f.idp.respond(t, p, f.now)
	b.find("./saml:Subject/saml:NameID").SetText("ann@acme.com.evil.example")
	b.find("./saml:AttributeStatement/saml:Attribute/saml:AttributeValue").SetText("ann@acme.com.evil.example")
	b.signAssertion(dsig.RSASHA256SignatureMethod)
	for _, path := range []string{"./saml:Subject/saml:NameID", "./saml:AttributeStatement/saml:Attribute/saml:AttributeValue"} {
		el := b.find(path)
		el.SetText("ann@acme.com")
		el.CreateComment("")
		el.CreateText(".evil.example")
	}
	got, err := f.c.Finish(p, b.form(p))
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got.Subject != "ann@acme.com.evil.example" || got.Email != "ann@acme.com.evil.example" {
		t.Errorf("Finish = %+v; read a truncated value", got)
	}
}

// TestFinishUnsolicitedWithEmptyRequestID pairs an unsolicited response with
// a pending sign-in that has no request ID. The two would match on
// InResponseTo, both being empty, so the empty ID must be refused outright.
func TestFinishUnsolicitedWithEmptyRequestID(t *testing.T) {
	f := setup(t)
	p := f.begin()
	p.RequestID = ""
	b := f.idp.respond(t, p, f.now)
	b.find(".//saml:SubjectConfirmationData").RemoveAttr("InResponseTo")
	b.root().RemoveAttr("InResponseTo")
	if _, err := f.c.Finish(p, b.signAssertion(dsig.RSASHA256SignatureMethod).form(p)); !errors.Is(err, saml.ErrInvalidResponse) {
		t.Fatalf("Finish error = %v, want %v", err, saml.ErrInvalidResponse)
	}
}

func TestFinishResponseChecks(t *testing.T) {
	tests := []struct {
		name string
		edit func(*build) // before signing
		sign func(*build)
		want error
	}{
		{
			name: "audience is another service provider",
			edit: func(b *build) {
				b.find("./saml:Conditions/saml:AudienceRestriction/saml:Audience").SetText("https://other.example")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "one of two audience restrictions excludes us",
			edit: func(b *build) {
				ar := b.find("./saml:Conditions").CreateElement("saml:AudienceRestriction")
				ar.CreateElement("saml:Audience").SetText("https://other.example")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "no audience restriction",
			edit: func(b *build) {
				c := b.find("./saml:Conditions")
				c.RemoveChild(c.FindElement("./saml:AudienceRestriction"))
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "condition of a type the SP does not understand",
			edit: func(b *build) {
				c := b.find("./saml:Conditions").CreateElement("saml:Condition")
				c.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
				c.CreateAttr("xsi:type", "saml:AudienceRestrictionType")
				c.CreateElement("saml:Audience").SetText("https://other.example")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "condition from another namespace",
			edit: func(b *build) {
				c := b.find("./saml:Conditions").CreateElement("x:Restriction")
				c.CreateAttr("xmlns:x", "urn:example:conditions")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "one-time use is understood",
			edit: func(b *build) { b.find("./saml:Conditions").CreateElement("saml:OneTimeUse") },
		},
		{
			name: "NameID padded with whitespace",
			edit: func(b *build) {
				id := b.find("./saml:Subject/saml:NameID")
				id.SetText(" " + id.Text() + " ")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "recipient is another ACS",
			edit: func(b *build) {
				b.find(".//saml:SubjectConfirmationData").CreateAttr("Recipient", "https://other.example/acs")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "unsolicited (IdP-initiated)",
			edit: func(b *build) {
				b.find(".//saml:SubjectConfirmationData").RemoveAttr("InResponseTo")
				b.root().RemoveAttr("InResponseTo")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "subject confirmation is not bearer",
			edit: func(b *build) {
				b.find(".//saml:SubjectConfirmation").CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key")
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "subject confirmation has NotBefore",
			edit: func(b *build) {
				b.find(".//saml:SubjectConfirmationData").CreateAttr("NotBefore", epoch.Format(time.RFC3339))
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "subject confirmation expired",
			edit: func(b *build) {
				b.find(".//saml:SubjectConfirmationData").CreateAttr("NotOnOrAfter", epoch.Add(-3*time.Minute).Format(time.RFC3339))
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "conditions not yet valid",
			edit: func(b *build) {
				b.find("./saml:Conditions").CreateAttr("NotBefore", epoch.Add(5*time.Minute).Format(time.RFC3339))
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "conditions expired",
			edit: func(b *build) {
				b.find("./saml:Conditions").CreateAttr("NotOnOrAfter", epoch.Add(-3*time.Minute).Format(time.RFC3339))
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "conditions without NotOnOrAfter",
			edit: func(b *build) { b.find("./saml:Conditions").RemoveAttr("NotOnOrAfter") },
			want: saml.ErrInvalidResponse,
		},
		{
			name: "assertion from another issuer",
			edit: func(b *build) { b.find("./saml:Issuer").SetText("https://evil.example") },
			want: saml.ErrInvalidResponse,
		},
		{
			name: "no AuthnStatement",
			edit: func(b *build) { b.assertion().RemoveChild(b.find("./saml:AuthnStatement")) },
			want: saml.ErrInvalidResponse,
		},
		{
			name: "duplicate attribute",
			edit: func(b *build) {
				st := b.find("./saml:AttributeStatement")
				st.AddChild(st.FindElement("./saml:Attribute").Copy())
			},
			want: saml.ErrInvalidResponse,
		},
		{
			name: "signed response to another ACS",
			edit: func(b *build) { b.root().CreateAttr("Destination", "https://other.example/acs") },
			sign: func(b *build) { b.signResponse() },
			want: saml.ErrInvalidResponse,
		},
		{
			name: "signed response from another issuer",
			edit: func(b *build) { b.root().FindElement("./saml:Issuer").SetText("https://evil.example") },
			sign: func(b *build) { b.signResponse() },
			want: saml.ErrInvalidResponse,
		},
		{
			name: "encrypted assertion",
			edit: func(b *build) { b.root().CreateElement("saml:EncryptedAssertion") },
			want: saml.ErrUnsupported,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			p := f.begin()
			b := f.idp.respond(t, p, f.now)
			tt.edit(b)
			if tt.sign == nil {
				b.signAssertion(dsig.RSASHA256SignatureMethod)
			} else {
				tt.sign(b)
			}
			got, err := f.c.Finish(p, b.form(p))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Finish = %+v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestFinishPendingChecks(t *testing.T) {
	tests := []struct {
		name string
		edit func(*fixture, *saml.Pending, url.Values)
		want error
	}{
		{"RelayState mismatch", func(_ *fixture, _ *saml.Pending, v url.Values) { v.Set("RelayState", "forged") }, saml.ErrRelayStateMismatch},
		{"other connection", func(_ *fixture, p *saml.Pending, _ url.Values) { p.ConnectionID = "conn_other" }, saml.ErrWrongConnection},
		{"pending expired", func(f *fixture, _ *saml.Pending, _ url.Values) { f.now = f.now.Add(time.Hour) }, saml.ErrExpired},
		{"empty request ID", func(_ *fixture, p *saml.Pending, _ url.Values) { p.RequestID = "" }, saml.ErrInvalidResponse},
		{"no SAMLResponse", func(_ *fixture, _ *saml.Pending, v url.Values) { v.Del("SAMLResponse") }, saml.ErrMissingResponse},
		{"not base64", func(_ *fixture, _ *saml.Pending, v url.Values) { v.Set("SAMLResponse", "%%%") }, saml.ErrMalformed},
		{"oversized", func(_ *fixture, _ *saml.Pending, v url.Values) {
			v.Set("SAMLResponse", strings.Repeat("A", 1<<20+4))
		}, saml.ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			p := f.begin()
			form := f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p)
			tt.edit(f, &p, form)
			if _, err := f.c.Finish(p, form); !errors.Is(err, tt.want) {
				t.Fatalf("Finish error = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestFinishReplay shows a captured response cannot answer a later
// sign-in: it names the earlier request.
func TestFinishReplay(t *testing.T) {
	f := setup(t)
	first := f.begin()
	raw := f.idp.respond(t, first, f.now).signAssertion(dsig.RSASHA256SignatureMethod).bytes()
	if _, err := f.c.Finish(first, post(raw, first)); err != nil {
		t.Fatalf("first Finish: %v", err)
	}
	second := f.begin()
	if _, err := f.c.Finish(second, post(raw, second)); !errors.Is(err, saml.ErrInvalidResponse) {
		t.Fatalf("replayed Finish error = %v, want %v", err, saml.ErrInvalidResponse)
	}
}

func TestFinishExpiredCertificate(t *testing.T) {
	f := setup(t)
	f.idp = newIDP(t, epoch.Add(-time.Hour))
	f2 := setup(t, func(c *saml.Config) { c.Provider = f.idp.provider() })
	p := f2.begin()
	form := f.idp.respond(t, p, f2.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p)
	if _, err := f2.c.Finish(p, form); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("Finish error = %v, want %v", err, saml.ErrInvalidSignature)
	}
}

func TestFinishAllowExpiredCertificates(t *testing.T) {
	expired := newIDP(t, epoch.Add(-time.Hour))
	f := setup(t, func(c *saml.Config) {
		c.Provider = expired.provider()
		c.AllowExpiredCertificates = true
	})
	p := f.begin()
	if _, err := f.c.Finish(p, expired.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p)); err != nil {
		t.Fatalf("expired pinned certificate: %v", err)
	}

	// Still refused: a certificate that is not pinned, and one not yet
	// valid.
	other := newIDP(t, epoch.Add(-time.Hour))
	p = f.begin()
	if _, err := f.c.Finish(p, other.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p)); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Errorf("unpinned certificate: %v", err)
	}
	future := newIDP(t, epoch.Add(72*time.Hour)) // valid from epoch+24h
	g := setup(t, func(c *saml.Config) {
		c.Provider = future.provider()
		c.AllowExpiredCertificates = true
	})
	p = g.begin()
	if _, err := g.c.Finish(p, future.respond(t, p, g.now).signAssertion(dsig.RSASHA256SignatureMethod).form(p)); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Errorf("certificate not yet valid: %v", err)
	}
}

func TestFinishMalformedXML(t *testing.T) {
	tests := []struct {
		name string
		edit func([]byte) []byte
	}{
		{"DOCTYPE", func(b []byte) []byte {
			return append([]byte(`<!DOCTYPE r [<!ENTITY x "y">]>`), b...)
		}},
		{"processing instruction", func(b []byte) []byte { return append([]byte(`<?evil x?>`), b...) }},
		{"attribute with empty prefix", func(b []byte) []byte {
			return bytes.Replace(b, []byte("<samlp:Response "), []byte(`<samlp:Response :x="1" `), 1)
		}},
		{"element with empty prefix", func(b []byte) []byte {
			return bytes.Replace(b, []byte("</samlp:Response>"), []byte("<:x/></samlp:Response>"), 1)
		}},
		{"undeclared prefix", func(b []byte) []byte {
			return bytes.Replace(b, []byte("</samlp:Response>"), []byte("<evil:x/></samlp:Response>"), 1)
		}},
		{"empty prefix binding", func(b []byte) []byte {
			return bytes.Replace(b, []byte("<samlp:Response "), []byte(`<samlp:Response xmlns:e="" `), 1)
		}},
		{"prefix bound to the XML namespace", func(b []byte) []byte {
			return bytes.Replace(b, []byte("<samlp:Response "), []byte(`<samlp:Response xmlns:e="http://www.w3.org/XML/1998/namespace" `), 1)
		}},
		{"not XML", func([]byte) []byte { return []byte("hello") }},
		{"wrong root", func([]byte) []byte { return []byte(`<x xmlns="urn:oasis:names:tc:SAML:2.0:protocol"/>`) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			p := f.begin()
			raw := tt.edit(f.idp.respond(t, p, f.now).signAssertion(dsig.RSASHA256SignatureMethod).bytes())
			if _, err := f.c.Finish(p, post(raw, p)); !errors.Is(err, saml.ErrMalformed) {
				t.Fatalf("Finish error = %v, want %v", err, saml.ErrMalformed)
			}
		})
	}
}

func TestFinishProviderStatus(t *testing.T) {
	f := setup(t)
	p := f.begin()
	b := f.idp.respond(t, p, f.now)
	b.root().RemoveChild(b.assertion())
	b.root().FindElement("./samlp:Status/samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")
	b.root().FindElement("./samlp:Status").CreateElement("samlp:StatusMessage").SetText("user disabled")
	_, err := f.c.Finish(p, b.form(p))
	var se saml.StatusError
	if !errors.As(err, &se) || !strings.HasSuffix(se.Code, ":Responder") || se.Message != "user disabled" {
		t.Fatalf("Finish error = %v, want StatusError Responder", err)
	}
}

func TestBegin(t *testing.T) {
	f := setup(t)
	raw, p, err := f.c.Begin()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != ssoURL || u.Query().Get("RelayState") != p.RelayState {
		t.Fatalf("Begin URL = %s", raw)
	}
	deflated, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	inflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(inflated); err != nil {
		t.Fatal(err)
	}
	req := doc.Root()
	checks := map[string]string{
		"ID":                          p.RequestID,
		"Version":                     "2.0",
		"Destination":                 ssoURL,
		"AssertionConsumerServiceURL": acsURL,
		"ProtocolBinding":             "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
		"IssueInstant":                epoch.Format(time.RFC3339),
	}
	for attr, want := range checks {
		if got := req.SelectAttrValue(attr, ""); got != want {
			t.Errorf("AuthnRequest %s = %q, want %q", attr, got, want)
		}
	}
	if req.Tag != "AuthnRequest" || req.NamespaceURI() != "urn:oasis:names:tc:SAML:2.0:protocol" {
		t.Errorf("root = %s in %s", req.Tag, req.NamespaceURI())
	}
	if iss := req.FindElement("./Issuer"); iss == nil || iss.Text() != spEntity {
		t.Errorf("AuthnRequest has no Issuer %q", spEntity)
	}
	if _, again, _ := f.c.Begin(); again.RequestID == p.RequestID || again.RelayState == p.RelayState {
		t.Error("Begin reused random values")
	}
}

func TestParseMetadata(t *testing.T) {
	idp := newIDP(t, epoch.Add(24*time.Hour))
	got, err := saml.ParseMetadata([]byte(idp.metadata()))
	if err != nil {
		t.Fatalf("ParseMetadata: %v", err)
	}
	if got.EntityID != idpEntity || got.SSOURL != ssoURL || len(got.Certificates) != 1 || !got.Certificates[0].Equal(idp.cert) {
		t.Errorf("ParseMetadata = %+v", got)
	}

	bad := map[string]string{
		"DOCTYPE":             `<!DOCTYPE x>` + idp.metadata()[len(`<?xml version="1.0"?>`):],
		"no redirect SSO":     strings.Replace(idp.metadata(), "HTTP-Redirect", "SOAP", 1),
		"no signing cert":     strings.Replace(idp.metadata(), `use="signing"`, `use="encryption"`, 1),
		"not an entity":       `<x/>`,
		"SP, not IdP":         strings.ReplaceAll(idp.metadata(), "IDPSSODescriptor", "SPSSODescriptor"),
		"garbage cert":        strings.Replace(idp.metadata(), `use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`, `use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>!!`, 1),
		"missing entity ID":   strings.Replace(idp.metadata(), `entityID="`+idpEntity+`"`, "", 1),
		"two IdP descriptors": strings.Replace(idp.metadata(), "</md:EntityDescriptor>", "<md:IDPSSODescriptor/></md:EntityDescriptor>", 1),
	}
	for name, doc := range bad {
		if _, err := saml.ParseMetadata([]byte(doc)); err == nil {
			t.Errorf("ParseMetadata accepted %s", name)
		}
	}
}

func TestMetadata(t *testing.T) {
	f := setup(t)
	b, err := f.c.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		t.Fatal(err)
	}
	if doc.Root().SelectAttrValue("entityID", "") != spEntity {
		t.Errorf("metadata entityID wrong:\n%s", b)
	}
	acs := doc.Root().FindElement(".//AssertionConsumerService")
	if acs == nil || acs.SelectAttrValue("Location", "") != acsURL || acs.SelectAttrValue("Binding", "") != "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" {
		t.Errorf("metadata ACS wrong:\n%s", b)
	}
	if sp := doc.Root().FindElement("./SPSSODescriptor"); sp == nil || sp.SelectAttrValue("WantAssertionsSigned", "") != "true" {
		t.Errorf("metadata does not want signed assertions:\n%s", b)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	idp := newIDP(t, epoch.Add(24*time.Hour))
	base := saml.Config{ConnectionID: conn, EntityID: spEntity, ACSURL: acsURL, Provider: idp.provider()}
	tests := map[string]func(*saml.Config){
		"no connection":      func(c *saml.Config) { c.ConnectionID = "" },
		"no entity ID":       func(c *saml.Config) { c.EntityID = "" },
		"no provider entity": func(c *saml.Config) { c.Provider.EntityID = "" },
		"no certificates":    func(c *saml.Config) { c.Provider.Certificates = nil },
		"plain http ACS":     func(c *saml.Config) { c.ACSURL = "http://app.example/acs" },
		"plain http SSO":     func(c *saml.Config) { c.Provider.SSOURL = "http://idp.example/sso" },
		"relative ACS":       func(c *saml.Config) { c.ACSURL = "/acs" },
	}
	for name, edit := range tests {
		cfg := base
		edit(&cfg)
		if _, err := saml.New(cfg); err == nil {
			t.Errorf("New accepted config with %s", name)
		}
	}
	local := base
	local.ACSURL = "http://localhost:8080/acs"
	if _, err := saml.New(local); err != nil {
		t.Errorf("New rejected a loopback ACS: %v", err)
	}
}
