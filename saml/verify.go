package saml

import (
	"bytes"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// XML namespaces and URIs from the SAML 2.0 and XML-DSig specifications.
const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"

	bindingPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	methodBearer    = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	formatEmail     = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
)

// Algorithms accepted in signatures. SHA-1 is refused: goxmldsig, and Go's
// x509.Certificate.CheckSignature beneath it, would accept it.
var (
	allowedCanonicalization = map[string]bool{
		string(dsig.CanonicalXML10ExclusiveAlgorithmId):             true,
		string(dsig.CanonicalXML10ExclusiveWithCommentsAlgorithmId): true,
	}
	allowedSignature = map[string]bool{
		dsig.RSASHA256SignatureMethod:   true,
		dsig.RSASHA384SignatureMethod:   true,
		dsig.RSASHA512SignatureMethod:   true,
		dsig.ECDSASHA256SignatureMethod: true,
		dsig.ECDSASHA384SignatureMethod: true,
		dsig.ECDSASHA512SignatureMethod: true,
	}
	allowedDigest = map[string]bool{
		"http://www.w3.org/2001/04/xmlenc#sha256":       true,
		"http://www.w3.org/2001/04/xmldsig-more#sha384": true,
		"http://www.w3.org/2001/04/xmlenc#sha512":       true,
	}
	allowedTransform = map[string]bool{
		string(dsig.EnvelopedSignatureAltorithmId):                  true,
		string(dsig.CanonicalXML10ExclusiveAlgorithmId):             true,
		string(dsig.CanonicalXML10ExclusiveWithCommentsAlgorithmId): true,
	}
)

// maxResponseSize bounds the encoded SAMLResponse. Large group lists make
// real responses tens of kilobytes; a megabyte leaves ample room.
const maxResponseSize = 1 << 20

// parseXML parses untrusted XML. Before parsing it refuses document type
// and entity declarations, processing instructions, and anything that is
// not well-formed under XML Namespaces: names with empty or extra prefix
// parts, empty prefix bindings, and undeclared prefixes. Go's parser
// accepts such names, but other parsers (the identity provider's among
// them) may read them differently, and SAML attacks live in exactly such
// differences.
func parseXML(data []byte) (*etree.Document, error) {
	if err := checkTokens(data); err != nil {
		return nil, err
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if doc.Root() == nil {
		return nil, fmt.Errorf("%w: no root element", ErrMalformed)
	}
	return doc, nil
}

const nsXML = "http://www.w3.org/XML/1998/namespace"

func checkTokens(data []byte) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	var scopes []map[string]bool
	declared := func(prefix string) bool {
		if prefix == "xml" {
			return true
		}
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][prefix] {
				return true
			}
		}
		return false
	}
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return fmt.Errorf("%w: document type or entity declarations are not allowed", ErrMalformed)
		case xml.ProcInst:
			if t.Target != "xml" {
				return fmt.Errorf("%w: processing instructions are not allowed", ErrMalformed)
			}
		case xml.StartElement:
			scope := make(map[string]bool)
			for _, a := range t.Attr {
				if a.Name.Space != "xmlns" {
					continue
				}
				p := a.Name.Local
				if a.Value == "" || p == "xmlns" || (p == "xml") != (a.Value == nsXML) {
					return fmt.Errorf("%w: bad namespace declaration for prefix %q", ErrMalformed, p)
				}
				scope[p] = true
			}
			scopes = append(scopes, scope)
			names := []xml.Name{t.Name}
			for _, a := range t.Attr {
				names = append(names, a.Name)
			}
			for _, n := range names {
				if n.Local == "" || strings.Contains(n.Local, ":") {
					return fmt.Errorf("%w: malformed name %q", ErrMalformed, n.Space+":"+n.Local)
				}
				if n.Space != "" && n.Space != "xmlns" && !declared(n.Space) {
					return fmt.Errorf("%w: undeclared prefix %q", ErrMalformed, n.Space)
				}
			}
		case xml.EndElement:
			if len(scopes) > 0 {
				scopes = scopes[:len(scopes)-1]
			}
		}
	}
}

// verify checks the enveloped signature on el and returns the signed
// content: a fresh element parsed from exactly the bytes the signature
// covers. Callers must read only from the returned element; anything read
// from el itself is unauthenticated.
//
// Beyond the cryptography, verify insists on one unambiguous signature: el
// must have an ID, and exactly one Reference anywhere beneath el may point
// at it, explicitly by "#ID", from a Signature that is el's direct child
// and that uses only allowed algorithms.
//
// With allowExpired, each certificate is tried with the clock clamped to
// its expiry, so an expired but pinned certificate still verifies; one
// that is not yet valid never does.
func verify(el *etree.Element, certs []*x509.Certificate, now time.Time, allowExpired bool) (*etree.Element, error) {
	id := el.SelectAttrValue("ID", "")
	if id == "" {
		return nil, fmt.Errorf("%w: signed element has no ID", ErrInvalidSignature)
	}

	var sig *etree.Element
	refs := 0
	for _, s := range el.FindElements(".//*") {
		if !is(s, nsDSig, "Signature") {
			continue
		}
		for _, r := range s.FindElements("./*/*") {
			if !is(r, nsDSig, "Reference") || !is(r.Parent(), nsDSig, "SignedInfo") {
				continue
			}
			if uri := r.SelectAttrValue("URI", ""); uri == "" || uri == "#"+id {
				refs++
				sig = s
			}
		}
	}
	if refs == 0 {
		return nil, fmt.Errorf("%w: element is not signed", ErrInvalidSignature)
	}
	if refs > 1 || sig.Parent() != el {
		return nil, fmt.Errorf("%w: ambiguous or misplaced signature", ErrInvalidSignature)
	}
	if err := checkAlgorithms(sig, id); err != nil {
		return nil, err
	}

	signed, err := validate(el, certs, now, allowExpired)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if err := checkStable(signed); err != nil {
		return nil, err
	}
	return signed, nil
}

func validate(el *etree.Element, certs []*x509.Certificate, now time.Time, allowExpired bool) (*etree.Element, error) {
	if !allowExpired {
		vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: certs})
		vc.Clock = dsig.NewFakeClockAt(now)
		return vc.Validate(el)
	}
	var errs []error
	for _, c := range certs {
		at := now
		if at.After(c.NotAfter) {
			at = c.NotAfter
		}
		vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{c}})
		vc.Clock = dsig.NewFakeClockAt(at)
		signed, err := vc.Validate(el)
		if err == nil {
			return signed, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func checkAlgorithms(sig *etree.Element, id string) error {
	si, err := one(sig, nsDSig, "SignedInfo")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if err := algorithm(si, "CanonicalizationMethod", allowedCanonicalization); err != nil {
		return err
	}
	if err := algorithm(si, "SignatureMethod", allowedSignature); err != nil {
		return err
	}
	ref, err := one(si, nsDSig, "Reference")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if ref.SelectAttrValue("URI", "") != "#"+id {
		return fmt.Errorf("%w: reference must name the signed element's ID", ErrInvalidSignature)
	}
	if err := algorithm(ref, "DigestMethod", allowedDigest); err != nil {
		return err
	}
	ts, err := one(ref, nsDSig, "Transforms")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	enveloped := false
	for _, t := range ts.ChildElements() {
		alg := t.SelectAttrValue("Algorithm", "")
		if !is(t, nsDSig, "Transform") || !allowedTransform[alg] {
			return fmt.Errorf("%w: transform %q not allowed", ErrInvalidSignature, alg)
		}
		enveloped = enveloped || alg == string(dsig.EnvelopedSignatureAltorithmId)
	}
	if !enveloped {
		return fmt.Errorf("%w: signature is not enveloped", ErrInvalidSignature)
	}
	return nil
}

func algorithm(parent *etree.Element, tag string, allowed map[string]bool) error {
	el, err := one(parent, nsDSig, tag)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if alg := el.SelectAttrValue("Algorithm", ""); !allowed[alg] {
		return fmt.Errorf("%w: %s %q not allowed", ErrInvalidSignature, tag, alg)
	}
	return nil
}

// checkStable re-canonicalizes the signed content and parses it again,
// refusing content whose meaning would shift between parses.
func checkStable(el *etree.Element) error {
	c := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	first, err := c.Canonicalize(el)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(first); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	second, err := c.Canonicalize(doc.Root())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	if !bytes.Equal(first, second) {
		return fmt.Errorf("%w: signed content is unstable across parses", ErrInvalidSignature)
	}
	return nil
}

// detach copies el out of its document with the namespace declarations it
// inherits, so it can be verified on its own.
func detach(el *etree.Element) (*etree.Element, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	d, err := etreeutils.NSDetatch(ctx, el)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return d, nil
}

// is reports whether el is the element tag in namespace ns, whatever prefix
// it uses.
func is(el *etree.Element, ns, tag string) bool {
	return el != nil && el.Tag == tag && el.NamespaceURI() == ns
}

// children returns el's direct children that are tag in namespace ns.
func children(el *etree.Element, ns, tag string) []*etree.Element {
	var out []*etree.Element
	for _, c := range el.ChildElements() {
		if is(c, ns, tag) {
			out = append(out, c)
		}
	}
	return out
}

// one returns el's only child tag in namespace ns.
func one(el *etree.Element, ns, tag string) (*etree.Element, error) {
	cs := children(el, ns, tag)
	if len(cs) != 1 {
		return nil, fmt.Errorf("want exactly one %s in %s, found %d", tag, el.Tag, len(cs))
	}
	return cs[0], nil
}

// optional returns el's child tag in namespace ns, or nil if there is none.
func optional(el *etree.Element, ns, tag string) (*etree.Element, error) {
	cs := children(el, ns, tag)
	switch len(cs) {
	case 0:
		return nil, nil
	case 1:
		return cs[0], nil
	default:
		return nil, fmt.Errorf("want at most one %s in %s, found %d", tag, el.Tag, len(cs))
	}
}

// text returns el's character data with surrounding whitespace trimmed.
// It refuses elements holding anything else; see rawText.
func text(el *etree.Element) (string, error) {
	s, err := rawText(el)
	return strings.TrimSpace(s), err
}

// rawText returns el's character data as is. It refuses elements holding
// anything else, including comments: reading only the text before a
// comment is how SAML libraries have been tricked into truncating a
// signed NameID.
func rawText(el *etree.Element) (string, error) {
	var b strings.Builder
	for _, t := range el.Child {
		cd, ok := t.(*etree.CharData)
		if !ok {
			return "", fmt.Errorf("%s holds more than text", el.Tag)
		}
		b.WriteString(cd.Data)
	}
	return b.String(), nil
}

func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q", s)
	}
	return t, nil
}
