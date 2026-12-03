// Package saml signs users in through a SAML 2.0 identity provider. It is
// a service provider for the Web Browser SSO profile: requests go out over
// the HTTP-Redirect binding and responses come back over HTTP-POST.
//
// The package is deliberately narrow and strict. It accepts only signed
// assertions answering a request this service provider made. Unsolicited
// (IdP-initiated) responses, SHA-1 signatures and ambiguous documents are
// all refused. Encrypted assertions are decrypted when
// [Config.EncryptionKeys] is set; see [KeyPair] for the algorithms.
//
// Like package oidc it is headless. [Connector.Begin] returns the URL to
// send the browser to and a [Pending] sign-in. The caller keeps the Pending
// value bound to that browser and passes it to [Connector.Finish] with the
// posted form. Finish does not consume it: the caller must, atomically,
// either before calling Finish or after Finish succeeds and before acting
// on the result, so that each Pending completes one sign-in at most.
package saml

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"

	"github.com/jmurray2011/authkit"
)

// Default values for zero [Config] fields.
const (
	DefaultPendingTTL = 10 * time.Minute
	DefaultClockSkew  = 2 * time.Minute
)

// DefaultEmailAttributes are the attribute names searched for the user's
// email when [Config.EmailAttributes] is nil.
var DefaultEmailAttributes = []string{
	"email",
	"mail",
	"emailaddress",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
	"urn:oid:0.9.2342.19200300.100.1.3",
}

// Errors returned by [Connector.Finish]. Callers should treat them all as a
// failed sign-in and start over.
var (
	ErrWrongConnection    = errors.New("saml: pending sign-in is for another connection")
	ErrRelayStateMismatch = errors.New("saml: RelayState does not match pending sign-in")
	ErrExpired            = errors.New("saml: pending sign-in expired")
	ErrMissingResponse    = errors.New("saml: form has no SAMLResponse")
	ErrMalformed          = errors.New("saml: malformed response")
	ErrInvalidSignature   = errors.New("saml: invalid signature")
	ErrUnsupported        = errors.New("saml: unsupported response")
	ErrInvalidResponse    = errors.New("saml: invalid response")
)

// StatusError is a non-success status the provider returned, such as
// "urn:oasis:names:tc:SAML:2.0:status:Requester".
type StatusError struct {
	Code    string
	Message string
}

// Error returns the status code and message.
func (e StatusError) Error() string {
	if e.Message == "" {
		return "saml: provider status " + e.Code
	}
	return "saml: provider status " + e.Code + ": " + e.Message
}

// Provider describes an identity provider, usually read from its metadata
// with [ParseMetadata].
type Provider struct {
	EntityID string
	// SSOURL is the provider's HTTP-Redirect single sign-on endpoint.
	SSOURL string
	// Certificates are the provider's signing certificates. A signature
	// must come from one of them, and they are checked for expiry.
	Certificates []*x509.Certificate
}

// Config configures a [Connector] for one authkit connection.
type Config struct {
	ConnectionID authkit.ConnectionID
	// EntityID is this service provider's entity ID. Assertions must name
	// it as their audience.
	EntityID string
	// ACSURL is this service provider's assertion consumer service: the
	// URL the provider posts responses to. Like the provider's SSOURL, it
	// must use https unless its host is a loopback address.
	ACSURL   string
	Provider Provider
	// EmailAttributes are the attribute names to read the user's email
	// from, in order. Nil means DefaultEmailAttributes. If none is present
	// and the NameID has the emailAddress format, the NameID is used.
	EmailAttributes []string
	// GroupsAttribute names the attribute that lists the user's groups.
	// Empty means the provider sends no groups.
	GroupsAttribute string
	// EncryptionKeys decrypt encrypted assertions. The first key's
	// certificate is published in this service provider's metadata; keep
	// an old key here while providers switch to a new one. Without keys,
	// encrypted assertions are refused.
	EncryptionKeys []KeyPair
	// AllowExpiredCertificates accepts signatures from a pinned provider
	// certificate after it expires. Trust comes from the certificate
	// being pinned in Provider.Certificates, not from its dates, and some
	// providers keep signing with long-expired self-signed certificates.
	// Prefer rotating the certificate; set this only when you cannot.
	AllowExpiredCertificates bool
	// TrustEmail marks the email as verified. SAML has no way to say so,
	// so set it only for a provider the connection's org controls.
	TrustEmail bool
	// ClockSkew is the tolerance applied to the provider's timestamps.
	// Zero means DefaultClockSkew.
	ClockSkew time.Duration
	// PendingTTL bounds how long a sign-in may take. Zero means
	// DefaultPendingTTL.
	PendingTTL time.Duration
	// Now returns the current time. Nil means time.Now.
	Now func() time.Time
}

// Connector runs sign-ins against one provider. Create one with [New]. A
// Connector is safe for concurrent use.
type Connector struct {
	cfg Config
}

// New returns a Connector for cfg.
func New(cfg Config) (*Connector, error) {
	switch {
	case cfg.ConnectionID == "" || cfg.EntityID == "":
		return nil, errors.New("saml: ConnectionID and EntityID are required")
	case cfg.Provider.EntityID == "":
		return nil, errors.New("saml: Provider.EntityID is required")
	case len(cfg.Provider.Certificates) == 0:
		return nil, errors.New("saml: Provider.Certificates is empty")
	}
	if err := checkURL("ACSURL", cfg.ACSURL); err != nil {
		return nil, err
	}
	if err := checkURL("Provider.SSOURL", cfg.Provider.SSOURL); err != nil {
		return nil, err
	}
	for _, kp := range cfg.EncryptionKeys {
		if err := kp.check(); err != nil {
			return nil, err
		}
	}
	cfg.EncryptionKeys = slices.Clone(cfg.EncryptionKeys)
	if cfg.EmailAttributes == nil {
		cfg.EmailAttributes = DefaultEmailAttributes
	}
	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = DefaultClockSkew
	}
	if cfg.PendingTTL == 0 {
		cfg.PendingTTL = DefaultPendingTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.EmailAttributes = slices.Clone(cfg.EmailAttributes)
	cfg.Provider.Certificates = slices.Clone(cfg.Provider.Certificates)
	return &Connector{cfg: cfg}, nil
}

// checkURL requires an absolute https URL, or http on a loopback host for
// local development.
func checkURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("saml: %s %q is not an absolute URL", field, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "localhost" || net.ParseIP(host).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("saml: %s %q must use https", field, raw)
}

// Pending is a sign-in in progress.
type Pending struct {
	ConnectionID authkit.ConnectionID
	// RequestID is the ID of the AuthnRequest. The response must answer it.
	RequestID  string
	RelayState string
	Expires    time.Time
}

type authnRequest struct {
	XMLName                     xml.Name     `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID                          string       `xml:",attr"`
	Version                     string       `xml:",attr"`
	IssueInstant                string       `xml:",attr"`
	Destination                 string       `xml:",attr"`
	AssertionConsumerServiceURL string       `xml:",attr"`
	ProtocolBinding             string       `xml:",attr"`
	Issuer                      string       `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameIDPolicy                nameIDPolicy `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
}

type nameIDPolicy struct {
	AllowCreate bool `xml:",attr"`
}

// Begin starts a sign-in. It returns the provider URL to redirect the
// browser to, carrying an AuthnRequest, and the Pending sign-in to keep
// until [Connector.Finish].
func (c *Connector) Begin() (string, Pending, error) {
	now := c.cfg.Now()
	p := Pending{
		ConnectionID: c.cfg.ConnectionID,
		RequestID:    "_" + rand.Text(),
		RelayState:   rand.Text(),
		Expires:      now.Add(c.cfg.PendingTTL),
	}
	req, err := xml.Marshal(authnRequest{
		ID:                          p.RequestID,
		Version:                     "2.0",
		IssueInstant:                now.UTC().Format(time.RFC3339),
		Destination:                 c.cfg.Provider.SSOURL,
		AssertionConsumerServiceURL: c.cfg.ACSURL,
		ProtocolBinding:             bindingPost,
		Issuer:                      c.cfg.EntityID,
		NameIDPolicy:                nameIDPolicy{AllowCreate: true},
	})
	if err != nil {
		return "", Pending{}, fmt.Errorf("saml: encoding AuthnRequest: %w", err)
	}
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", Pending{}, err
	}
	if _, err := w.Write(req); err != nil {
		return "", Pending{}, err
	}
	if err := w.Close(); err != nil {
		return "", Pending{}, err
	}

	u, err := url.Parse(c.cfg.Provider.SSOURL)
	if err != nil {
		return "", Pending{}, err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(buf.Bytes()))
	q.Set("RelayState", p.RelayState)
	u.RawQuery = q.Encode()
	return u.String(), p, nil
}

// Finish completes the sign-in p from the form the provider posted to the
// assertion consumer service.
//
// The assertion must be signed, either directly or through a signed
// response. Finish reads every value from the signed content only, and
// checks the issuer, the audience, the validity window, a bearer subject
// confirmation for this service provider's ACS URL, and that the response
// answers p's request.
func (c *Connector) Finish(p Pending, form url.Values) (authkit.Assertion, error) {
	if p.ConnectionID != c.cfg.ConnectionID {
		return authkit.Assertion{}, ErrWrongConnection
	}
	// An empty RequestID would match a response with no InResponseTo,
	// which is to say an unsolicited one.
	if p.RequestID == "" {
		return authkit.Assertion{}, fmt.Errorf("%w: pending sign-in has no request ID", ErrInvalidResponse)
	}
	if p.RelayState == "" || !equal(form.Get("RelayState"), p.RelayState) {
		return authkit.Assertion{}, ErrRelayStateMismatch
	}
	now := c.cfg.Now()
	if !now.Before(p.Expires) {
		return authkit.Assertion{}, ErrExpired
	}
	encoded := form.Get("SAMLResponse")
	if encoded == "" {
		return authkit.Assertion{}, ErrMissingResponse
	}
	if len(encoded) > maxResponseSize {
		return authkit.Assertion{}, fmt.Errorf("%w: response exceeds %d bytes", ErrMalformed, maxResponseSize)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	doc, err := parseXML(raw)
	if err != nil {
		return authkit.Assertion{}, err
	}

	assertion, err := c.signedAssertion(doc.Root(), p, now)
	if err != nil {
		return authkit.Assertion{}, err
	}
	return c.checkAssertion(assertion, p, now)
}

// signedAssertion returns the response's single assertion, as signed
// content. When the response itself is signed it also checks the
// response-level fields, which are only trustworthy then.
func (c *Connector) signedAssertion(root *etree.Element, p Pending, now time.Time) (*etree.Element, error) {
	if !is(root, nsProtocol, "Response") {
		return nil, fmt.Errorf("%w: root is not a samlp:Response", ErrMalformed)
	}
	// Report the provider's status first: a failed response carries no
	// assertion, and the status is more useful than "unsigned".
	if err := status(root); err != nil {
		return nil, err
	}
	if len(children(root, nsAssertion, "EncryptedAssertion")) > 0 && len(c.cfg.EncryptionKeys) == 0 {
		return nil, fmt.Errorf("%w: encrypted assertion, but no EncryptionKeys are configured", ErrUnsupported)
	}
	certs := c.cfg.Provider.Certificates

	if len(children(root, nsDSig, "Signature")) > 0 {
		resp, err := verify(root, certs, now, c.cfg.AllowExpiredCertificates)
		if err != nil {
			return nil, err
		}
		if err := c.checkResponse(resp, p); err != nil {
			return nil, err
		}
		// The response signature covers any ciphertext, so it is
		// authenticated before decryption.
		return c.assertionIn(resp, true)
	}

	// Unsigned response: the assertion must carry its own signature,
	// encrypted or not. Anyone can encrypt to our public key.
	a, err := c.assertionIn(root, false)
	if err != nil {
		return nil, err
	}
	d, err := detach(a)
	if err != nil {
		return nil, err
	}
	return verify(d, certs, now, c.cfg.AllowExpiredCertificates)
}

// assertionIn returns parent's one assertion, decrypting it if it is
// encrypted. authenticated reports whether a verified signature covers
// parent, and so any ciphertext in it.
func (c *Connector) assertionIn(parent *etree.Element, authenticated bool) (*etree.Element, error) {
	plain := children(parent, nsAssertion, "Assertion")
	enc := children(parent, nsAssertion, "EncryptedAssertion")
	if len(plain)+len(enc) != 1 {
		return nil, fmt.Errorf("%w: want exactly one assertion, found %d plain and %d encrypted",
			ErrInvalidResponse, len(plain), len(enc))
	}
	if len(plain) == 1 {
		return plain[0], nil
	}
	return decryptAssertion(enc[0], c.cfg.EncryptionKeys, authenticated)
}

func status(resp *etree.Element) error {
	st, err := one(resp, nsProtocol, "Status")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	code, err := one(st, nsProtocol, "StatusCode")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if v := code.SelectAttrValue("Value", ""); v != statusSuccess {
		msg := ""
		if m, _ := optional(st, nsProtocol, "StatusMessage"); m != nil {
			msg, _ = text(m)
		}
		return StatusError{Code: v, Message: msg}
	}
	return nil
}

// checkResponse checks the fields of a signed Response.
func (c *Connector) checkResponse(resp *etree.Element, p Pending) error {
	if err := status(resp); err != nil {
		return err
	}
	if d := resp.SelectAttrValue("Destination", ""); d != c.cfg.ACSURL {
		return invalid("response Destination %q is not this ACS URL", d)
	}
	if irt := resp.SelectAttrValue("InResponseTo", ""); !equal(irt, p.RequestID) {
		return invalid("response does not answer this sign-in's request")
	}
	iss, err := optional(resp, nsAssertion, "Issuer")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if iss != nil {
		if err := c.checkIssuer(iss); err != nil {
			return err
		}
	}
	return nil
}

func (c *Connector) checkIssuer(iss *etree.Element) error {
	v, err := text(iss)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if v != c.cfg.Provider.EntityID {
		return invalid("issuer %q is not this provider", v)
	}
	return nil
}

// checkAssertion checks a signed assertion and extracts the user from it.
func (c *Connector) checkAssertion(a *etree.Element, p Pending, now time.Time) (authkit.Assertion, error) {
	if !is(a, nsAssertion, "Assertion") || a.SelectAttrValue("Version", "") != "2.0" {
		return authkit.Assertion{}, invalid("not a SAML 2.0 assertion")
	}
	iss, err := one(a, nsAssertion, "Issuer")
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if err := c.checkIssuer(iss); err != nil {
		return authkit.Assertion{}, err
	}
	if err := c.checkConditions(a, now); err != nil {
		return authkit.Assertion{}, err
	}
	if len(children(a, nsAssertion, "AuthnStatement")) == 0 {
		return authkit.Assertion{}, invalid("assertion has no AuthnStatement")
	}

	subj, err := one(a, nsAssertion, "Subject")
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if err := c.checkConfirmation(subj, p, now); err != nil {
		return authkit.Assertion{}, err
	}
	nameID, err := one(subj, nsAssertion, "NameID")
	if err != nil {
		return authkit.Assertion{}, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	// The subject is an identifier: compare it as sent, never trimmed, so
	// that " u-123 " cannot sign in as "u-123".
	subject, err := rawText(nameID)
	if err != nil || subject == "" || subject != strings.TrimSpace(subject) {
		return authkit.Assertion{}, invalid("NameID is empty, padded or not plain text")
	}

	attrs, err := attributes(a)
	if err != nil {
		return authkit.Assertion{}, err
	}
	email := ""
	for _, name := range c.cfg.EmailAttributes {
		if v := attrs[name]; len(v) == 1 {
			email = v[0]
			break
		}
	}
	if email == "" && nameID.SelectAttrValue("Format", "") == formatEmail {
		email = subject
	}
	out := authkit.Assertion{
		ConnectionID:  c.cfg.ConnectionID,
		Subject:       subject,
		Email:         email,
		EmailVerified: c.cfg.TrustEmail && email != "",
	}
	if c.cfg.GroupsAttribute != "" {
		out.Groups = attrs[c.cfg.GroupsAttribute]
	}
	return out, nil
}

// checkConditions requires a validity window that includes now and an
// audience restriction naming this service provider. Every
// AudienceRestriction present must name it.
func (c *Connector) checkConditions(a *etree.Element, now time.Time) error {
	cond, err := one(a, nsAssertion, "Conditions")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}
	if err := c.window(cond, now, true); err != nil {
		return err
	}
	// A condition the SP does not understand makes the assertion invalid
	// (SAML Core 2.5.1). OneTimeUse is met by consuming Pending, and
	// ProxyRestriction binds only assertions this SP would issue.
	for _, c := range cond.ChildElements() {
		if !is(c, nsAssertion, "AudienceRestriction") && !is(c, nsAssertion, "OneTimeUse") && !is(c, nsAssertion, "ProxyRestriction") {
			return invalid("unsupported condition %s", c.Tag)
		}
	}
	ars := children(cond, nsAssertion, "AudienceRestriction")
	if len(ars) == 0 {
		return invalid("assertion has no AudienceRestriction")
	}
	for _, ar := range ars {
		ok := false
		for _, au := range children(ar, nsAssertion, "Audience") {
			if v, err := text(au); err == nil && v == c.cfg.EntityID {
				ok = true
			}
		}
		if !ok {
			return invalid("assertion is not for audience %q", c.cfg.EntityID)
		}
	}
	return nil
}

// checkConfirmation requires a bearer SubjectConfirmation for this ACS URL
// that answers p's request and has not expired.
func (c *Connector) checkConfirmation(subj *etree.Element, p Pending, now time.Time) error {
	for _, sc := range children(subj, nsAssertion, "SubjectConfirmation") {
		if sc.SelectAttrValue("Method", "") != methodBearer {
			continue
		}
		data, err := optional(sc, nsAssertion, "SubjectConfirmationData")
		if err != nil || data == nil {
			continue
		}
		if data.SelectAttrValue("Recipient", "") != c.cfg.ACSURL ||
			!equal(data.SelectAttrValue("InResponseTo", ""), p.RequestID) ||
			data.SelectAttr("NotBefore") != nil {
			continue
		}
		if c.window(data, now, false) == nil {
			return nil
		}
	}
	return invalid("no bearer subject confirmation for this ACS URL and request")
}

// window checks el's NotOnOrAfter, which is required, and if checkBefore
// its optional NotBefore, against now, allowing for clock skew.
func (c *Connector) window(el *etree.Element, now time.Time, checkBefore bool) error {
	skew := c.cfg.ClockSkew
	if nb := el.SelectAttr("NotBefore"); nb != nil && checkBefore {
		t, err := parseTime(nb.Value)
		if err != nil {
			return invalid("%v", err)
		}
		if now.Add(skew).Before(t) {
			return invalid("%s is not yet valid", el.Tag)
		}
	}
	na := el.SelectAttr("NotOnOrAfter")
	if na == nil {
		return invalid("%s has no NotOnOrAfter", el.Tag)
	}
	t, err := parseTime(na.Value)
	if err != nil {
		return invalid("%v", err)
	}
	if !now.Add(-skew).Before(t) {
		return invalid("%s has expired", el.Tag)
	}
	return nil
}

// attributes returns the assertion's attribute values by attribute name.
func attributes(a *etree.Element) (map[string][]string, error) {
	out := make(map[string][]string)
	for _, st := range children(a, nsAssertion, "AttributeStatement") {
		for _, at := range children(st, nsAssertion, "Attribute") {
			name := at.SelectAttrValue("Name", "")
			if _, dup := out[name]; dup {
				return nil, invalid("attribute %q appears twice", name)
			}
			vals := []string{}
			for _, v := range children(at, nsAssertion, "AttributeValue") {
				s, err := text(v)
				if err != nil {
					return nil, invalid("attribute %q: %v", name, err)
				}
				vals = append(vals, s)
			}
			out[name] = vals
		}
	}
	return out, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidResponse, fmt.Sprintf(format, args...))
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
