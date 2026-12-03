package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// ParseMetadata reads an identity provider's entity ID, HTTP-Redirect SSO
// endpoint and signing certificates from its SAML metadata document.
//
// Metadata signatures are not checked. Obtain the document over a channel
// you trust, such as an admin uploading it, or fetching it over https from
// the provider.
func ParseMetadata(data []byte) (Provider, error) {
	doc, err := parseXML(data)
	if err != nil {
		return Provider{}, err
	}
	root := doc.Root()
	if !is(root, nsMetadata, "EntityDescriptor") {
		return Provider{}, errors.New("saml: metadata root is not an EntityDescriptor")
	}
	p := Provider{EntityID: root.SelectAttrValue("entityID", "")}
	if p.EntityID == "" {
		return Provider{}, errors.New("saml: metadata has no entityID")
	}
	idp, err := one(root, nsMetadata, "IDPSSODescriptor")
	if err != nil {
		return Provider{}, fmt.Errorf("saml: metadata: %w", err)
	}

	for _, sso := range children(idp, nsMetadata, "SingleSignOnService") {
		if sso.SelectAttrValue("Binding", "") == bindingRedirect {
			p.SSOURL = sso.SelectAttrValue("Location", "")
			break
		}
	}
	if p.SSOURL == "" {
		return Provider{}, errors.New("saml: metadata has no HTTP-Redirect SingleSignOnService")
	}

	for _, kd := range children(idp, nsMetadata, "KeyDescriptor") {
		if use := kd.SelectAttrValue("use", ""); use != "" && use != "signing" {
			continue
		}
		for _, el := range kd.FindElements(".//*") {
			if !is(el, nsDSig, "X509Certificate") {
				continue
			}
			s, err := text(el)
			if err != nil {
				return Provider{}, fmt.Errorf("saml: metadata certificate: %w", err)
			}
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
			if err != nil {
				return Provider{}, fmt.Errorf("saml: metadata certificate: %w", err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return Provider{}, fmt.Errorf("saml: metadata certificate: %w", err)
			}
			p.Certificates = append(p.Certificates, cert)
		}
	}
	if len(p.Certificates) == 0 {
		return Provider{}, errors.New("saml: metadata has no signing certificate")
	}
	return p, nil
}

type spMetadata struct {
	XMLName  xml.Name     `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string       `xml:"entityID,attr"`
	SP       spDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
}

type spDescriptor struct {
	AuthnRequestsSigned        bool            `xml:",attr"`
	WantAssertionsSigned       bool            `xml:",attr"`
	ProtocolSupportEnumeration string          `xml:"protocolSupportEnumeration,attr"`
	Keys                       []keyDescriptor `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
	ACS                        acsEndpoint     `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionConsumerService"`
}

type keyDescriptor struct {
	Use     string           `xml:"use,attr"`
	Cert    string           `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
	Methods []encryptionHint `xml:"urn:oasis:names:tc:SAML:2.0:metadata EncryptionMethod"`
}

type encryptionHint struct {
	Algorithm string `xml:",attr"`
}

type acsEndpoint struct {
	Binding  string `xml:",attr"`
	Location string `xml:",attr"`
	Index    int    `xml:"index,attr"`
}

// Metadata returns this service provider's SAML metadata, for registering
// it with the identity provider.
func (c *Connector) Metadata() ([]byte, error) {
	sp := spDescriptor{
		WantAssertionsSigned:       true,
		ProtocolSupportEnumeration: nsProtocol,
		ACS:                        acsEndpoint{Binding: bindingPost, Location: c.cfg.ACSURL},
	}
	if len(c.cfg.EncryptionKeys) > 0 {
		sp.Keys = []keyDescriptor{{
			Use:  "encryption",
			Cert: base64.StdEncoding.EncodeToString(c.cfg.EncryptionKeys[0].Certificate.Raw),
			Methods: []encryptionHint{
				{Algorithm: algAES256GCM}, {Algorithm: algAES128GCM}, {Algorithm: algRSAOAEPMGF1P},
			},
		}}
	}
	b, err := xml.MarshalIndent(spMetadata{EntityID: c.cfg.EntityID, SP: sp}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("saml: encoding metadata: %w", err)
	}
	return append([]byte(xml.Header), b...), nil
}
