package saml_test

import (
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/saml"
)

// The connector plugs into httpauth without either importing the other.
var _ httpauth.Provider = (*saml.Connector)(nil)
