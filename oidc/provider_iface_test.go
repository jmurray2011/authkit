package oidc_test

import (
	"github.com/jmurray2011/authkit/httpauth"
	"github.com/jmurray2011/authkit/oidc"
)

// The connector plugs into httpauth without either importing the other.
var _ httpauth.Provider = (*oidc.Connector)(nil)
