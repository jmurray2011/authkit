package scim

import (
	"encoding/json"
	"strings"
)

// Filterable attributes, by lower-cased name, mapped to their canonical
// names in [Query].
var (
	userFilterAttrs  = map[string]string{"username": "userName", "externalid": "externalId"}
	groupFilterAttrs = map[string]string{"displayname": "displayName", "externalid": "externalId"}
)

// parseFilter parses the one filter form provisioning clients send:
// attr eq "value". The attribute may carry the core schema URN as a
// prefix. Anything else is an invalidFilter error, never a silent
// match-all.
func parseFilter(f string, allowed map[string]string, schema string) (attr, value string, err error) {
	f = strings.TrimSpace(f)
	name, rest, ok := strings.Cut(f, " ")
	if !ok {
		return "", "", badf(typeInvalidFilt, "filter %q is not of the form attr eq \"value\"", f)
	}
	name = strings.TrimPrefix(strings.ToLower(name), strings.ToLower(schema)+":")
	attr, ok = allowed[name]
	if !ok {
		return "", "", badf(typeInvalidFilt, "filtering on %q is not supported", name)
	}
	op, lit, ok := strings.Cut(strings.TrimSpace(rest), " ")
	if !ok || !equalFoldASCII(op, "eq") {
		return "", "", badf(typeInvalidFilt, "only the eq operator is supported")
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(lit)), &value); err != nil {
		return "", "", badf(typeInvalidFilt, "filter value %s is not a quoted string", strings.TrimSpace(lit))
	}
	return attr, value, nil
}
