# Changelog

Notable changes to authkit. The project follows [Semantic
Versioning](https://semver.org/); before v1, minor versions may break the
API.

## 0.1.0 - 2026-12-03

First version.

- `authkit`: the deterministic core. `Resolve` turns an identity provider's
  assertion and the stored facts into a plan: sign in, link, or create just
  in time. Orgs vouch only for verified domains.
- `signin`, `httpauth`: the sign-in flow and HTTP handlers for SSO, SSO by
  email, passkeys, sessions and role-based permissions.
- `oidc`, `saml`: OpenID Connect and SAML 2.0 connectors, tested against
  Microsoft Entra ID.
- `scim`: a SCIM 2.0 server for users and groups. An org with a SCIM token
  is SCIM-owned and refuses just-in-time provisioning.
- `passkey`: WebAuthn registration and sign-in.
- `memstore`, `pgstore`: in-memory and PostgreSQL stores, both checked by
  the `storetest` conformance suite.
