# Changelog

Notable changes to authkit. The project follows [Semantic
Versioning](https://semver.org/); before v1, minor versions may break the
API.

## 0.2.1 - 2026-12-03

- `scim`: PATCH discards filtered paths on attributes outside the model,
  such as `addresses[type eq "work"].region` and
  `phoneNumbers[type eq "work"].value`, which Microsoft Entra ID's default
  mapping sends. They were refused with `invalidPath`, failing every user
  update. Email paths other than `emails[...].value` are still refused.

## 0.2.0 - 2026-12-03

Breaking: stores must implement `TouchSession`, and `pgstore` adds a
migration.

- `httpauth`: `Config.IdleTTL` ends sessions left unused that long, on top
  of their absolute expiry. `Sessions` gains `TouchSession`, and
  `signin.Session` records `LastSeen`.
- `httpauth`: signing out of an SSO session whose provider implements
  `SessionEnder` answers 200 with the provider's `logout_url`, so the
  browser can end the provider's session too; otherwise 204 as before.
- `oidc`: certificate credentials. `ClientCertificate` and `ClientKey`
  sign an RFC 7523 client assertion instead of sending a secret, as
  Microsoft Entra ID accepts.
- `oidc`: `EndSessionURL` and `Config.PostLogoutRedirectURL` for
  RP-initiated logout at providers that advertise an end-session endpoint.
- `memstore`, `pgstore`: store each session's last use.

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
