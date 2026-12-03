# Changelog

Notable changes to authkit. The project follows [Semantic
Versioning](https://semver.org/); before v1, minor versions may break the
API.

## Unreleased

### Breaking

- `httpauth.New` requires `SignIn.Members`, and re-checks the user and
  membership on every request, so suspension ends sessions at once.
- `httpauth.Config.AfterSignIn` must be a local path.
- `httpauth.StateStore` adds `State`, which reads pending state without
  consuming it. A forged SSO callback no longer cancels a real sign-in.
- `authkit.Plan` records the `Org` and `Connection` it was resolved under,
  and replaces `ConnectionID` with `Connection.ID`. Stores must refuse a
  plan whose org or connection has changed (`Plan.Stale`) with
  `signin.ErrConflict`.
- `passkey` stores must refuse, atomically, a signature counter that did not
  rise (`passkey.ErrCloned`).
- An org with a SCIM token is SCIM-owned: it refuses just-in-time users and
  memberships.
- Groups synced from an identity provider belong to their connection; two
  connections no longer share a group of the same name. pgstore migration
  0002 adds the column. Synced memberships from before it are dropped at
  each user's next sign-in, so role bindings on old synced groups must be
  recreated.
- `saml` rejects assertions with unknown `Conditions` and NameIDs with
  leading or trailing whitespace.
- `oidc` checks `azp` whenever it is present, and refuses tokens whose
  groups claim overflowed (`oidc.ErrGroupsOverage`).

### Added

- `httpauth.ErrUnsolicited` for callbacks without a sign-in in progress,
  such as IdP-initiated SAML.
- `oidc.Config.EmailVerifiedClaim`, for providers that do not send
  `email_verified`. For Entra ID, use `xms_edov`.

### Security

- Signing in over SAML from another site ends the previous session.
- `passkey` refuses RSA keys over 4096 bits and small-order or
  non-canonical Ed25519 keys.
- SCIM revokes sessions before deprovisioning a user, and when it adopts a
  user who is inactive.
- The passkey sign-in body is size-limited.
