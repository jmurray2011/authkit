# authkit

B2B authentication for Go web applications: SAML and OIDC single sign-on,
SCIM 2.0 provisioning, just-in-time provisioning, passkeys, and orgs, groups
and roles. It is headless (no UI) and works with any router and any database.

**Status:** pre-v1. Every piece is in place and tested, including against
Microsoft Entra ID, but expect breaking changes before v1. See
[CHANGELOG.md](CHANGELOG.md).

## Modules

Import only what you use. The core module has no dependencies; adapters
that need third-party code are separate modules.

| Module | Packages | Dependencies |
|---|---|---|
| `github.com/jmurray2011/authkit` | `authkit` (core), `signin`, `httpauth`, `passkey`, `scim`, `memstore`, `storetest` | standard library only |
| `github.com/jmurray2011/authkit/oidc` | OpenID Connect connector | go-oidc, x/oauth2 |
| `github.com/jmurray2011/authkit/saml` | SAML 2.0 service provider | goxmldsig, etree |
| `github.com/jmurray2011/authkit/pgstore` | PostgreSQL store | pgx (PostgreSQL 15+) |

## Design

- **One pipeline.** Every protocol produces the same `authkit.Assertion`,
  and `authkit.Resolve` decides what happens: sign in, link to an existing
  user, or create one just in time.
- **A pure core.** The `authkit` package does no I/O, reads no clock and
  draws no randomness. Callers load the facts, `Resolve` returns a plan, and
  the store applies it, refusing it if the facts changed meanwhile.
- **Tenant-safe by default.** Users are global and reach orgs through
  memberships. An org can vouch only for email addresses in domains it has
  verified, so one tenant cannot link to or squat on another's users.
- **SSO by email.** `POST /sso` finds the org that verified the email's
  domain and starts sign-in through its connection.
- **SCIM owns what it provisions.** An org with a SCIM token refuses
  just-in-time users and memberships, and deprovisioning ends sessions.
- **Permissions.** `RequirePermission` guards routes with the app's roles
  and the store's role bindings, including bindings to groups.

## Usage

```go
pool, err := pgxpool.New(ctx, dsn)
err = pgstore.Migrate(ctx, pool) // creates the "authkit" schema
st := pgstore.New(pool)          // or &memstore.Store{} in tests

okta, err := oidc.New(ctx, oidc.Config{ /* per connection */ })
auth, err := httpauth.New(httpauth.Config{
	SignIn:    &signin.Service{Store: st, Sessions: st, Members: st},
	Sessions:  st,
	State:     st,
	Providers: myProviders, // maps connection IDs to oidc/saml connectors
})

mux.Handle("/auth/", http.StripPrefix("/auth", auth))
mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", &scim.Server{ /* ... */ }))
mux.Handle("/", auth.Authenticate(app)) // httpauth.SessionFrom(r.Context())
```

A store is anything that passes `storetest.Run`, the conformance suite for
the storage contracts. `memstore` and `pgstore` both do.

## Development

```sh
make postgres  # PostgreSQL in Docker for pgstore's tests
make check     # gofumpt, go vet, golangci-lint, go test -race, govulncheck
make fuzz      # every fuzz target, 30s each
```

`make check` must pass before every commit.

## License

[MIT](LICENSE)
