# authent

[![CI](https://github.com/tohshi/authent/actions/workflows/ci.yml/badge.svg)](https://github.com/tohshi/authent/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/tohshi/authent.svg)](https://pkg.go.dev/github.com/tohshi/authent)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

authent is a Go library for application authentication, relationship-based
authorization (ReBAC), and running multi-tenant OpenID Connect and SAML
identity providers.
It supports passwords, passkeys, TOTP, and social login. Use it to sign users
into your application, share sign-in across applications, or protect an MCP
server with OAuth. Use `Tenant.Clients()` to list, look up, and update
OAuth client registrations for a tenant management interface.
[OAuth client management](docs/openid-provider.md#manage-saved-clients)

Keep users and credentials in your SQL database. Mount the `net/http`
handler or call `*authent.Tenant` directly from your application's transport.
The root module depends only on the Go standard library and `golang.org/x`.

> [!WARNING]
> authent is experimental. Until the API stabilizes, releases will increment
> the patch version and often include breaking changes. Do not use authent in
> production.

## Install

```sh
go get github.com/tohshi/authent
```

## Quick start

Open a `*sql.DB` with your database driver, apply the DDL from
`st.Schema()` through your migrations, and supply an `authent.Mailer`
for self-service sign-up. [Storage guide](docs/storage.md) ·
[Email verification guide](docs/email-recovery.md)

```go
st, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.Postgres})
if err != nil {
    return err
}
if err := st.Check(ctx); err != nil {
    return err
}

a, err := authent.New(authent.Config{
    Store:    st,
    Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)},
    Mailer:   mailer,
    Tenant:   &authent.TenantSettings{Domain: "example.com"},
})
if err != nil {
    return err
}

h := authhttp.New(a, authhttp.Options{})
mux.Handle("/auth/", http.StripPrefix("/auth", h))
mux.Handle("/app/", h.Require(app))
```

The handler serves sign-up and sign-in at `POST /auth/sign-up` and
`POST /auth/sign-in`. Protected handlers can read the session with
`authhttp.SessionFrom(r.Context())`. [HTTP guide](docs/http.md)

For a custom transport, use `a.Default()` or resolve a tenant for each
request. Call that tenant's sign-in and session methods directly. Trusted
application code can use `tenant.Users()` to create, list, suspend and
delete users and revoke their sessions. [Getting started](docs/getting-started.md)
Use `TenantSettings.Policy` for tenant-specific authentication and token
security, with deployment defaults and bounds in `Config.SecurityPolicy`.
[Tenant security policies](docs/tenant-security.md)
Set `TenantSettings.AdaptiveMFA` to observe or challenge password sign-ins
from unrecognized browsers. [Adaptive MFA](docs/tenant-security.md#adaptive-mfa)
Set `Config.SignInChallenge` to add a resumable application verification
step after a valid password. [Custom sign-in challenges](docs/passwords.md#custom-sign-in-challenges)
Use organization-scoped password sign-in or SSO to apply an organization's
authentication policy, including when several organizations share an email
domain. [Organizations guide](docs/organizations.md#organization-scoped-sign-in)

With SQL storage, management operations have a durable audit history that
covers tenant, organization, SCIM, OAuth, API key and user support changes.
Applications can record the tenant that authenticated a human operator,
filter by that tenant or request ID, and export history with durable
checkpoints. [Admin audit](docs/observability.md#durable-admin-audit-events)

## Guides

- [Accounts and sessions](docs/getting-started.md) · [Account self-service](docs/account.md) · [Passwords](docs/passwords.md) · [Email verification and recovery](docs/email-recovery.md)
- [Passwordless sign-in and sign-up](docs/passwordless.md)
- [Migrate users and passwords](docs/migration.md)
- [Passkeys](docs/passkeys.md) · [TOTP and recovery codes](docs/mfa.md) · [Social login](docs/social-login.md)
- [HTTP](docs/http.md) · [Tenants](docs/tenants.md) · [Storage](docs/storage.md) · [Observability](docs/observability.md)
- [ReBAC](docs/rebac.md) · [Organizations](docs/organizations.md) · [SAML single sign-on](docs/saml.md) · [OpenID Connect provider](docs/openid-provider.md) · [MCP authorization](docs/mcp.md)

The OpenID Connect and OAuth discovery documents advertise client
authentication for revocation and introspection. Browsers can fetch OAuth
metadata for issuers with or without a path. [Cross-site requests](docs/http.md#cross-site-requests)

See the [feature list](FEATURES.md) for supported flows and deployment options.

## Packages

| Package | Purpose |
|---|---|
| `authent` | Authentication flows, tenant and user management, and authorization checks |
| `authent/authhttp` | HTTP endpoints and middleware for sessions and permissions |
| `authent/sqlstore` | PostgreSQL, MySQL, and SQLite storage through `database/sql` |
| `authent/rebac` | Relationship schemas, tuples, and query types |
| `authent/resource` | OAuth access-token verification and protected resource metadata |
| `authent/store`, `authent/storetest` | Ephemeral store interfaces and conformance tests |
| `github.com/tohshi/authent/pgx` | Native pgx pool and transaction adapter in a separate module |
| `github.com/tohshi/authent/redis` | Redis ephemeral store in a separate module |

## Development

Run `go test -race ./...` from the repository root. The contribution guide
covers lint, fuzzing, and tests against PostgreSQL, MySQL, SQLite, and Redis.
[Contributing](CONTRIBUTING.md)

Report vulnerabilities privately. [Security policy](SECURITY.md)

[MIT license](LICENSE)
