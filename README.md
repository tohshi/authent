# authent

[![CI](https://github.com/tohshi/authent/actions/workflows/ci.yml/badge.svg)](https://github.com/tohshi/authent/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/tohshi/authent.svg)](https://pkg.go.dev/github.com/tohshi/authent)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Authentication for Go applications: configure it, and sign-up, sign-in and
sessions work, kept in your own database. Use relationship-based
authorization to protect application resources per tenant, and OpenID
Connect to sign users into other applications. The flows are transport-independent.
`authhttp` serves them over `net/http`, and every part of it can be
replaced. The root module depends only on the Go standard library and
`golang.org/x` modules.

> authent is being redesigned in [stages](FEATURES.md#redesign-stages). The
> API on `main` is incomplete and changes without notice; v0.0.2 was a proof
> of concept with a different API.

```sh
go get github.com/tohshi/authent
```

## Quick start

```go
st, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.Postgres})
// Add st.Schema() to your migrations, and call st.Check(ctx) at startup.
a, err := authent.New(authent.Config{
	Store:    st,
	Password: &authent.PasswordPolicy{},
	Tenant:   &authent.TenantSettings{Domain: "example.com"}, // the host it serves
})

h := authhttp.New(a, authhttp.Options{})
mux.Handle("/auth/", http.StripPrefix("/auth", h)) // POST /auth/sign-up, /auth/sign-in, ...
mux.Handle("/app/", h.Require(app))                // authhttp.SessionFrom(r.Context())
```

Without HTTP:

```go
res, err := a.Default().SignIn(ctx, authent.Password{Email: email, Password: pw})
s, err := a.Default().Session(ctx, res.Session.Token)
```

## Guides

- [Getting started](docs/getting-started.md): flows, errors and hooks
- [Tenants](docs/tenants.md): tenants as data, settings, isolation and
  secrets
- [Storage](docs/storage.md): mapping your users table, schema,
  transactions, and adopting authent in an existing application
- [Passwords](docs/passwords.md): policy, peppers, and importing hashes
- [MFA](docs/mfa.md): TOTP enrollment, recovery codes, and sign-in continuation
- [Passkeys](docs/passkeys.md): WebAuthn registration, sign-in, and step-up
- [Email recovery](docs/email-recovery.md): verification and password reset
- [Social login](docs/social-login.md): OpenID Providers, Google and
  GitHub, and linking accounts
- [HTTP](docs/http.md): endpoints, cookies and headers, tenant resolution,
  cross-site requests
- [OpenID Connect Provider](docs/openid-provider.md)
- [MCP authorization](docs/mcp.md)
- [Observability](docs/observability.md)
- [ReBAC](docs/rebac.md): schemas, relationship management, and permission middleware

See [FEATURES.md](FEATURES.md) for what is implemented, what is planned and
what is out of scope.

## Packages

| Package | Purpose |
|---|---|
| `authent` | `New`, `Config`, `Tenant`, authentication and authorization, tenant management, `Secrets`, errors and codes, `Observer` |
| `authent/authhttp` | `net/http` endpoints and middleware |
| `authent/sqlstore` | Storage in PostgreSQL, MySQL or SQLite through `database/sql` |
| `authent/resource` | OAuth access-token verification and protected resource metadata |
| `authent/rebac` | Relationship schemas, tuples, and query types |
| `authent/store`, `authent/storetest` | Ephemeral storage interfaces and conformance suite |
| `github.com/tohshi/authent/pgx` | Native pgx pool and transaction adapter |
| `github.com/tohshi/authent/redis` | Redis ephemeral store |

## Testing

```sh
go test -race ./...
scripts/fuzz.sh # every fuzz target; set FUZZTIME to change the default 15s
```

The tests include independent RFC, OpenSSL, WebAuthn and py_webauthn vectors
([sources](docs/testing.md)). Tests against real databases are in the
`integration/` module; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
