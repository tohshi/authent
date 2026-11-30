# Tenants

[← authent README](../README.md)

A tenant is a separate realm: its own users, credentials, sessions and
settings. The same email address can belong to two different people in
two tenants, and nothing of one tenant is visible from another.

To group users within one tenant, as for the customers of a B2B
application, use [organizations](organizations.md) instead: a user signs
in once and can belong to several of them.

## The default tenant

Every `Auth` has a default tenant, `a.Default()`, whose ID is
`authent.DefaultTenantID`. Its settings are `Config.Tenant`; they are
never stored, so a single-tenant application needs no tenant rows:

```go
a, err := authent.New(authent.Config{
	Store:    st,
	Password: &authent.PasswordPolicy{},
	Tenant: &authent.TenantSettings{
		Name:    "Example",
		Domain:  "example.com",
		Origins: []string{"https://example.com"},
	},
})
t := a.Default()
```

`authhttp` finds the tenant of a request by its host, so the default
tenant needs the `Domain` it is served on.

## Tenants as data

An application with several tenants creates them with the management API
and keeps them in the `Store`:

```go
acme, err := a.CreateTenant(ctx, "acme", authent.TenantSettings{
	Name:    "Acme",
	Domain:  "acme.example.com",
	Origins: []string{"https://acme.example.com"},
	Session: authent.SessionPolicy{IdleTimeout: time.Hour},
})
```

- The ID is 1 to 64 lowercase ASCII letters, digits, hyphens and
  underscores. It is kept with every row of the tenant and cannot change.
- `Domain` is optional and unique among tenants. It is stored in
  lowercase A-labels.
- `Origins` are the web origins of the tenant's application. With
  `Config.Passkey` set, passkeys work on them, with `RPID` as relying
  party ID (by default the host of the first origin). A tenant without
  origins has no passkeys.
- `Name` is shown by passkey and authenticator apps; without it, they
  show the RP ID and `authent`.
- `Issuer` is reserved for the OpenID Provider of a later version.
- `Session` sets the session timeouts of the tenant.
- `Providers` are its social login providers; see
  [social login](social-login.md). Their client secrets are stored
  encrypted with `Config.Secrets`.

Settings are checked when they are written and again when they are read.
Invalid settings fail with `invalid_tenant_settings`, a taken ID with
`tenant_exists`, and a taken domain with `domain_in_use`.

## Getting a tenant per request

```go
t, err := a.Tenant(ctx, "acme")                    // by ID
t, err := a.TenantByDomain(ctx, "acme.example.com") // by domain
res, err := t.SignIn(ctx, authent.Password{Email: email, Password: pw})
```

Both fail with `tenant_not_found` (`ErrNotFound`) for an unknown tenant.
They read the tenant from the store on every call, and the `*Tenant` keeps
the settings it was read with. Get a `*Tenant` for each request rather
than keeping one, so that changed settings take effect. `authhttp` does
this for you; see [HTTP](http.md#tenants).

## Changing and disabling a tenant

```go
s := t.Settings()
s.Disabled = true
t, err = t.UpdateSettings(ctx, s)
```

`UpdateSettings` replaces the settings and returns the tenant with the new
ones. A disabled tenant is still returned by `a.Tenant`, so that it can be
enabled again, but its flows fail with `tenant_disabled` (`ErrForbidden`)
and its sessions are not accepted. Signing out and the management API
keep working. Its data stays: once it is enabled again, sessions that
have not expired meanwhile work again.

The settings of the default tenant are in code: `UpdateSettings` fails for
it with `default_tenant`.

Changing `RPID` makes the passkeys registered under the old one unusable.

## Isolation

- Every store operation takes the tenant, and both conformance suites,
  `storetest` and the internal suite of the core store, check that data
  of one tenant cannot be read, used or changed through another.
- A session token, a pending sign-in, and a reset or verification token
  are unknown outside their tenant.
- Passkeys are looked up within the tenant, so a credential registered in
  one tenant does not sign in to another, even with the same RP ID.
- An account at a social login provider is linked within the tenant, so
  the same account can be a different user in each tenant. A social login
  flow is unknown outside its tenant.
- `Mail.Tenant` tells a `Mailer` which tenant a token is for, so that it
  can build the right link.
- `Event.Tenant` names the tenant of every flow.

## Secrets

`Config.Secrets` encrypts the secrets authent stores, such as TOTP keys
and the client secrets of social login providers. The additional data of
each ciphertext names the tenant, the purpose, and the user or the
provider, so a ciphertext copied to another tenant, user or provider fails
to open instead of being used there.

```go
secrets, err := authent.AESGCM(authent.Key{ID: "k2", Bytes: k2}, authent.Key{ID: "k1", Bytes: k1})
a, err := authent.New(authent.Config{Store: st, Secrets: secrets, TOTP: &authent.TOTPPolicy{}})
```

`AESGCM` seals with AES-256-GCM under the first key and opens what any of
the keys sealed; each ciphertext records its key ID. To rotate, put the
new key first and keep the old ones for as long as values sealed with
them are stored. Keep the keys outside the database. To use a key
management service, implement `authent.Secrets`.
