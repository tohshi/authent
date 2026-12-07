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
	Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)},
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
- `Issuer` identifies the tenant as an [OpenID Provider](openid-provider.md).
- `Session` sets the session timeouts of the tenant.
- `Providers` are its social login providers; see
  [social login](social-login.md). Their client secrets are stored
  encrypted with `Config.Secrets`.

Settings are checked when they are written and again when they are read.
Invalid settings fail with `invalid_tenant_settings`, a taken ID with
`tenant_exists`, and a taken domain with `domain_in_use`.

## Getting a tenant per request

```go
t, err := a.Tenant(ctx, "acme") // by ID
if err != nil {
    return err
}
res, err := t.SignIn(ctx, authent.Password{Email: email, Password: pw})
```

To look up the tenant by domain, use this call in place of the ID lookup.

```go
t, err := a.TenantByDomain(ctx, "acme.example.com")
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

## Account and authentication policy

Set `TenantSettings.Policy` to choose rules for a tenant. Nil booleans
and zero durations inherit the operator configuration or the built-in
defaults. A pointer to `false` explicitly turns a setting off. Policies
live in tenant settings and work with existing stores.

```go
acme, err := a.CreateTenant(ctx, "acme", authent.TenantSettings{
	Domain: "acme.example.com",
	Policy: &authent.TenantPolicy{
		PasswordSignUp:       new(false),
		SocialSignUp:         new(false),
		RequireVerifiedEmail: new(true),
		RequireMFA:           new(true),
		PasswordMinLength:    20,
		ReauthenticationWindow: 5 * time.Minute,
	},
})
```

This configuration needs an enabled passkey or TOTP method. Password
accounts can be created by the application using `Users.Provision`.
Set `EmailVerified` only after independently establishing that the user
owns the address. This lets a provisioned user accept an organization
invitation even when public enrollment is closed.

- `PasswordSignUp` and `SocialSignUp` control public password
  registration and creation of new accounts through social or
  organization providers. Existing links and trusted verified-email
  auto-linking to an already verified account remain available. Public
  email and passkey sign-up are controlled by `TenantSettings.Passwordless`.
- `RequireVerifiedEmail` inherits the presence of a mailer. A tenant
  without a mailer can rely on a provider that vouches for email,
  existing verified credentials, or trusted provisioning where a
  supported method is available. Email sign-in and verified-email
  auto-linking require verified addresses independently of this setting.
  To transition existing unverified accounts, enable mail verification
  before enforcing the requirement.
- `PasswordEnabled`, `PasskeyEnabled`, and `TOTPEnabled` select methods
  the operator enabled. Disabling TOTP also disables its recovery codes.
  Password sign-up, add, change, reset, and trusted password provisioning
  enforce the effective new-password rules. The operator's explicit
  minimum is the default floor and its maximum is a ceiling. Tenant blocklist
  entries are added to the operator's entries. `RequireBreachCheck`
  uses `Config.PasswordBreachChecker` if the operator has not already
  required a checker in `Config.Password.Breaches`.
- `RequireMFA` accepts a user-verified passkey or a primary sign-in
  followed by an allowed second factor. Remembered devices
  cannot satisfy it. See [mandatory MFA](mfa.md#mandatory-mfa) for enrollment
  and recovery.
- `PasskeyAttestation` selects a profile from `Config.Passkey.Attestation`.
  A profile requires direct attestation trusted by its certificate roots
  or FIDO metadata. Names use the same character and length rules as
  tenant IDs. Existing passkeys can still sign in. A registration must
  satisfy the profile selected when it completes.
- `OrganizationsEnabled` lets a tenant opt out of the organization
  capability. Data and relationship tuples stay in the store. Access
  through organization relationships, organization API keys, SSO, SCIM,
  and organization operations is disabled until the feature is enabled
  again. Roles come from the operator's ReBAC schema.

The [tenant security guide](tenant-security.md) covers deployment defaults
and bounds, per-operation reauthentication, rate limits, compromise
checks, Argon2id, WebAuthn, and per-client OAuth lifetimes.

### Flow and token lifetimes

Durations below use whole seconds, except for `InvitationTTL`, which
accepts any positive duration up to 30 days. A zero value inherits the
default. The security guide lists the operator bounds for
reauthentication and OAuth.

| Field | Default | Default maximum |
| --- | --- | --- |
| `ReauthenticationWindow` | 10 minutes | 10 minutes |
| `PasswordResetTTL`, `EmailVerificationTTL`, `EmailChangeTTL` | 30 minutes each | 1 hour |
| `MFATTL`, `PasskeyTTL` | 5 minutes each | 10 minutes |
| `SocialTTL` | 10 minutes | 10 minutes |
| `AccessTokenTTL`, `IDTokenTTL` | 5 minutes each | 1 hour |
| `RefreshGrantTTL` | 30 days | 30 days |
| `InvitationTTL` | `Config.Organizations.InvitationTTL`, normally 7 days | 30 days |

MFA covers second-factor prompts, enrollment proofs, and TOTP enrollment. Passkey
challenges, browser options, and pending records share the passkey
lifetime. OpenID interactions and authorization codes use separate lifetimes. Invitation resends issue a replacement token with the current
invitation lifetime. `RefreshEnabled` controls whether the tenant issues
and rotates refresh tokens. Rotating a refresh token preserves the
original grant expiry. Access tokens cannot outlive their grants.

### Applying changes

Current method and assurance requirements apply when authent accepts a
session, completes an authentication flow, or uses a user OAuth grant.
Recent authentication and step-up attempt limits use the current
policy. Use session or grant revocation when an old credential must
stay invalid after a policy is relaxed. Relying parties verify already
issued JWTs according to the claims they were issued with.

Issued flow and invitation tokens keep their original expiry. A
password sign-up link can activate the hash prepared when the link was
issued, even after sign-up closes or the password rules change. A
password reset validates the replacement against the current rules.
Existing passwords stay usable at sign-in and reauthentication within
the operator's separate verification byte limit. New OAuth tokens use
the current lifetimes, and ID tokens remain usable as logout hints
through their expiry and the logout window.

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

## Operators in a separate tenant

Keep staff or support accounts in an operator tenant such as `ops` to keep
them out of customer user directories, member counts, and OIDC sign-in.
In `ops`, use [ReBAC](rebac.md) to grant each operator access to the
customer tenants they manage. Include these types in the application's
ReBAC schema.

```text
type user
type customer_tenant {
    relation manage: [user]
}
```

Write this tuple through `ops.Relationships().Write` to grant an `ops`
user access to manage `acme`.

```go
customer := rebac.Obj("customer_tenant", "acme")
grant := rebac.Tuple{
    Object: customer, Relation: "manage",
    Subject: rebac.Sub("user", operatorID),
}
_, err := ops.Relationships().Write(ctx, []rebac.Tuple{grant}, nil)
if err != nil {
    return err
}
```

For each management request, resolve the operator's session in `ops` and
check the requested customer in the `ops` relationship graph. After
authorization, attach the authenticated operator's user ID and tenant to
the context, then perform the operation on the customer tenant.

```go
operator, err := ops.Session(ctx, sessionToken)
if err != nil {
    return err
}
allowed, err := ops.Check(ctx, operator, "manage", rebac.Obj("customer_tenant", acme.ID()))
if err != nil {
    return err
}
if !allowed {
    return authent.ErrForbidden
}
ctx, err = authent.WithAdminActor(ctx, authent.AdminActor{
    Kind:   authent.AdminActorHuman,
    ID:     operator.Subject,
    Tenant: ops.ID(),
}, requestID)
if err != nil {
    return err
}
return acme.Clients().Update(ctx, clientID, patch)
```

The [SQL audit event](observability.md#durable-admin-audit-events) records
`ops` in `actor.tenant` and `acme` in `target.tenant`. For an operator in
the target tenant, leave `AdminActor.Tenant` empty.

The [runnable SQLite example](../integration/sqlstore/example_test.go)
sets up both tenants, updates a saved OAuth client, and queries the
customer's audit history for the operator's change.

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
