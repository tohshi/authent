# Features

[← authent README](README.md)

## Accounts and passwords

Tenant-specific authentication settings include password rules and lockout,
HTTP rate limits, reauthentication, email proof and device lifetimes, OAuth
client lifetimes, Argon2id costs and password-plus-WebAuthn requirements.
[Tenant security policies](docs/tenant-security.md)

| Feature | Details |
|---|---|
| Self-service sign-up | `Tenant.SignUp` requires a `Mailer`. New and existing addresses receive the same `verify_email` response. An optional `Hooks.BeforeSignUp` can deny registration while preserving that response. |
| Sign-in decisions | `Hooks.BeforeSignIn` can refuse sign-in after the first credential is verified, before issuing a session or prompting for a second factor. |
| Custom sign-in challenges | `Config.SignInChallenge` can require an application verification step after password sign-in. `Continue` consumes the tenant-scoped challenge and applies the usual MFA policy. |
| Password migration | Import existing hashes with `Users.ImportPasswordHash` or verify legacy credentials on sign-in with `Hooks.MigratePassword`. [Migration guide](docs/migration.md) |
| Password sign-in | `Tenant.SignIn` verifies a dummy hash for unknown users. Disabled users get the same error as an incorrect password. |
| Passwordless email | Verified accounts without passkeys can sign in with an eight-digit code or a magic link. The same proofs can verify a new account before creation. Proofs expire after five minutes, allow five attempts and can be used once. HTTP magic links are bound to the initiating browser. |
| Passkey-only sign-up | After email verification, a discoverable passkey is registered before the first session and saved in the same transaction as the account. |
| Password lockout | Password sign-ins reserve a slot before verification. By default, ten failures lock the normalized address until its 15-minute window expires. A verified account can clear that window with a single-use token submitted by POST. |
| Email normalization | WHATWG email syntax with an ASCII local part, A-label domains, lowercase, and a 254-byte limit. `NormalizeEmail` is available for migrations. |
| Password policy | Defaults to 15–1024 Unicode code points after NFC normalization. Supports an exact-match blocklist and Pwned Passwords range queries. Includes non-mutating assessment, contextual whole-password checks, optional bounded history and reset on verified compromise. Operators supply and maintain screening. [Password guide](docs/passwords.md) |
| Password hashing | Argon2id PHC hashes use bounded parameters. Hashing waits for one of `GOMAXPROCS` slots, and a request that is abandoned while waiting is not hashed. The defaults follow the RFC 9106 second recommendation of 64 MiB, three passes, and four lanes. Optional HMAC-SHA-256 peppers carry a key ID, and hashes using retired peppers are upgraded on sign-in. |
| Password import | `Users.ImportPasswordHash` accepts Argon2id, bcrypt, Werkzeug scrypt, and Django PBKDF2-SHA256 with costs bounded near common defaults: Argon2id up to 1 GiB, 32 passes and 4 GiB·passes, bcrypt cost 14, scrypt N·r·p up to 2^22 and 256 MiB, and PBKDF2 2,000,000 iterations. Outdated hashes are upgraded on successful password sign-in. |
| Trusted provisioning | `Users.CreatePassword` creates a password account and returns its ID. `InsertUser` and `UserCreated` run inside the creation transaction. |
| Suspension and deletion | `Users.SetDisabled` changes a mapped boolean or timestamp flag; disabling also ends the user's durable mail tokens, so enabling does not revive them. `Users.Delete` removes the user, credentials, and live relationships in one transaction. |
| Email verification and password reset | Single-use tokens expire after 30 minutes. A sign-up password takes effect only when its verification token is used. Password reset revokes existing sessions. A failing Mailer does not change the response. |
| TOTP and recovery codes | Confirmed enrollment, encrypted TOTP secrets, and single-use recovery codes. An enrollment ends with the session that began it. |
| Passkeys | WebAuthn registration, discoverable sign-in, and use as a second factor. A registration ends with the session that began it. |
| Step-up authentication | Password, TOTP, recovery code, or passkey reauthentication rotates the session token. By default, five failed password, TOTP, or recovery code attempts end the session; each attempt is counted before it is checked. |
| Password change | `Tenant.ChangePassword` checks the current password from a recent session, applies the policy, and can end the user's other sessions. Wrong current passwords count as failed step-ups. `AddPassword` sets a first password for an account without one. |
| Email change | `Tenant.RequestEmailChange` mails a token to the new address without revealing whether it has an account; `ConfirmEmailChange` makes it the verified address, ends tokens mailed to the old one, keeps sessions and links, and notifies the old address. |
| Factor management | `Tenant.Factors` lists the password, TOTP key, remaining recovery codes, named passkeys and links. From a recent session, users remove passkeys and TOTP and regenerate recovery codes; removing the last password, passkey or link is refused atomically. |
| Account deletion | `Tenant.DeleteAccount` deletes the user from a recent session, as `Users.Delete` does. |
| Security notifications | With a Mailer, password and email changes and added or removed factors mail the user's verified address. A failing Mailer does not change the result. |
| Administration | `Users.Get`, paginated `Users.List` with an email prefix, `Users.Factors`, `RemoveFactors` and `RequirePasswordReset`. |

## Social login

| Feature | Details |
|---|---|
| OpenID Connect and Google | `Tenant.StartSocial` and `CompleteSocial` use authorization code with PKCE, single-use state and nonce, ID token verification, and PAR when the provider requires it. |
| GitHub | Uses GitHub's OAuth and API endpoints. |
| Account linking | Automatic linking requires a trusted provider and verified addresses on both sides, and happens after the user's second factor. Users can also link from a recent session and manage links with `Users.Links` and `Users.Unlink`. |
| Unverified addresses | With a `Mailer`, sign-in with an address that a trusted provider has not verified yields `link_required` whether the address is new or already in use. Verifying an address by email removes links created before it was verified. |
| Provider tokens | With `Provider.StoreTokens`, the access and refresh tokens of a sign-in or link are kept sealed per provider ID with `Secrets`, and `Users.ProviderToken` returns them, refreshed when they expire, for calling the provider's API for the user. |
| Login continuation | A social login can resume the original request or OpenID Connect interaction after MFA. |
| Provider requests | Without `Config.HTTPClient`, provider requests reach only public IP addresses, use no proxy, and follow redirects only within one origin, since tenant administrators choose OpenID issuers. A failed discovery is retried after 30 seconds. |

## Sessions

| Feature | Details |
|---|---|
| Server-side sessions | Stores use the SHA-256 hash of a 256-bit token. Idle and absolute timeouts are configured per tenant. |
| Authentication context | Sessions carry `auth_time`, RFC 8176 `amr` values, and an `acr` for single-factor or multifactor authentication. |
| Session validation | Every use checks the tenant policy and whether the user still exists and is enabled. |
| Session management | `Users.ListSessions` lists unexpired sessions. `RevokeSession` ends one by ID, and `RevokeSessions` ends all of the user's sessions in that tenant. Users list and end their own sessions with `Tenant.Sessions`, `RevokeSession` and `RevokeOtherSessions`. |
| Remembered devices | An optional signed, tenant-bound cookie lets a browser skip the second factor on later password sign-ins for 30 days by default. It shares session revocation and records single-factor assurance. |
| Adaptive MFA | A tenant can report or require a second factor for password sign-ins from unrecognized browsers. Browser recognition follows device expiry and revocation. [Adaptive MFA](docs/tenant-security.md#adaptive-mfa) |
| Devices | Sessions record the client IP and user agent of `authent.WithClientInfo` and when they were last used, written at most once a minute with the idle timeout. |

## Storage

| Feature | Details |
|---|---|
| SQL databases | `sqlstore` supports PostgreSQL, MySQL 8.0+, and SQLite 3.35+ through `database/sql`. Applications choose and import the driver. |
| Existing users tables | Map table and column names, including schema-qualified tables. User IDs can be UUIDs, bigints, or text and can come from authent, the database, or an application function. The default generator uses UUIDv7. |
| Account event outbox | SQL mutations and their account events commit together. Read pending events with `Store.AccountEvents` and acknowledge delivery by ID. |
| Admin audit | Management operations write actor-attributed SQL audit records for tenant, organization, SCIM, OAuth, API key and user support changes. SQL storage supports filtering by a human actor's tenant or request ID, resumable export, and tenant-scoped retention. [Admin audit](docs/observability.md#durable-admin-audit-events) |
| Flow observation | `Config.Observer` receives operation outcomes and bounded request details. [Observability](docs/observability.md) |
| Schema generation | `Store.Schema` returns DDL for the application's migration tool. |
| Startup checks | `Store.Check` checks tables, columns, types, the unique tenant/email index, and emails that are noncanonical or collide after normalization. |
| Application transactions | `sqlstore.WithTx` joins an existing transaction. |
| Byte-wise lookups | MySQL uses binary columns for authent-managed data. Lookups check that returned rows match the requested identifiers. |
| Memory store | `NewMemoryStore` supports tests and development. |
| Native pgx | The `pgx` module adapts native pools and transactions to the PostgreSQL dialect of `sqlstore`. |
| Pluggable ephemeral storage | `store.Store` defines session storage. Additional interfaces cover pending flows and counters. `storetest` exercises concurrency and tenant isolation. |
| Redis | The `redis` module implements sessions, single-use pending flows, replay markers, and fixed-window rate counters. |

## HTTP

| Feature | Details |
|---|---|
| Authentication endpoints | `authhttp.New` serves sign-up, sign-in, sign-out, session lookup, email recovery, MFA, and social login. |
| Account endpoints | Password and email changes, factors, sessions, connected applications and account deletion, with `reauthentication_required` where a recent session is needed. |
| Session middleware | `Require` and `Optional` expose the session in the request context and clear invalid cookies. |
| Permission middleware | `RequirePermission` checks the session in the request's tenant and returns 403 for a denied permission. |
| Session cookies | Host-only `__Host-` cookies use `Secure`, `HttpOnly`, and `SameSite=Lax`. Each tenant has its own cookie name. Duplicate cookies are rejected. |
| Bearer tokens | The `Header` carrier accepts session tokens in the `Authorization` header. |
| Request protection | `http.CrossOriginProtection` checks state-changing requests when using cookies. The default codec accepts JSON bodies. OAuth endpoints for browser-based clients allow CORS instead. |
| Customization | Replace the carrier, codec, error mapper, tenant resolver, or social callback response. Default error responses contain a code. |
| Rate limiting | `authhttp` applies default per-IP and per-account limits to sign-in, sign-up, codes and recovery. Replace the policy with `Options.Limiter` or supply counters through `Options.CounterStore`. |
| Bot challenges | A tenant can require a proof before public sign-in and sign-up. The application supplies a CAPTCHA or other verifier as `authhttp.Options.ChallengeVerifier`. |
| Tenant resolution | Requests resolve by host by default. `authhttp.PathValue` and custom resolvers support other routing schemes. Unknown hosts return `tenant_not_found`. |
| Social endpoints | `/social/{provider}/start` and `/callback` bind the flow to the browser with a short-lived `__Host-` cookie. |

Applications using a different transport can call `*authent.Tenant` directly.

## Multi-tenancy

| Feature | Details |
|---|---|
| Isolation | Users, sessions, client registrations, signing keys, and relationships are scoped to a tenant. Core and ephemeral store tests exercise isolation. |
| Tenant settings | Tenant identity, domain, issuer, origins, and session policy are stored in the database. Configure the default tenant in code. |
| Tenant authentication policy | `TenantSettings.Policy` controls enrollment, verified email, password rules, allowed methods, mandatory MFA, managed passkey attestation, reauthentication, OAuth lifetimes, and organizations. |
| Tenant management | `Auth.CreateTenant`, `Tenant.Settings`, and `Tenant.UpdateSettings` manage tenants. Disabling a tenant blocks its authentication flows and sessions. |
| Passkeys and TOTP | Passkeys use the tenant's relying party and allowed origins. TOTP uses the tenant name as the issuer. |
| Secret storage | `Config.Secrets` supports AES-256-GCM with key IDs and rotation. Encrypted data is bound to its tenant and purpose, and to the user or provider where applicable. |
| Social providers and OAuth clients | Configure social providers in `TenantSettings.Providers`. Manage signing keys with `Tenant.Keys()`. Register, look up, list, partially update, or delete saved OAuth clients with `Tenant.Clients()`. |

## Authorization (`rebac`)

| Feature | Details |
|---|---|
| Schema | Define schemas in Go or with the text DSL. `ParseSchema` and `Schema.String` round-trip the definition. Validation checks references, tupleset rules, and cycles through `Computed`. |
| Relationship model | Supports direct relations, computed relations, tuple-to-userset traversal, union, intersection, and exclusion. Tuples can refer to usersets such as `group:eng#member` or wildcard subjects such as `user:*`. |
| Tuple format | Parse and format values such as `doc:readme#viewer@user:alice`, optionally with a caveat and context. |
| Writes | Batches are validated and atomic. Storage is available in memory and SQL. `Tenant.Relationships().Write` can join an application transaction. |
| Checks | `Check` caches decisions within a query. `Tenant.Check` and `Handler.RequirePermission` use the session's subject as `user:<id>`. Observer events record grants, denials, and errors. |
| Bulk checks | `CheckBulk` shares reads and decisions across checks and returns an ordered result for each item. |
| Expansion and listing | `Expand` follows computed relations and tuple-to-userset edges. `ListObjects` and `ListSubjects` verify candidates with `Check` and support wildcard results with exclusions. |
| Caveats | Typed contextual conditions combine tuple and request data. Missing arguments return `MissingContextError`. |
| Consistency | Writes return a `Revision`. Queries read one revision, and `AtLeast` rejects a revision the store has not reached. |
| Change stream | `Relationships.Watch` streams changes for a tenant. `Prune` discards history before a revision. |
| Evaluation limits | Queries honor context cancellation and bound depth and work. Store failures propagate when they affect the decision. Queries ignore tuples disallowed by the current schema. |
| Cycles involving exclusion | Uses well-founded semantics. A decision that depends on its own exclusion fails with `ErrExclusionCycle`. |

## Organizations

| Feature | Details |
|---|---|
| Organizations | `Tenant.Organizations` creates, lists, renames and deletes organizations within a tenant. `Config.Organizations` names the roles, which are relations of the `organization` type of the ReBAC schema. |
| Membership | Roles are stored as relationships, so `Tenant.Check` and `RequirePermission` authorize members unchanged. `SetMember` gives one role and removes the others in one write; `RemoveMember` ends a user's organization access without deleting the user. |
| Invitations | `Invite` mails a single-use token; `ResendInvitation` replaces it and `RevokeInvitation` ends it. Invitations expire after 7 days by default. `Tenant.AcceptInvitation`, served at `POST /invitations/accept`, adds the member and verifies their address in one transaction. |
| Domains | `AddDomain` and `VerifyDomain` prove control of an email domain with a DNS TXT record. Each organization proves its claim independently. Several organizations in a tenant may verify the same domain. |
| Enterprise sign-in | An organization's own OpenID Provider or SAML identity provider signs its users in with `Tenant.StartSSO`, routed by organization, invitation, or an exclusive email domain, and `CompleteSSO`, served at `/sso/start`, `/sso/callback` and `/sso/saml/acs`. Browser links present a confirmation before starting an SSO flow. The identity provider vouches only for addresses in the organization's verified domains. |
| Organization-scoped sign-in | Pass an organization ID or invitation token to `SignInPassword` or `StartSSO`. Membership or a valid invitation and the selected organization’s SSO and MFA policy are checked before issuing a session. |
| SAML | authent is the service provider for SP-initiated sign-in, with the standard library only. Responses or assertions must be signed by a configured certificate with RSA or ECDSA and SHA-256 or longer, with exclusive canonicalization and one reference to the signed element; one unencrypted assertion, `InResponseTo`, audience, recipient, destination and times with three minutes of skew are checked, and assertions are used once. DTDs are rejected and size, depth and element counts are bounded. `ParseSAMLMetadata` imports identity provider metadata and `Organizations.SAMLMetadata` returns the service provider's. [SAML guide](docs/saml.md) |
| SAML identity provider | A registered downstream SP starts sign-in with HTTP-Redirect. Authent confirms the application and checks the tenant session and request, then posts an RSA-SHA256 signed assertion to the registered ACS. Tenant settings control NameID and attribute release. Metadata publishes active and staged signing certificates. [SAML IdP guide](docs/saml.md#authent-as-an-identity-provider) |
| Just-in-time provisioning | With `JoinRole`, unscoped sign-in can add users with a verified address in an exclusive domain. A shared domain requires membership or an invitation for scoped sign-in. |
| Organization policy | `RequireProvider` and `RequireMFA` make `Tenant.Check` ignore a member's relationship to the organization unless the session signed in through its provider or passed two factors, and report `sso_required` or `mfa_required`. |
| SCIM provisioning | `Handler.SCIM` is a SCIM 2.0 service provider for users and groups, authenticated by per-connection bearer tokens that `RotateSCIMToken` replaces. Provisioning requires an email domain verified exclusively by the organization. Groups map to organization roles, and deactivation or deletion ends membership. Patches accept the forms of Okta and Microsoft Entra ID. |
| API keys | `Tenant.APIKeys` creates, lists and revokes expiring keys owned by a user or an organization, with a name and scopes. `AuthenticateAPIKey` and `authhttp.RequireAPIKey` verify them; `CheckAPIKey` authorizes the owner. authent keeps only a hash. |
| Cleanup | Deleting an organization removes its invitations, domains, SCIM connections, API keys and every tuple that refers to it; deleting a user removes their memberships. |

## Identity provider and MCP

| Feature | Details |
|---|---|
| OpenID Connect provider | Authorization code with S256 PKCE, confidential client authentication with `client_secret_basic`, `client_secret_post` or `private_key_jwt`, ID tokens, UserInfo, consent, and RP-initiated logout. Clients are registered for their grant types. |
| Back-channel logout | Relying parties with a `backchannel_logout_uri` receive a signed logout token with `sub` and `sid` when a session that signed in to them ends, including revocation, password reset, disabling and deletion. Relying parties are tracked independently of expired grants. Delivery uses public HTTPS destinations, and application-owned SQL deletions enqueue delivery for after commit. |
| Service grants | Client credentials for machine-to-machine tokens whose subject is the client, and RFC 8693 token exchange with which a holder of a user's token acts for the user at another resource, with a narrower scope and an `act` claim. |
| Dynamic Client Registration | RFC 7591 at `/register`, open or with single-use initial access tokens, within a tenant policy of grant types and scopes. authent generates client IDs and secrets and keeps only the hash of secrets and tokens. |
| Device authorization | RFC 8628 for CLIs and devices without a browser: user codes from a vowel-free alphabet that the user enters on the application's device page, through the login and consent steps, with consent asked every time, polling with `slow_down`, and single-use device codes. |
| DPoP | RFC 9449 proofs at the token endpoint bind access tokens, and public clients' refresh tokens, to the client's key, with replay detection, `dpop_jkt` and clients that require it. UserInfo and introspection honor the binding. |
| Access tokens in the application | `Tenant.AuthenticateAccessToken` verifies a token for an audience; `CheckAccessToken` authorizes its user with the organization policies of the authorizing session, or a client as `client:<id>`. |
| Custom claims | `Hooks.Claims` adds claims to ID tokens, access tokens and UserInfo. Protocol and scope-controlled claims are reserved. |
| Discovery and key rotation | OpenID Connect discovery and RFC 8414 authorization-server metadata advertise client authentication for revocation and introspection and support CORS for root and path-based issuers. Tenant JWKS publishes staged, active, and retired RS256 and ES256 signing keys. ID tokens follow the client's `id_token_signed_response_alg`, RS256 by default. |
| Access and refresh tokens | RFC 9068 JWT access tokens, introspection, revocation, and rotating refresh tokens. |
| Connected applications | `Tenant.Grants` lists the clients a user consented to or that hold their tokens; `RevokeGrant` ends their grants and consent. |
| MCP authorization server | Targets MCP 2026-07-28. Supports public clients, Client ID Metadata Documents, and resource indicators that bind audience and scope to the resource. |
| Protected resources | `authent/resource` verifies access tokens by JWT or introspection, checks audience and scopes, and supports DPoP proof binding and replay detection. Serves RFC 9728 metadata and authorization challenges. |

## Building blocks

The primitives in `internal/` ship with tests, independent vectors, and
fuzz targets.

| Building block | Coverage |
|---|---|
| JWS and JWK | RS, PS, ES, and EdDSA. Includes algorithm allow-lists, key binding, strict parsing, 2048–8192-bit RSA keys, remote key sets, and `x5c` validation. |
| WebAuthn | Registration and assertions, CBOR and COSE, FIDO Metadata Service, and packed, TPM, Android Key, Apple, and FIDO U2F attestation. |
| XML Signature | Exclusive XML canonicalization and enveloped signatures for SAML, checked against signxml and libxml2 and fuzzed for signature wrapping and canonical round trips. |
| TOTP and HOTP | RFC 4226 and RFC 6238 vectors, replay protection, and recovery codes. |

## Out of scope

- Dynamic Client Registration Management (RFC 7592), CIBA, FAPI, and
  OAuth implicit or hybrid flows.
- SAML IdP-initiated sign-in, signed authentication requests, encrypted
  assertions, and single logout.
- JWE, JWS JSON serialization, nested JWTs, and Ed448.
- WebAuthn Android SafetyNet attestation.
- Apple and Microsoft multi-tenant sign-in, and SMS one-time codes.
- Admin UI and HTTP admin endpoints.
- Non-SQL core stores, ORM-specific adapters, and automatic migrations
  between authent versions. See release notes for schema changes.
