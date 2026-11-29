# Feature status

Legend:

- ✅ Implemented
- ⬜ Not implemented yet; the [stage](#redesign-stages) that adds it is
  noted
- ➖ Not planned: out of scope by design; the reason is noted

authent is being redesigned. The public API is the `authent` flow layer,
`authhttp`, `sqlstore`, `rebac` and `resource`. The building blocks of v0.0.2, such as
JWT and WebAuthn verification, are kept with their test vectors and fuzz
targets under `internal/`, and come back as features of the flows.

## Redesign stages

The redesign lands in stages. Stages are not versions: the maintainer
decides when to release.

| Stage | Content |
|---|---|
| 1 | Entry point, tenants in the store, `sqlstore`, password sign-up and sign-in, password hash import, sessions, error codes, minimal `authhttp` |
| 2 | TOTP, recovery codes, passkeys, password reset, email verification, step-up, rate limiting hook |
| 3 | Multi-tenancy: tenants as data, management API, secrets, tenant resolution |
| 4 | Social login: generic OIDC, Google, GitHub, account linking |
| 5 | ReBAC per tenant, transactional relationship writes, cleanup on user deletion, `RequirePermission` |
| 6 | OpenID Connect Provider |
| 7 | MCP authorization and resource servers |
| 8 | Nested modules: pgx adapter, Redis ephemeral store |

## Accounts and passwords

| Feature | Status | Notes |
|---|---|---|
| Sign-up and sign-in with email and password | ✅ | `Tenant.SignUp`, `Tenant.SignIn` |
| Email normalization | ✅ | WHATWG `<input type=email>` syntax, ASCII local part, IDN domains as A-labels, lowercase, at most 254 bytes; applied to every lookup and write; `NormalizeEmail` is public for migrations |
| Constant response time for unknown users | ✅ | Unknown users are verified against a dummy hash; disabled users get the same response as a wrong password |
| Argon2id hashing in the PHC format | ✅ | RFC 9106 second recommendation (64 MiB, t=3, p=4); bounds on parameters read from stored hashes |
| Password policy | ✅ | NIST SP 800-63B lengths (15 to 1024 code points by default, after NFC), exact-match blocklist, breach check with Pwned Passwords range queries; a failed check fails closed |
| Pepper with rotation | ✅ | HMAC-SHA-256 before Argon2id, key ID in the hash, retired peppers verify and are replaced |
| Importing hashes from another system | ✅ | `Users.ImportPasswordHash`: Argon2id, bcrypt, Werkzeug scrypt, Django PBKDF2-SHA256, with bounded costs; replaced by Argon2id on the next sign-in |
| Deleting users | ✅ | `Users.Delete` removes the user, credentials, and live relationships in one transaction |
| Disabled users | ✅ | Mapped to a boolean or timestamp column; rejected at sign-in and on every session use |
| Hooks for creating users | ✅ | `InsertUser` and `UserCreated` run in the creating transaction |
| Sign-up that does not reveal existing accounts | ✅ | With `Mailer` configured, existing and new accounts both return `verify_email` |
| Password reset and email verification | ✅ | Single-use, 30-minute tokens; password reset revokes sessions |
| TOTP and recovery codes | ✅ | Enrollment confirmation, single-use codes, MFA continuation; keys encrypted with `Config.Secrets` |
| Passkeys | ✅ | WebAuthn registration, discoverable sign-in, and password second factor |
| Step-up authentication | ✅ | Password, TOTP, recovery code, and passkey reauthentication rotate the session |
| Rate limiting | ✅ | `authhttp.Options.Limiter` hook; application supplies its policy and counters |
| Social login with OpenID Providers, Google and GitHub | ✅ | `Tenant.StartSocial` and `CompleteSocial`: authorization code with PKCE, state and nonce kept single-use in the ephemeral store, ID tokens verified; GitHub through its API |
| Linking social accounts | ✅ | Automatic only for providers with `TrustEmail` and verified addresses on both sides; otherwise `account_exists` or `link_required` and linking from a recent session; `Users.Links` and `Unlink` |
| Social login that does not reveal existing accounts | ✅ | With `Mailer`, an address no trusted provider vouches for gets `link_required` whether or not it has an account |
| Pre-hijacking protection | ✅ | Unverified addresses are never linked automatically; verifying an address by mail removes links made before |
| Apple and Microsoft multi-tenant sign-in | ➖ | Not in this redesign; a later candidate |
| Storing provider tokens | ➖ | Not stored; encrypted storage is a later candidate |
| Account lockout | ➖ | Lets an attacker lock users out; rate limiting covers guessing |

## Sessions

| Feature | Status | Notes |
|---|---|---|
| Server-side sessions | ✅ | Stored by the SHA-256 of a 256-bit token; idle and absolute timeouts per tenant |
| Authentication time and methods (`auth_time`, `amr`) | ✅ | RFC 8176 values in `Session.AMR` |
| Sessions bound to their tenant | ✅ | A token of one tenant is unknown in another |
| Ending sessions of deleted or disabled users | ✅ | Checked on every use |
| Listing and revoking a user's sessions | ⬜ | Planned for `Tenant.Users` |
| Pluggable ephemeral store | ✅ | `store.Store` and the `storetest` conformance suite, with tenant isolation tests |
| Redis ephemeral store | ✅ | Sessions, single-use pending flows, replay markers and fixed-window rate counters |

## Storage

| Feature | Status | Notes |
|---|---|---|
| PostgreSQL, MySQL 8.0+ and SQLite 3.35+ through `database/sql` | ✅ | No driver imported; dialect differences in placeholders, upserts, `RETURNING` and locking are handled |
| The application's own users table | ✅ | Table and column names mapped, schema-qualified tables, UUID, bigint or text IDs, generated by authent (UUIDv7), the database or a function |
| Schema generation | ✅ | `Store.Schema` returns the `CREATE` statements; authent never runs migrations |
| Startup schema check | ✅ | `Store.Check`: tables, columns, types, the unique index on tenant and email, and emails not in normal form or colliding once normalized |
| Joining the application's transaction | ✅ | `sqlstore.WithTx` |
| Byte-wise comparison | ✅ | Binary columns in MySQL; rows that do not match a lookup exactly are ignored |
| Memory store for tests | ✅ | `NewMemoryStore` |
| Migrations between versions of authent | ➖ | authent's tables are recreated when they change; announced in the release notes |
| Stores other than SQL (MongoDB, DynamoDB) | ➖ | The core store is internal so that it can change; only the ephemeral store is pluggable |
| ORM-specific adapters | ➖ | `database/sql` is the common layer; hooks receive the transaction |
| pgx without `database/sql` | ✅ | Separate module for native pools and transactions with the PostgreSQL `sqlstore` dialect |

## HTTP

| Feature | Status | Notes |
|---|---|---|
| Endpoints for sign-up, sign-in, sign-out and the session | ✅ | `authhttp.New` |
| `Require` and `Optional` middleware | ✅ | The session in the context; an invalid session cookie is cleared |
| `RequirePermission` middleware | ✅ | Uses the request tenant and session, with 403 for a denied permission |
| Session cookies | ✅ | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, named after the tenant; several cookies of the name are rejected |
| Bearer tokens | ✅ | `Header` carrier for clients that are not browsers |
| Cross-site request protection | ✅ | `http.CrossOriginProtection` on state-changing requests with cookies; JSON bodies only |
| Replaceable carrier, codec and error mapping | ✅ | Errors are `{"code"}`; server errors never reveal their cause |
| Social login endpoints | ✅ | `/social/{provider}/start` and `/callback`; the flow is bound to the browser with a `__Host-` cookie; replaceable response with `Options.SocialResponse` |
| Tenant resolution from the host or path | ✅ | By host by default, failing with `tenant_not_found` for unknown hosts; `authhttp.PathValue` or any function; a session cookie per tenant |
| Other frameworks and gRPC | ➖ | They call `authent.Tenant` directly; adapters would add dependencies |

## Multi-tenancy

| Feature | Status | Notes |
|---|---|---|
| Tenant dimension in every store operation | ✅ | Tested for isolation in the core and ephemeral conformance suites |
| Tenants as data | ✅ | ID, name, domain, issuer, origins, session policy and state in the `tenants` table; the default tenant is configured in code |
| Management API | ✅ | `Auth.CreateTenant`, `Tenant.Settings`, `Tenant.UpdateSettings`; no admin UI or HTTP endpoints |
| Disabling a tenant | ✅ | Its flows and sessions are rejected; its data is kept |
| Per-tenant passkey relying parties and TOTP issuer | ✅ | From the tenant's origins, RP ID and name |
| Encrypted secrets | ✅ | `Config.Secrets`: AES-256-GCM with key IDs and rotation, bound to the tenant, purpose and user |
| Social login providers per tenant | ✅ | In `TenantSettings.Providers`; client secrets encrypted with `Config.Secrets`, bound to the provider |
| Signing keys and OAuth clients per tenant | ✅ | `Tenant.Keys`, `Tenant.Clients`; signing secrets encrypted with `Config.Secrets` |
| Organizations inside a tenant | ➖ | Not in this redesign; a later candidate |

## Authorization (`rebac`)

| Feature | Status | Notes |
|---|---|---|
| Schema definition with a Go API | ✅ | |
| Schema validation | ✅ | Undefined references, tupleset rules, cycles through `Computed`; queries ignore stored tuples the current schema no longer allows |
| Rewrites: `Direct`, `Computed`, `TupleToUserset`, `Union`, `Intersection`, `Exclusion` | ✅ | |
| Usersets as subjects (`group:eng#member`) | ✅ | |
| Wildcard subjects (`user:*`) | ✅ | |
| `Check` | ✅ | Caches decided relations within a call |
| Depth and evaluation limits | ✅ | Exceeding them fails closed with `ErrTooComplex` |
| Fail closed on store errors | ✅ | A grant found through an independent branch still succeeds |
| Context cancellation | ✅ | |
| Write validation against the schema | ✅ | Batches are atomic |
| Tuple string format (parse and format) | ✅ | `doc:readme#viewer@user:alice`, with a caveat `...@user:alice[office:{"ip":"10.0.0.1"}]`; fuzzed |
| In-memory tuples per tenant | ✅ | `authent.NewMemoryStore()` includes a relationship store with reverse subject lookups |
| Persistent tuples in `sqlstore` per tenant | ✅ | `Tenant.Relationships().Write` joins an application transaction through `sqlstore.WithTx` |
| Checks from a session (`user:<id>`) | ✅ | `Tenant.Check` and `Handler.RequirePermission` |
| Observer events for checks | ✅ | `check_permission` reports grants, denials, and errors |
| `Expand` (userset tree) | ✅ | Follows `Computed` and `TupleToUserset`; usersets named by tuples are leaves |
| `ListObjects` / `ListSubjects` | ✅ | Candidates from a walk over the tuples, filtered by `Check`, so every rewrite is exact; wildcards give "all except"; bounded and cancellable |
| Consistency tokens (zookies) | ✅ | `Write` returns a `Revision`; every query reads one revision; `AtLeast` fails with `ErrFutureRevision` when the store is behind |
| Text schema DSL | ✅ | `ParseSchema` and `Schema.String`, one to one with the Go API, which accepts the same names and nesting depth; errors carry line and column and quote at most 32 bytes of a name; fuzzed, and formatting is stable |
| Caveats / conditional tuples (ABAC) | ✅ | `Caveat` declares a Go function with typed parameters; tuples store a context; `WithContext` supplies the rest; missing parameters give `*MissingContextError`, never true |
| Bulk check | ✅ | `CheckBulk`: shared store reads and decided relations, ordered results, an error per item |
| Watch API / change log | ✅ | `Relationships.Watch` streams the tenant’s changes. `Prune` discards history before a revision. |
| Exact semantics for `Exclusion` over data cycles | ✅ | Well-founded semantics; a relation that depends on its own exclusion fails closed with `ErrExclusionCycle` |

## Identity provider and MCP

| Feature | Status | Notes |
|---|---|---|
| OpenID Connect Provider | ✅ | Authorization code with S256 PKCE, confidential clients, rotating refresh tokens, RFC 9068 access tokens, ID tokens, UserInfo, introspection, revocation, discovery, JWKS, consent, RP-initiated logout |
| MCP authorization and resource servers | ✅ | MCP 2026-07-28, public clients and Client ID Metadata Documents, resource indicators, RFC 8414 and RFC 9728 metadata, JWT and introspection verification, DPoP binding and replay checks |

## Building blocks

Kept under `internal/` with their tests, vectors and fuzz targets:

| Building block | Notes |
|---|---|
| JWS and JWK | RS, PS, ES and EdDSA; algorithm allow-lists and key binding; strict parsing; RSA keys from 2048 to 8192 bits; remote key sets; `x5c` validation |
| WebAuthn | Registration and assertion, CBOR and COSE, attestation (`packed`, `tpm`, `android-key`, `apple`, `fido-u2f`), FIDO Metadata Service |
| TOTP and HOTP | RFC 4226 and RFC 6238 vectors, replay protection, recovery codes |
| OpenID Connect relying party | PKCE, PAR, JAR, DPoP, `private_key_jwt`, logout; social login uses it with PKCE and client secrets, and PAR when a provider requires it |
| DPoP | Proofs and verification |
| OpenID Connect Provider core | Authorization codes and tokens |
| Sessions, password hashing, API keys | Used by the flows; API keys are not public |

## Out of scope

| Feature | Status | Notes |
|---|---|---|
| SAML, Dynamic Client Registration, device flow, token exchange, CIBA, FAPI | ➖ | Not in this redesign |
| JWE | ➖ | Large attack surface; not needed for signed tokens |
| JWS JSON serialization and nested JWTs | ➖ | Rarely needed; increases attack surface |
| Ed448 | ➖ | No Ed448 in the standard library or `golang.org/x/crypto` |
| Implicit and hybrid flows | ➖ | Discouraged by current OAuth security best practice |
| WebAuthn `android-safetynet` attestation | ➖ | The SafetyNet Attestation API is shut down |
| SMS or email one-time codes, magic links | ➖ | Not in this redesign |
| Admin UI and HTTP admin endpoints | ➖ | Management is a Go API |
| Dependencies outside the standard library and `golang.org/x` in the root module | ➖ | Third-party adapters live in nested modules |
