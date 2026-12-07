# Tenant security policies

[← Tenant settings](tenants.md)

Set `TenantSettings.Policy` on the default tenant in `Config.Tenant` or on a
named tenant through `CreateTenant` and `UpdateSettings`. The same effective
policy applies to Go and HTTP requests. Resolve named tenants per request
to pick up changes. Set shared defaults and bounds in
`Config.SecurityPolicy`. Its `Defaults` accepts the tenant settings
described on this page. Password blocklists and other deployment
capabilities still come from `Config.Password`, `Config.Mailer`, and the
other configuration fields that enable the relevant flows.

Zero numeric values and nil booleans inherit. Set non-nil booleans for
explicit true or false. Map entries and Argon2id and OAuth lifetime fields
inherit individually. To tighten a bound below the built-in default,
supply a deployment default that fits within the new bound. Bounds on
HTTP rates apply to overrides. Durations below accept whole seconds from
one second up to the applicable maximum, with a limit of 2³¹−1 seconds.

## Password minimum length and lockout

| Tenant policy | Built-in default | Range |
| --- | --- | --- |
| `PasswordMinLength` | 15 Unicode code points after NFC, or `Password.MinLength` | Deployment floor through the effective password maximum. The floor is 8, or the operator's explicit `Password.MinLength`. Set `MinPasswordLength` to choose a different floor of at least 8. |
| `PasswordFailures` | 10 | 1 through `MaxPasswordFailures` (10 by default) |
| `PasswordFailureWindow` | 15 minutes | Through `MaxPasswordFailureWindow` (15 minutes by default) |
| `PasswordLockout` | true | Set false with `AllowDisablePasswordLockout` and provide equivalent controls in the application. |

Set `AllowShortPasswordOnly` to permit a minimum below 15 for password-only
authentication. For example, an operator with the built-in floor can
permit it and set one tenant's `PasswordMinLength` to 10. Password-only
authentication below 15 code points falls short of the length requirement
in [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#password-verifiers).
A password minimum change affects screening and new password operations.
Existing password hashes can still authenticate.

Lockout evaluates the current threshold against the active window. New
windows use the current duration. Turning lockout off skips password
failure counts and unlock mail. An unlock token clears only the same
unexpired window if it still meets the current lockout threshold.
Re-enabling lockout can make a window that has yet to expire apply again.

## Built-in HTTP rate limits

`TenantPolicy.HTTPRateLimits` maps rule names to `HTTPRateLimit{IP, Account}`
values. Each value is a per-minute limit from 1 through
`SecurityPolicy.MaxHTTPRateLimit` (10,000 by default). Each rule also has a
five-minute limit equal to three times that value. The handler counts IP
traffic in the resolved tenant's bucket. Requests whose tenant cannot be
resolved share a separate IP baseline with the built-in limits. Decoded
requests that carry an account or credential can also have a tenant and
account bucket. Use `authhttp.Options.CounterStore` for shared counters.
A custom `Options.Limiter` owns its policy.

| Rule name | Default IP / account | Requests |
| --- | --- | --- |
| `password-assess` | 20 / — | Password assessment |
| `password` | 40 / 20 | Password sign-in |
| `sign-up`, `email-send`, `recovery-send`, `unlock-send`, `email-change` | 20 / 5 | Sign-up and the corresponding mail request endpoints |
| `email-proof`, `passkey`, `mfa`, `recovery-proof`, `password-change`, `invitation-proof` | 40 / 10 | Proof submission, passkey and MFA requests, password change, invitation acceptance |
| `social-start` | 40 / — | Social login start |
| `saml-idp` | 60 / — | Downstream SAML sign-in requests and confirmations |
| `device-code`, `register` | 20 / — | OAuth user code verification and client registration |

The account limit applies where the endpoint extracts an account bucket.
For example, passkey options use the IP budget, while passkey sign-in also
limits submissions for the pending challenge. Updated limits apply to
existing counts as soon as the tenant is resolved with the new policy.

## Reauthentication and step-up

`ReauthenticationWindow` defaults to 10 minutes.
`Reauthentication[operation].Window` can set a different window for
`ReauthenticatePassword` (add and change), `ReauthenticateEmail`,
`ReauthenticateFactors` (enrollment, removal and recovery regeneration),
`ReauthenticateDeleteAccount`, `ReauthenticateLinkIdentity` or
`ReauthenticateRememberDevice`. Use `ReauthenticateAddPassword`, `ReauthenticateEnrollPasskey`,
`ReauthenticateEnrollTOTP`, `ReauthenticateRemovePasskey`,
`ReauthenticateRemoveTOTP`, or `ReauthenticateRegenerateRecoveryCodes`
to override individual checks within those groups.
`ReauthenticateRenamePasskey` enables a recent-session check for renaming.
Both windows may go through `MaxReauthenticationWindow` (10 minutes by default).

If you set `AllowReauthenticationFactors`, a nonempty `Factors` list gives
the accepted alternatives for the operation. Names are `password`,
`email`, `webauthn`, `totp`, `recovery_code`, `social`, `oidc`, and
`remembered_device`. A candidate factor must be enabled and recent. For
`webauthn` the assertion must include user verification. A nil list
inherits. An empty list restores the built-in check. By default, the
session needs a recent enabled factor, an enrolled second factor if
present, or recent MFA if the tenant requires it. Operation-specific
requirements such as confirming the current password still apply.

`StepUpAttempts` defaults to five. Set `MaxStepUpAttempts` to allow
higher budgets. Values from one through that maximum apply to the
session's existing count of password, TOTP, and recovery-code attempts.
Passkey step-up uses single-use challenges. Existing factor timestamps
are evaluated against the active operation policy.

## Breach screening

- With `RequireBreachCheck` unset, new-password screening inherits
  `Password.Breaches`. Set it true to require a checker, using
  `Config.PasswordBreachChecker` when there is no inherited checker.
  Set it false with `AllowBreachCheckOptOut` to opt out. The effective
  local blocklist must be nonempty to use passwords without a checker.
- `BreachFailure` defaults to `BreachFailClosed` (`"reject"`). With
  `AllowBreachBlocklistFallback` and a nonempty local blocklist, choose
  `BreachFallbackBlocklist` (`"blocklist"`) to use the local blocklist
  during an outage. The operator and tenant blocklist entries are combined.
  The checker continues to block confirmed matches whenever it responds.
- `ResetCompromised` checks an already-verified password at sign-in and
  password step-up. It inherits `Password.ResetCompromised` when a checker
  is active. Enabling it requires a checker and mailer. Opting out of the
  checker disables the inherited sign-in check. To disable the inherited
  sign-in check alone, set `ResetCompromised` false with
  `AllowBreachCheckOptOut`. On an outage the default rejects the sign-in
  or step-up. With fallback, a local match rejects without removing the
  credential. A confirmed remote match triggers the compromise reset
  regardless of outage policy.

## Email authentication and remembered devices

| Tenant policy | Built-in default | Maximum |
| --- | --- | --- |
| `EmailProofTTL` | 5 minutes | `MaxEmailProofTTL` (5 minutes) |
| `EmailProofAttempts` | 5 per proof | `MaxEmailProofAttempts` (5) |
| `EmailAddressAttempts` | 25 per normalized address | `MaxEmailAddressAttempts` (25) |
| `EmailAddressWindow` | 5 minutes | `MaxEmailAddressWindow` (5 minutes) |
| `RememberedDeviceTTL` | 30 days | `MaxRememberedDeviceTTL` (30 days) |

Attempt limits accept integers from 1 through the configured maximum.
Issued email codes and links retain their expiry and use the active
attempt limits when submitted. Address counter windows already open keep
their original duration. Proof counters last until the proof expires.
Existing remembered-device tokens keep their signed expiry and remain
subject to session and device revocation.

## Adaptive MFA

Set `TenantSettings.AdaptiveMFA` to `authent.AdaptiveMFAReportOnly` to
record which password sign-ins would require MFA, or to
`authent.AdaptiveMFAEnforce` to require a second factor when the browser
is unrecognized. Leave it empty to disable the feature. Configure a
shared `Config.RememberDeviceKey` of at least 32 random bytes.
Enforcement requires enabled passkeys or TOTP for the tenant.

Browser recognition is scoped to the tenant and account. After a recent
password and second-factor sign-in, `Tenant.RecognizeBrowser` can issue
a token with the same lifetime and revocation rules as remembered
devices. The recognition token preserves the tenant's normal MFA rules.
In enforcement mode, an unrecognized browser must pass a second factor
even if it presents a valid remembered-device token. Tenant-wide MFA
applies on every browser. See the [HTTP integration](http.md#adaptive-mfa)
for cookie handling.

When an enforced sign-in lacks an enrolled factor, authent sends the
existing single-use enrollment proof to the account's verified email
if a mailer is configured. Users can enroll, then sign in again with
the new factor. Without a verified address and mailer, sign-in returns
`mfa_required`. Trusted application code can use
`Users.CreateMFAEnrollmentToken` for a user with a verified address.
Password reset also requires the user to complete MFA or enroll before
it can lead to a new session under enforcement.

Use report-only mode to verify enrollment readiness and see the proposed
actions in [sign-in observations](observability.md#flow-observations).

## OAuth token and code lifetimes

| Tenant policy | Built-in default | Maximum by default |
| --- | --- | --- |
| `AccessTokenTTL`, `IDTokenTTL` | 5 minutes each | 1 hour |
| `RefreshGrantTTL` | 30 days | 30 days |
| `AuthorizationCodeTTL` | 5 minutes | 5 minutes |
| `DeviceCodeTTL` | 10 minutes | 10 minutes |

The deployment can set `MaxOAuthLifetimes`, `MaxAuthorizationCodeTTL`,
and `MaxDeviceCodeTTL`. Access and ID tokens have a hard one-hour ceiling
for signing-key retention. `OAuthClientMaxLifetimes` defaults field by
field to the effective tenant lifetime. A value can raise or lower the
ceiling for explicit client overrides within the deployment maximum.

Configure a saved client through `OAuthClient.Lifetimes` with
`tenant.Clients().Set` or through `OAuthClientPatch.Lifetimes` with
`tenant.Clients().Update`. A zero field restores the tenant default.
Applications can update a dynamically registered client through the same
manager. Clients registered via Dynamic Client Registration or Client ID
Metadata Documents inherit tenant defaults at first. A client override is
checked at write time and capped at the current tenant bound at issuance,
including after a bound is lowered.

Already issued JWTs, refresh grants, and codes keep their original
expiry. A code exchange uses current token and grant lifetimes. Token
refresh uses the current access-token lifetime capped at the original
grant expiry. Code and device code lifetimes apply at issuance. A
lifetime-only update through `Clients().Update` preserves prior grants
and consents. Replacing a registration through `Clients().Set` keeps
its existing grant and consent invalidation behavior.

## Argon2id

`TenantPolicy.Argon2id` selects the cost for new hashes and the maximum
number of concurrent hashes performed for that tenant. The operator can
set `MinArgon2id` and `MaxArgon2id`. Each effective value must be within
these bounds and within the implementation bounds below.

| Field | Default and default ceiling | Implementation bounds |
| --- | --- | --- |
| `Memory` (KiB) | 65,536 | 8 KiB per lane through 1 GiB |
| `Iterations` | 3 | 1 through 32, with memory × iterations at most 4 GiB·passes |
| `Parallelism` | 4 | 1 through 255 |
| `SaltLength` (bytes) | 16 | 8 through 1,024 |
| `KeyLength` (bytes) | 32 | 16 through 1,024 |
| `Concurrency` | `GOMAXPROCS` | 1 through the deployment limit `MaxArgon2id.Concurrency` (which can be set from 1 through 65,536) |

For new hashes, the default concurrency is capped at the deployment
limit. All tenants share that deployment-wide limit and each tenant also
shares its own concurrency budget across requests. Set limits per
process for the memory and CPU available to that process. Existing and
imported hashes use their encoded cost up to the verification bounds
described in the [password guide](passwords.md#upgrades-on-sign-in).
Budget for verification at those costs. Successful password sign-in
rehashes an older hash at the active tenant cost.

## Password plus WebAuthn

Both `PasswordWebAuthnUserVerification` and
`PasswordWebAuthnDiscoverable` default to true. With
`AllowRelaxedPasswordWebAuthn`, set either pointer to false for
password-plus-WebAuthn. Relaxing discoverability requests a discoverable
credential if available and permits a non-discoverable security key.
Relaxing user verification permits an assertion with user presence only
after password sign-in. Passkey-only sign-in, password recovery, and
passkey step-up still require user verification. A presence-only
assertion cannot authorize a sensitive operation through reauthentication
or issue remembered-device trust.

Each assertion is checked against the requirements at the start and end
of its ceremony. Tightening discoverability excludes credentials enrolled
with optional discoverability from subsequent password sign-ins that
use WebAuthn. If necessary, enroll a discoverable passkey or use a
different second factor. Tightening user verification removes the
assurance from presence-only assertions in existing sessions and OAuth
grants. Credentials that can supply user verification can still be used
in a new assertion.
