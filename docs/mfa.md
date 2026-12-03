# TOTP and recovery codes

Set `Config.TOTP = &authent.TOTPPolicy{}` to enable TOTP. Authenticator apps show the tenant's `TenantSettings.Name`, or `authent` for a tenant without a name. A `store.PendingStore` implementation is required for the ephemeral store; the built-in memory and SQL stores provide one.

See [Remembered devices](http.md#remembered-devices) for the optional
browser cookie issued after password sign-in and a second factor.

TOTP needs `Config.Secrets`, such as `authent.AESGCM(authent.Key{ID: "v1", Bytes: key})` with a stable 32-byte key kept outside the database. authent encrypts each TOTP key before it is stored, both while the enrollment waits for its confirmation code and once it is enrolled, and binds the ciphertext to the tenant and user. See [tenants](tenants.md#secrets) for rotating the key.

Call `BeginTOTP` with an authenticated session token, show its URI or secret to the user, and call `ConfirmTOTP` with its pending ID and a current code. The session must have authenticated within the tenant's recent authentication window, 10 minutes by default, and with a passkey if the user has one; otherwise `BeginTOTP` fails with `reauthentication_required` (`ErrForbidden`). Call `StepUp` and retry with the rotated token. This keeps a stolen session, or a stolen session and password, from adding a factor that the attacker controls. The returned recovery codes are shown only once. Successful enrollment revokes the user's existing sessions.

After enrollment, password sign-in returns `second_factor`, a short-lived pending ID, and available factor names. Call `Continue` with a `TOTPCode` or `RecoveryCode`. Each pending ID is single-use, including after an incorrect code. Begin a new sign-in to retry. TOTP counters and recovery code deletion are atomic, so replayed codes fail. The default HTTP limiter protects these endpoints. Apply equivalent limits if you call Tenant methods directly.

From a recent session, `RegenerateRecoveryCodes` replaces the recovery codes with ten new ones, and `RemoveTOTP` removes the key with its recovery codes; `Factors` reports how many codes are left. Recovery codes exist only with a TOTP key. See [account self-service](account.md#factors).

The SQL schema adds `totp`, `recovery_codes`, and `pending` tables under the configured prefix. Add the new statements from `sqlstore.Store.Schema` to your migration and run `Check` at startup. Existing authent tables are not migrated automatically.

## Mandatory MFA

Enable `TenantSettings.Policy.RequireMFA` to require MFA for a full
session. A passkey with user verification satisfies the requirement.
Password, social, or email sign-in needs an additional factor. TOTP and
single-use recovery codes qualify. A remembered browser does not qualify.
A sensitive operation requires fresh proof of a user-verified passkey or
fresh proofs of both the primary and additional factors.

If the user has no enabled second factor after a primary proof,
authent can send `MailMFAEnrollment` to the user's verified address
and return `enroll_factor` without a session. The application passes
the mailed token to `BeginMFATOTP` or `BeginMFAPasskey`. With
`authhttp`, send it to `POST /mfa/enrollment/begin` with the selected
`factor`. Complete it with the normal TOTP confirm or passkey finish
endpoint, then have the user sign in again.

Without a mailer, trusted application code can issue the proof with
`Users.CreateMFAEnrollmentToken` after establishing the user's
identity, and deliver it privately. For users who lose all factors,
support can verify their identity, call `Users.RemoveFactors` to revoke
their factors and sessions, then use the enrollment flow again.
