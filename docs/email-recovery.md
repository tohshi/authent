# Email verification and password recovery

Configure `Config.Mailer` with an implementation of `Send(context.Context, authent.Mail) error`. The mail includes a token and expiration. Send it only to `Mail.To`, and do not log it. The application decides the link and email body based on `Mail.Kind`.

| `Mail.Kind` | Purpose |
|---|---|
| `verify` | Verify the email address |
| `reset`, `account_exists` | Recover the account with a password reset token |
| `email_code`, `magic_link` | Prove email ownership for a passwordless flow |
| `account_unlock` | Unlock password sign-in |
| `mfa_enrollment` | Enroll a required authentication factor |
| `confirm_email_change` | Confirm the new email address |
| `invitation` | Accept an organization invitation |
| `password_changed`, `email_changed`, `factor_added`, `factor_removed` | Send a token-free [security notice](account.md#notifications) |

`SignUp`, `RequestPasswordReset` and `RequestEmailVerification` send mail only for some addresses and return the same result for all of them. Have `Send` hand the mail to a queue and return without waiting for delivery, so that how long these calls take does not reveal whether an address has an account. When `Send` fails, these calls still succeed; the failure reaches the [Observer](observability.md) as an `error` event.

Self-service sign-up requires a Mailer and returns `verify_email` without a session for every address:

- For a new address, it creates the account without a password and mails a `verify` token. The token carries the hash of the password, and `VerifyEmail` sets it. Until then, sign-in fails with `invalid_credentials`. This way nobody can choose the password of an address whose mail they do not receive.
- For an address with an unverified account, it mails a new `verify` token with the new password and leaves the account as it is.
- For a verified account, it mails an `account_exists` notice. Its token is a password reset token, so the owner can recover the account.

`VerifyEmail` consumes a token once. The first token that verifies an address ends the other verification tokens of the account. `RequestEmailVerification` sends a token that verifies an unverified account but sets no password; to resend the mail of a sign-up, call `SignUp` again. An account that trusted code created with `Users.CreatePassword` keeps its password. Password sign-in refuses such an unverified account with `email_not_verified`.

`RequestPasswordReset` returns success for both known and unknown addresses. `ResetPassword` checks the token, applies the password policy, then consumes the token, replaces the hash, and revokes all sessions. It checks the token first so that guessed tokens do not cost a password hash or a breach check. A reset also ends the user's other reset tokens, so an older mail cannot undo it, and marks the email verified, since the token was delivered to it. When a verification or a reset is the first to verify an address, it also removes the accounts at social login providers linked to the user, which whoever registered the address may have linked (see [social login](social-login.md#trusting-the-email)). The result is a session, or `second_factor` for a user with TOTP or a passkey. Tokens expire after 30 minutes. The SQL store keeps their hashes in the durable `flow_tokens` table; add its DDL from `sqlstore.Store.Schema` to your migration.
