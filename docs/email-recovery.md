# Email verification and password recovery

Configure `Config.Mailer` with an implementation of `Send(context.Context, authent.Mail) error`. The mail includes a token and expiration. Send it only to `Mail.To`, and do not log it. The application decides the link and email body.

With a Mailer configured, sign-up sends a verification token and returns `verify_email` without a session. An existing address returns the same step. `VerifyEmail` consumes the token once. `RequestEmailVerification` can resend a token for an unverified account. Sign-in refuses an unverified account with `email_not_verified`.

`RequestPasswordReset` returns success for both known and unknown addresses. `ResetPassword` checks the token, applies the password policy, then consumes the token, replaces the hash, and revokes all sessions. It checks the token first so that guessed tokens do not cost a password hash or a breach check. A reset also ends the user's other reset tokens, so an older mail cannot undo it, and marks the email verified, since the token was delivered to it. The result is a session, or `second_factor` for a user with TOTP or a passkey. Tokens expire after 30 minutes. The SQL store keeps their hashes in the durable `flow_tokens` table; add its DDL from `sqlstore.Schema()` to your migration.
