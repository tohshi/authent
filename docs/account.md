# Account self-service

[← authent README](../README.md)

A signed-in user manages their own account with methods of
`authent.Tenant` that take their session token. `authhttp` serves each of
them (see [HTTP](http.md#account-endpoints)). Trusted application code
manages any user with `t.Users()`, described [below](#administration).

## Recent sessions

Operations that change how the user signs in, or that cannot be undone,
need a recent session: one that authenticated within the last 10 minutes,
with a TOTP code, recovery code or passkey if the user has one of them.
Otherwise they fail with `reauthentication_required` (`ErrForbidden`),
and the application calls `StepUp` before trying again. This keeps a
stolen session, or a stolen password alone, from taking over the account.

| Operation | Recent session |
|---|---|
| `ChangePassword`, `AddPassword` | yes |
| `RequestEmailChange` | yes |
| `RemovePasskey`, `RemoveTOTP`, `RegenerateRecoveryCodes` | yes |
| `DeleteAccount` | yes |
| `Factors`, `RenamePasskey` | no |
| `Sessions`, `RevokeSession`, `RevokeOtherSessions` | no |
| `Grants`, `RevokeGrant` | no |

## Passwords

```go
err := t.ChangePassword(ctx, token, authent.PasswordChange{
	Current:       current,
	New:           next,
	SignOutOthers: true, // end the user's other sessions
})
```

`ChangePassword` checks the current password and applies the password
policy to the new one. A wrong current password fails with
`invalid_credentials` and counts as a failed `StepUp`: the fifth failure
in a row ends the session, so that a stolen session cannot guess the
password. A user without a password fails with `no_password`.

`AddPassword(ctx, token, password)` sets a password for a user who has
none, such as one who signed up with a social login provider. A user with
a password fails with `password_exists`.

## Email address

```go
err := t.RequestEmailChange(ctx, token, authent.EmailChange{Email: email, Password: current})
```

`RequestEmailChange` mails a `confirm_email_change` token to the new
address. It requires a Mailer. A user with a password must give it, as
for `ChangePassword`: otherwise a stolen session could move the account
to another address and reset the password there. An address that already
has an account, the user's own included, gets no mail, and the result is
the same, so the call does not reveal which addresses have accounts.

`ConfirmEmailChange(ctx, token)` consumes the token, which may come from
another browser. The address changes and counts as verified, and the old
address gets an `email_changed` notice if it was verified. The token fails with
`invalid_flow_token` once it has expired (after 30 minutes), once the
session that asked for it has ended (a step-up does not end it), or once the user's address has
changed since. If another account took the address meanwhile, it fails
with `account_exists`.

A change ends the reset and verification tokens mailed to the old
address. The user's sessions stay, and so do their linked social
accounts: a link belongs to the user, not to an address.

The token is kept with the pending flows (see [storage](storage.md)), so
the SQL schema does not change.

## Factors

`Factors(ctx, token)` returns whether the user has a password and a TOTP
key, how many recovery codes are left, their passkeys and their linked
accounts.

Passkeys are named at registration with the last argument of
`FinishPasskeyRegistration`, or later with `RenamePasskey(ctx, token, id,
name)`. A name has at most 64 characters and no control characters;
others fail with `invalid_passkey_name`. `Passkey.ID` is the credential
ID in base64url, as the browser reports it.

`RemovePasskey(ctx, token, id)` refuses to remove the user's last way to
sign in, with `last_sign_in_method`: a user keeps a password, a passkey
or a linked account. The check and the removal are one transaction, so
removing two passkeys at once cannot remove both.

`RemoveTOTP` removes the TOTP key with its recovery codes.
`RegenerateRecoveryCodes` returns ten new codes and ends the old ones;
show them once. It fails with `factor_not_found` for a user without a
TOTP key, since recovery codes belong to the key.

## Sessions

`Sessions(ctx, token)` lists the user's sessions, with `Current` set on
the one of the token. Each records when it was last used
(`LastUsedAt`), and the client IP and user agent of the request that
created it or last recorded its use, so that the user can tell devices
apart. A use is written at most once a minute, as the idle timeout
already does, so listing costs no extra writes.

The flows record a `ClientInfo` from the context:

```go
ctx = authent.WithClientInfo(ctx, authent.ClientInfo{IP: ip, UserAgent: ua})
```

`authhttp` does this for every request; set `Options.ClientIP` behind a
proxy.

`RevokeSession(ctx, token, sessionID)` ends one session of the user, and
`RevokeOtherSessions(ctx, token)` all of them but the current one.

## Connected applications

When the tenant is an [OpenID Provider](openid-provider.md),
`Grants(ctx, token)` lists the clients that the user consented to or
that hold their tokens, with the scopes and resources granted.
`RevokeGrant(ctx, token, clientID)` deletes the user's consents, codes and
grants of the client: its refresh tokens stop working, its access tokens
fail introspection and UserInfo, and it must ask for consent again.

## Deleting the account

`DeleteAccount(ctx, token)` deletes the user as `Users.Delete` does, with
their credentials, sessions and relationships in one transaction. With
`sqlstore`'s `ApplicationTable`, that includes the application's row of
the user.

## Notifications

With a Mailer, a change made from a session mails the user's verified
address:

| `Mail.Kind` | After |
|---|---|
| `password_changed` | `ChangePassword`, `AddPassword` |
| `email_changed` | `ConfirmEmailChange`, to the old address |
| `factor_added` | TOTP or passkey enrollment, `RegenerateRecoveryCodes` |
| `factor_removed` | `RemovePasskey`, `RemoveTOTP` |

`Mail.Factor` names the factor (`totp`, `passkey` or `recovery_code`).
These mails carry no token. A failing Mailer does not change the result
of the operation; the failure reaches the [Observer](observability.md) as
an `error` event of `notify`. Operations of `t.Users()` send no mail.

## Administration

| Method | |
|---|---|
| `Get(ctx, id)` | The user, or `user_not_found` |
| `List(ctx, authent.UserQuery{EmailPrefix, After, Limit})` | A page of users in byte order of their emails; pass `UserPage.Next` as `After` for the next one. `Limit` is 100 by default and at most 1000 |
| `Factors(ctx, id)` | As `Tenant.Factors` |
| `RemoveFactors(ctx, id)` | Removes the TOTP key, recovery codes and passkeys, and ends the user's sessions |
| `RequirePasswordReset(ctx, id)` | Removes the password and ends the user's sessions; the user sets a new one with a password reset |

To recover an account whose owner lost their second factor, verify their
identity, then call `RemoveFactors`. After a password leak, call
`RequirePasswordReset`, and optionally `RequestPasswordReset` to mail the
user a reset link.
