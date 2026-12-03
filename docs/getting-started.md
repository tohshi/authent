# Getting started

[← authent README](../README.md)

authent adds sign-up, sign-in and sessions to an application and keeps its
data in the application's database. This guide covers the flows; see
[storage](storage.md) for the database, [HTTP](http.md) for serving the
flows, and [passwords](passwords.md) for the password policy.

## Set up

```go
import (
	_ "github.com/jackc/pgx/v5/stdlib" // or any database/sql driver

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/sqlstore"
)

db, err := sql.Open("pgx", dsn)
st, err := sqlstore.New(db, sqlstore.Config{Dialect: sqlstore.Postgres})
// Add st.Schema() to your migrations, then:
if err := st.Check(ctx); err != nil {
	log.Fatal(err)
}
a, err := authent.New(authent.Config{
	Store:    st,
	Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)},
	Mailer:   mailer,
})
t := a.Default()
```

`authent.New` is called once. Every flow is a method of a `*Tenant`, a
handle bound to one tenant, so a request cannot act on the wrong tenant by
passing the wrong ID. A single-tenant application uses the default tenant,
`a.Default()`, whose ID is `authent.DefaultTenantID` and whose settings
are `Config.Tenant`; give it the `Domain` it is served on, since `authhttp`
finds the tenant of a request by its host. Applications with several
tenants create them and get one per request; see [tenants](tenants.md).

For tests and development, `authent.NewMemoryStore()` replaces the SQL
store.

## Flows

```go
res, err := t.SignUp(ctx, authent.SignUp{Email: email, Password: pw})
res, err := t.SignIn(ctx, authent.Password{Email: email, Password: pw})
if err == nil && res.Next == authent.StepSecondFactor {
    res, err = t.Continue(ctx, res.Pending, authent.TOTPCode(code))
}
s, err := t.Session(ctx, res.Session.Token) // only when Next == StepDone
err = t.SignOut(ctx, token)
```

- `SignUp` requires a [Mailer](email-recovery.md). New and existing
  addresses both return `StepVerifyEmail`. A new user follows the link in
  the verification email before signing in. `SignIn` returns `StepSecondFactor` when
  TOTP or a passkey is enrolled. Only `StepDone` has a `Session` token.
- Emails are normalized before they are stored, looked up or compared
  (see `authent.NormalizeEmail`): `Alice@Example.COM` and
  `alice@example.com` are the same account.
- `SignIn` takes as long whether or not the account exists, and answers
  an unknown email, a wrong password and a disabled user the same way.
- `Session` returns the session for a token. It fails if the token is
  unknown or expired, or if its user no longer exists or is disabled, and
  extends the idle timeout when it succeeds.
- Sessions are stored by the hash of their token. A session records when
  the user authenticated and how (`Session.AMR`, as RFC 8176 values such
  as `pwd`), its `Session.ACR` (`urn:authent:acr:single` or
  `urn:authent:acr:mfa`), and is bound to its tenant.
- Session timeouts are set per tenant with `Config.Tenant.Session`: 30
  minutes idle and 24 hours absolute by default.

## User management

Use `t.Users()` from trusted application code. `CreatePassword` provisions
an account, applies the password policy and returns the new user ID.
It works with or without a Mailer. With a Mailer configured, call
`RequestEmailVerification` to let the user verify the address before
signing in.

`ListSessions(ctx, userID)` returns unexpired sessions, oldest first.
Use their IDs with `RevokeSession(ctx, userID, sessionID)`, or call
`RevokeSessions(ctx, userID)` to end all of that user's sessions in the
tenant.

`SetDisabled(ctx, userID, true)` suspends sign-in and use of existing
sessions, and ends the user's password reset and email verification
tokens. With SQL, configure the [Disabled flag](storage.md#mapping-an-existing-users-table).
Use `SetDisabled(ctx, userID, false)` to re-enable the user. Revoke sessions
before re-enabling if you want the user to sign in again.

`Get(ctx, userID)` returns a user, and `List` a page of users, optionally
by email prefix. `RemoveFactors` and `RequirePasswordReset` help a user
who lost a second factor or whose password leaked. Users manage their own
password, email, factors, sessions and connected applications from a
session; see [account self-service](account.md).

## Errors

A rejected request returns an `*authent.Error`. It wraps one of a few
kinds, for `errors.Is`, and has a `Code` that is safe to return to the
client:

| Kind | Example codes |
|---|---|
| `ErrUnauthenticated` | `invalid_credentials`, `invalid_session`, `unauthenticated` |
| `ErrInvalidInput` | `invalid_email`, `password_too_short`, `password_breached`, `method_disabled` |
| `ErrConflict` | `account_exists`, `tenant_exists`, `domain_in_use` |
| `ErrNotFound` | `user_not_found`, `tenant_not_found` |
| `ErrForbidden` | `forbidden`, `tenant_disabled` |
| `ErrRateLimited` | `rate_limited` from an `authhttp` limiter |

```go
switch {
case errors.Is(err, authent.ErrUnauthenticated):
	// 401, with authent.CodeOf(err)
case err != nil && authent.CodeOf(err) == "":
	// a server error: log it, answer 500
}
```

Failures of the database, the network or the configuration wrap none of
the kinds and have no code, so they are never mistaken for a rejected
credential.

## Hooks

```go
authent.Config{
	Hooks: authent.Hooks{
		InsertUser:  func(ctx context.Context, tx authent.DBTX, u authent.NewUser) (string, error) { ... },
		UserCreated: func(ctx context.Context, tx authent.DBTX, u authent.User) error { ... },
	},
}
```

Both run in the transaction that creates the user; an error from either
rolls the sign-up back. `InsertUser` writes the user's row instead of
authent, for tables with columns authent does not know or to go through an
ORM. `UserCreated` is for writes that belong with the new user, such as a
profile. See [storage](storage.md#transactions).
