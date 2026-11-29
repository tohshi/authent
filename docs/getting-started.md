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
	Password: &authent.PasswordPolicy{},
})
t := a.Default()
```

`authent.New` is called once. Every flow is a method of a `*Tenant`, a
handle bound to one tenant, so a request cannot act on the wrong tenant by
passing the wrong ID. This version has only the default tenant,
`a.Default()`, whose ID is `authent.DefaultTenantID`.

For tests and development, `authent.NewMemoryStore()` replaces the SQL
store.

## Flows

```go
res, err := t.SignUp(ctx, authent.SignUp{Email: email, Password: pw})
res, err := t.SignIn(ctx, authent.Password{Email: email, Password: pw})
s, err := t.Session(ctx, res.Session.Token)
err = t.SignOut(ctx, token)
```

- `SignUp` creates a user and signs them in. `SignIn` signs a user in.
  Both return a `*Result` whose `Next` is `StepDone` and whose `Session`
  holds the token to hand to the client and its expiry. Later stages add
  steps such as a second factor.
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
  as `pwd`), and is bound to its tenant.
- Session timeouts are set per tenant with `Config.Tenant.Session`: 30
  minutes idle and 24 hours absolute by default.

## Errors

A rejected request returns an `*authent.Error`. It wraps one of a few
kinds, for `errors.Is`, and has a `Code` that is safe to return to the
client:

| Kind | Example codes |
|---|---|
| `ErrUnauthenticated` | `invalid_credentials`, `invalid_session`, `unauthenticated` |
| `ErrInvalidInput` | `invalid_email`, `password_too_short`, `password_breached`, `method_disabled` |
| `ErrConflict` | `account_exists` |
| `ErrNotFound` | `user_not_found` |
| `ErrForbidden` | `forbidden` |
| `ErrRateLimited` | (reserved for rate limiting) |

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

A sign-up for an email that already has an account fails with
`account_exists`, which tells the caller that the account exists. Sign-up
that does not reveal this needs email verification, which comes in the
next stage.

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
