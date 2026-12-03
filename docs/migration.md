# Migrating users and passwords

[← authent README](../README.md)

Normalize addresses with `authent.NormalizeEmail` and resolve collisions
within each tenant before importing. Preserve the legacy email
verification and disabled flags when the legacy system can vouch for
them. If your application already owns the users table, map it through
`sqlstore.Users`. The existing user IDs can keep their application
references.

## Bulk import with password hashes

When the legacy system can export password hashes, import the user rows
first and run `Tenant.Users().ImportPasswordHash` for each existing user.
Use that tenant's canonical user ID. For example, inside a
`database/sql` transaction that also writes the user row:

```go
txCtx := sqlstore.WithTx(ctx, tx)
if err := tenant.Users().ImportPasswordHash(txCtx, userID, encodedHash); err != nil {
    return err // the caller rolls back the import
}
```

`ImportPasswordHash` accepts Argon2id PHC, bcrypt, Werkzeug scrypt and
Django PBKDF2-SHA256. See [Passwords](passwords.md) for formats and limits. On
successful password sign-in, authent upgrades legacy hashes or hashes
using retired configurations to the current Argon2id parameters and
pepper. Keep any pepper needed to verify existing hashes until those
users have migrated or reset their passwords. For unsupported hashes,
use lazy migration or ask the user to reset their password.

## Lazy migration without hash export

Enable `Config.Password` and supply `Hooks.MigratePassword`. The hook
receives the tenant ID, the normalized email, and the password as
submitted. Call the old system's credential verifier and return
`LegacyAccount{Valid: true}` only for an active account in that tenant
with a valid password. Set `EmailVerified` only if the old system
established the user's ownership of that address.

```go
hooks := authent.Hooks{
    MigratePassword: func(ctx context.Context, tenant string, in authent.Password) (authent.LegacyAccount, error) {
        account, err := legacy.VerifyPassword(ctx, tenant, in.Email, in.Password)
        if err != nil {
            return authent.LegacyAccount{}, err
        }
        return authent.LegacyAccount{
            Valid:         account.Active && account.PasswordValid,
            EmailVerified: account.EmailVerified,
        }, nil
    },
}
```

Password sign-in tries the local credentials first and calls the hook
after a miss or mismatch. Invalid credentials and verifier errors get
the usual invalid-credentials response. Give the legacy call a bounded
timeout, keep its failure timing uniform across known and unknown
accounts, and keep the password out of logs and traces. The hook may
receive concurrent calls for the same account and should be safe to
retry.

For an address with no local identity, authent creates the user and its
current hash together using the normal user creation hooks. It preserves
email verification status and applies the normal sign-in checks. The
current new-password policy applies when the user next changes or resets
their password. An existing account, including a passwordless or
disabled account, keeps its own sign-in methods. Plan around any
pre-created local user rows by importing their hashes or using password
reset.

Decide how to retire migrated accounts in the old system. For example,
use the creation hook to save an application migration marker and have
the legacy verifier check it. Keep the marker when a user changes their
email or deletes the local account so that stale legacy credentials do
not recreate it. Remove the hook when the migration ends.
