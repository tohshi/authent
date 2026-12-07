# Passwords

[← authent README](../README.md)

See [Lockout and bot challenges](http.md#lockout-and-bot-challenges)
for the default password lockout window and the email unlock flow.

`Config.Password` enables password accounts and sign-in; leave it nil
to disable them. An empty `PasswordPolicy` is rejected: the operator must
configure a nonempty blocklist and/or a breach checker. The operator must
keep coverage current for common, expected, service-specific, and
compromised passwords under [NIST SP 800-63B §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html#password-verifiers).

```go
authent.Config{
	Password: &authent.PasswordPolicy{
		MinLength:      15,                              // the single-factor minimum
		MaxLength:      1024,                            // the default
		Blocklist:      []string{"example corp 2026"},   // whole passwords
		Breaches:       authent.PwnedPasswords(nil),     // Have I Been Pwned range API
		Pepper:         &authent.Pepper{ID: "p2", Key: pepper2},
		RetiredPeppers: []authent.Pepper{{ID: "p1", Key: pepper1}},
	},
}
```

Existing `PasswordPolicy{}` deployments must configure a maintained blocklist
or breach checker before upgrading; an empty policy fails at startup. Mandatory MFA permits a password minimum of eight code points.
Password-only sign-in requires 15 by default. See
[tenant security policies](tenant-security.md#password-minimum-length-and-lockout)
for configuring the minimum and the operator opt-in for shorter passwords.

`Tenant.AssessPassword(ctx, candidate)` returns `accepted` and a hard
rejection `reason` without changing state. `POST /password/assess` accepts
`{"email":"...","password":"..."}` and returns the same fields; email is optional. It it is rate limited and
accepts bounded request bodies. Every password-setting flow checks the
policy again before committing, so the assessment is guidance rather than
authorization. The response contains no password or derived value.

- New passwords are measured in Unicode code points after NFC
  normalization. The maximum accepts at least 64 code points. There are no
  composition rules.
- A blocklist entry rejects only the whole password, not passwords that
  contain it.
- `PwnedPasswords` sends only the first five hex digits of the SHA-1 of a
  password. Checker failures reject sign-up by default. Tenants can use
  [local blocklist fallback](tenant-security.md#breach-screening) with operator permission.
- Passwords are hashed with Argon2id (64 MiB, 3 passes, 4 lanes, the
  second recommended option of RFC 9106) in the PHC string format. At most
  `GOMAXPROCS` hashes run at once by default. See
  [tenant Argon2id settings](tenant-security.md#argon2id) for configuring
  cost parameters and the tenant and deployment concurrency limits.
- A pepper is a secret of at least 32 bytes kept outside the database. New
  hashes are keyed with `Pepper`; `RetiredPeppers` only verify. The ID is
  stored in each hash, so peppers can be rotated.

## Context, history, and compromise response

- Supply `PasswordPolicy.Context` to return contextual whole-password
  blocklist and advisory candidates for the supplied normalized email.
  Include the same email in `AssessPasswordForEmail` or the HTTP assessment
  to preview sign-up policy. Keep the callback independent of account
  existence. A hard block produces `password_blocked`. An advisory match
  produces `advisory: "password_contextual"` and permits the password.
  The Observer receives an `assess_password` event without a subject.
- Set `PasswordPolicy.History` to 1–5 to reject the current password and
  that many previous hashes during change, add, or reset. Reuse returns
  `password_reused` without consuming a reset token. Assessment has no
  account-specific history. Existing accounts start with the current
  password. Trusted hash imports bypass screening and archive the previous
  password. Sign-in rehashes leave history unchanged. Lowering the limit
  checks fewer entries immediately and prunes on the next credential
  mutation. Disabling the feature stops collecting and enforcing history.
  Keep retired peppers while current or retained hashes still use them.
- Set `PasswordPolicy.ResetCompromised` with `Breaches` and a mailer to check
  passwords after successful verification at sign-in or step-up. A confirmed
  breach removes the matched credential and revokes the account's sessions.
  The client gets the usual `invalid_credentials` response and can use
  the password reset flow. Checker outages return the same response and
  preserve the credential. The Observer distinguishes a confirmed match
  from a failed lookup through a subject-free `check_password_compromise`
  event. Passkeys and linked providers remain usable.

Before upgrading SQL deployments, apply the additive `password_history`
table statement from `(*sqlstore.Store).Schema()`. Keep the existing
`passwords` table and data. The memory store needs no migration.

## Upgrades on sign-in

A hash made with other parameters, a retired pepper or another algorithm
is replaced after the next successful sign-in, with a hash that accepts
exactly the same input. A hash keyed with a pepper that is in neither
`Pepper` nor `RetiredPeppers` fails sign-in as a server error, not as a
wrong password.

## Importing hashes

`t.Users().ImportPasswordHash(ctx, id, hash)` sets the password of an
existing user to a hash from another system. It accepts:

- Argon2id in the PHC format,
- bcrypt (`$2a$`, `$2b$`, `$2y$`),
- Werkzeug scrypt (`scrypt:N:r:p$salt$hash`),
- Django PBKDF2-SHA256 (`pbkdf2_sha256$iterations$salt$hash`).

Costs are bounded, so an imported hash cannot make verification
arbitrarily slow, and a hash in another format fails with
`invalid_password_hash`. Hashes other than current Argon2id are used only
to verify the password and are replaced on the next sign-in; authent never
creates them. Until then, a sign-in for such a user takes the time of its
algorithm, not of Argon2id.

## Custom sign-in challenges

Register one `SignInChallengePolicy` in `Config.SignInChallenge`. Its
`Begin` callback runs after the password is accepted and `Hooks.BeforeSignIn`
allows the attempt. Return `nil, nil` to skip the challenge for that attempt,
or return `SignInChallengeData` with any public JSON payload the client
needs and opaque state for the verifier. Use the attempt's tenant, subject,
and unique ID to bind external verification to this attempt. Keep
credentials out of the payload and state.

Both `SignIn` and `SignInPassword` can return `StepSignInChallenge` and a
pending token. `Challenge` contains the configured name, expiry, and
public payload. Decode the application's reply as a non-null JSON value
and pass it to `Continue`.

```go
result, err := tenant.Continue(ctx, pending, authent.SignInChallengeResponse{
    Response: response, // A jsontext.Value containing the application reply.
})
```

If you passed browser proofs to `SignInPassword`, include the same values
in `SignInChallengeResponse.Browser`. The continuation checks them again
before using them. The HTTP handler obtains these proofs from its usual
cookies on both requests.

`Verify` receives the original attempt information, private state, and
the untrusted response. Return true only after the application verifies
the response for that attempt. Use false for a rejection and an error if
verification could not be performed. The token expires after five minutes
and is consumed before verification, including on failure. Start a new
sign-in to retry. Share a `PendingStore` and compatible callbacks across
instances. Update the challenge name when changing the state format or
verification semantics. No database migration is required.

Continue following `Result.Next` after verification. Enrolled factors,
tenant MFA requirements, and adaptive MFA still apply. The custom
challenge contributes no authentication methods or assurance to the
session. The step applies only to password sign-in.
[HTTP request format](http.md#custom-sign-in-challenge)
