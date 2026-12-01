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

For an existing `PasswordPolicy{}` deployment, set
`AllowLegacyUnscreened: true` temporarily to retain the previous behavior,
then configure a maintained blocklist or breach checker and remove the flag.
The migration mode is not NIST-aligned. A minimum of eight is permitted only
when every password authentication path has mandatory MFA through the
effective tenant policy (`RequireMFA: true`); tenants using passwords without
mandatory MFA need at least 15 code points.

`Tenant.AssessPassword(ctx, candidate)` returns `accepted` and a hard
rejection `reason` without changing state. `POST /password/assess` accepts
`{"password":"..."}` and returns the same fields; it is rate limited and
accepts bounded request bodies. Every password-setting flow checks the
policy again before committing, so the assessment is guidance rather than
authorization. The response contains no password or derived value.

- New passwords are measured in Unicode code points after NFC
  normalization. The maximum accepts at least 64 code points. There are no
  composition rules.
- A blocklist entry rejects only the whole password, not passwords that
  contain it.
- `PwnedPasswords` sends only the first five hex digits of the SHA-1 of a
  password. If the check fails, the sign-up fails; it is never treated as
  a clean result.
- Passwords are hashed with Argon2id (64 MiB, 3 passes, 4 lanes, the
  second recommended option of RFC 9106) in the PHC string format. At most
  `GOMAXPROCS` hashes run at once, so concurrent sign-ins wait instead of
  taking unbounded memory.
- A pepper is a secret of at least 32 bytes kept outside the database. New
  hashes are keyed with `Pepper`; `RetiredPeppers` only verify. The ID is
  stored in each hash, so peppers can be rotated.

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
