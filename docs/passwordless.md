# Passwordless sign-in and sign-up

[← authent README](../README.md)

Set `TenantSettings.Passwordless` for tenants that offer email codes,
magic links or passkey sign-up. Configure `Config.Mailer` to deliver
`MailEmailCode` and `MailMagicLink`. `Mail.Purpose` identifies the journey
so the application can choose the message and landing page. The tenant
also needs `Config.Passkey` and WebAuthn origins to offer passkey sign-up.

```go
a, err := authent.New(authent.Config{
	Store:   users,
	Mailer:  mailer,
	Passkey: &authent.PasskeyPolicy{},
	Tenant: &authent.TenantSettings{
		Domain:       "example.com",
		Origins:      []string{"https://example.com"},
		Passwordless: true,
	},
})
```

## Codes and magic links

Start with `Tenant.StartEmail(ctx, email, purpose, delivery)` or
`POST /email/start`. Choose `sign_in`, `sign_up` or `passkey_sign_up` as
the purpose and `code` or `link` as the delivery method. The response
includes a pending ID and the expiry. The proof in the mail expires
after five minutes and has at most five verification attempts. New
flows for the same address share a separate attempt limit.

- Serve an input for the eight-digit code and submit it as a string,
  including any leading zeros. Send it as `proof` with the pending ID.
- For magic links, put only the mailed proof in a link to an application
  page. Prefer a URL fragment so it stays out of HTTP requests and server
  logs. Have the page ask the user to confirm, then POST the proof as JSON.
  With the HTTP cookie carrier, the handler uses the latest magic-link
  cookie for that tenant to identify the browser that started the flow.
  With the Header carrier or direct Go calls, keep the pending ID on the
  initiating client and submit it with the proof. Opening a link on a
  different device requires requesting a new link there or using a code.

For sign-in, send the proof to `POST /email/sign-in` or
`Tenant.SignInEmail`. The request to send the proof has the same response
for every valid address. Only enabled, verified accounts without passkeys
receive sign-in mail. Enrolled TOTP still requires a second factor.

For email sign-up, send the proof to `POST /email/sign-up` or
`Tenant.SignUpEmail`. The account is created with a verified email and
the first session is issued after the proof succeeds. If the verified
address already belongs to an account, the response is `account_exists`.
Sign-up leaves that account and its credentials alone.

## Passkey sign-up

1. Request and verify an email proof with purpose `passkey_sign_up`.
   Send it to `POST /passkey/sign-up/begin` or `Tenant.BeginPasskeySignUp`
   to get the WebAuthn creation options.
2. Call `navigator.credentials.create` as described in [Passkeys](passkeys.md).
   Send its result with the new pending ID to `POST /passkey/sign-up/finish`
   or `Tenant.FinishPasskeySignUp`. An optional name helps the user identify
   the passkey later.
3. The first passkey and the verified account are committed together.
   The response issues the first session. On later visits, the ordinary
   discoverable passkey sign-in works without an email proof.

See [HTTP](http.md) for endpoint bodies, rate limiting, password lockout
and bot challenges.
