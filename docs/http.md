# HTTP

[← authent README](../README.md)

`authhttp` serves the flows of authent over `net/http`. A request is for
the tenant whose `TenantSettings.Domain` is its host, so a single-tenant
application sets the domain of the default tenant:

```go
a, err := authent.New(authent.Config{
	...
	Tenant: &authent.TenantSettings{Domain: "example.com"}, // "localhost" in development
})
h := authhttp.New(a, authhttp.Options{})
mux.Handle("/auth/", http.StripPrefix("/auth", h))
mux.Handle("/app/", h.Require(app))   // or h.Optional(app)

func app(w http.ResponseWriter, r *http.Request) {
	s, _ := authhttp.SessionFrom(r.Context())
	...
}
```

## Permission middleware

With [ReBAC](rebac.md) configured, protect a route with the permission and
the object it operates on.

```go
mux.Handle("GET /docs/{id}", h.RequirePermission("viewer", func(r *http.Request) rebac.Object {
	return rebac.Obj("doc", r.PathValue("id"))
})(showDocument))
```

The middleware resolves the tenant and loads the session before resolving
the object. The handler can read both through `TenantFrom` and
`SessionFrom`. The default error mapper returns 401 for a missing or
invalid session, 403 when permission is denied, and 500 for a store
failure.

## Endpoints

| Request | Body | Response |
|---|---|---|
| `POST /sign-up` | `{"email", "password"}` | 200 `{"next": "verify_email"}` for new and existing addresses, or 400 `method_disabled` without a Mailer |
| `POST /password/assess` | `{"password"}` | 200 `{"accepted", "reason"?}`; bounded and rate limited, with no account lookup or credential in the response |
| `POST /sign-in` | `{"email", "password"}`, optional `organization` or `invitation_token` | 200 `{"next": "done", "session": {"expires_at"}}`, or a pending step with `next` set to `sign_in_challenge`, `second_factor`, or `enroll_factor` |
| `POST /email/start` | `{"email", "purpose", "delivery"}` | 200 `{"pending", "expires_at"}`, see [passwordless sign-in and sign-up](passwordless.md) |
| `POST /email/sign-in` | `{"pending", "proof"}` | 200, new session or `second_factor` |
| `POST /email/sign-up` | `{"pending", "proof"}` | 200, new verified account and session |
| `POST /passkey/sign-up/begin` | `{"pending", "proof"}` | 200, WebAuthn creation options and new pending ID |
| `POST /passkey/sign-up/finish` | `{"pending", "response", "name"}` | 200, new verified account, passkey and session. The name may be empty |
| `POST /account-unlock/request` | `{"email"}` | 204 for every valid address |
| `POST /account-unlock/complete` | `{"token"}` | 204, clears the lock window |
| `POST /step-up` | `{"password"}` with current session | 200, rotated session; old token expires |
| `POST /continue` | `{"pending", "totp"}`, `{"pending", "recovery_code"}`, `{"pending", "passkey_pending", "passkey_response"}`, or `{"pending", "challenge_response"}` | 200, a new session or the next required MFA step. A completed social flow may include `return_to`. |
| `POST /mfa/enrollment/begin` | `{"token", "factor"}` from the MFA enrollment mail, with `totp` or `passkey` | 200, enrollment options without a session |
| `POST /totp/begin` | Recently authenticated session | 200, pending enrollment ID, otpauth URI, secret; 403 `reauthentication_required` otherwise |
| `POST /totp/confirm` | `{"pending", "code"}` | 200, ten recovery codes shown once; existing sessions revoked |
| `POST /password-reset/request` | `{"email"}` | 204 for both known and unknown addresses |
| `POST /password-reset/complete` | `{"token", "password"}` | 200, new session, `second_factor`, or `enroll_factor`; email counts as verified |
| `POST /email-verification/request` | `{"email"}` | 204 for known and unknown addresses |
| `POST /email-verification/complete` | `{"token"}` | 204 |
| `POST /passkey/options` | `{}` for discoverable, `{"pending"}` for MFA, or `{"step_up":true}` with session | 200, WebAuthn request options and challenge ID |
| `POST /passkey/sign-in` | `{"pending", "response"}` | 200, new session |
| `POST /passkey/register/begin` | Recently authenticated session | 200, WebAuthn creation options and challenge ID; 403 `reauthentication_required` otherwise |
| `POST /passkey/register/finish` | `{"pending", "response", "name"}`; the name may be empty | 204; existing sessions revoked and the session cookie cleared; 409 `factor_already_enrolled` for a registered credential |
| `POST /passkey/step-up` | Current session and `{"pending", "response"}` | 200, rotated session; obtain options with `{"step_up":true}` |
| `GET /social/{provider}/start?return_to=` | | 303 to the provider; see [social login](#social-login) |
| `POST /social/{provider}/start` | `{"return_to", "link"}`; with `"link":true`, a recently authenticated session | 200 `{"url"}` to send the browser to |
| `GET /social/{provider}/callback` | The provider's `state` and `code`, or `error` | 303 to `return_to`, or `/`, with a new session or a linked account |
| `POST /social/{provider}/callback` | `{"state", "code", "error"}` | 200, as for sign-in, with `return_to`; `"next": "linked"` after linking |
| `POST /sign-out` | | 204 |
| `GET /session` | | 200 `{"id", "tenant", "subject", "auth_time", "amr", "created_at", "expires_at"}` |

Errors are `{"code": "..."}` with the code of the `authent.Error`: 401 for
`ErrUnauthenticated`, 400 for `ErrInvalidInput`, 409 for `ErrConflict`, 403
for `ErrForbidden`, 404 for `ErrNotFound` and 429 for `ErrRateLimited`.
A body larger than the codec accepts is 413 `request_too_large`. Other
errors are 500 with `internal_error` and no details. The OAuth endpoints
answer in the OAuth shape, `{"error": "..."}`, instead.

Signing in while the request carries a session ends that session. For magic
links with the cookie carrier, submit only `proof`. The handler uses the
browser's pending cookie.

## Custom sign-in challenge

When an application [registers a custom sign-in challenge](passwords.md#custom-sign-in-challenges),
Organization-scoped sign-in results and `GET /session` include
`organization` when an explicit selection or invitation scoped the flow.
[Organization-scoped sign-in](organizations.md#organization-scoped-sign-in)

`POST /sign-in` can return `next: "sign_in_challenge"`, a `pending` token,
and a `challenge` object with `name`, `expires_at`, and optional `payload`.
Use the payload to prompt the user and then send the token and the
application-defined, non-null JSON response to `POST /continue`. Send
one credential per request. Submit the continuation to the same tenant
and keep any `interaction` query parameter from an OpenID Provider login.

A verified response returns `done`, `second_factor`, or `enroll_factor`.
Use the new pending token if the response requests a second factor.
A denied response returns 401 `invalid_sign_in_challenge`. An expired or
already used token returns 401 `invalid_pending`. Start a new sign-in
after either rejection. The default HTTP limiter applies to both steps.

## Account endpoints

A signed-in user manages their account with these endpoints (see
[account self-service](account.md)). They need the session of the
request; those marked *recent* answer 403 `reauthentication_required`
unless it meets the tenant's recent authentication policy. The default
window is 10 minutes. `POST /step-up` refreshes the factor it verifies.

| Request | Body | Response |
|---|---|---|
| `POST /password/change` | `{"current_password", "new_password", "sign_out_others"}`; recent | 204; 401 `invalid_credentials` for a wrong current password |
| `POST /password/add` | `{"password"}`; recent | 204; 409 `password_exists` |
| `POST /email/change` | `{"email", "password"}`, with the password if the user has one; recent | 204 for every address; mails the new one a token; 401 `invalid_credentials` for a wrong password |
| `POST /email/change/confirm` | `{"token"}`, without a session | 204; 401 `invalid_flow_token`, 409 `account_exists` |
| `GET /factors` | | 200 `{"password", "totp", "recovery_codes", "passkeys": [{"id", "name", "created_at", "synced"}], "links": [{"issuer", "subject", "created_at"}]}` |
| `POST /passkey/rename` | `{"id", "name"}` | 204; 404 `factor_not_found` |
| `POST /passkey/remove` | `{"id"}`; recent | 204; 409 `last_sign_in_method` |
| `POST /totp/remove` | recent | 204; 404 `factor_not_found` |
| `POST /recovery-codes/regenerate` | recent | 200 `{"recovery_codes"}` |
| `GET /sessions` | | 200 `{"sessions": [{"id", "auth_time", "amr", "acr", "created_at", "expires_at", "last_used_at", "ip", "user_agent", "current"}]}` |
| `POST /sessions/revoke` | `{"id"}` | 204; revoking the current session clears its cookie |
| `POST /sessions/revoke-others` | | 204 |
| `GET /grants` | | 200 `{"grants": [{"client_id", "client_name", "scopes", "resources", "created_at"}]}` |
| `POST /grants/revoke` | `{"client_id"}` | 204 |
| `POST /account/delete` | recent | 204; the session cookie is cleared |
| `GET /sso/start` | `?email=` or `?organization=`, `return_to`, `interaction` | 200 HTML confirmation page |
| `POST /sso/start` | `{"email"}`, `{"organization"}`, or `{"invitation_token"}`, with optional `return_to` or `interaction` | 200 `{"url"}`, 400 `sso_organization_required` for a shared domain without an organization or invitation, or 404 `sso_not_configured` |
| `GET`, `POST /sso/callback` | as `/social/{provider}/callback` | as `/social/{provider}/callback` |
| `POST /sso/saml/acs` | form `SAMLResponse`, posted by a SAML identity provider | as `GET /sso/callback`; 400 `invalid_request` without one `SAMLResponse` |
| `GET /sso/saml/metadata` | `?organization=` | 200 SAML service provider metadata; 404 `organization_not_found` or `sso_not_configured` |
| `GET /saml/idp/metadata` | — | 200 SAML identity provider metadata |
| `GET /saml/idp/sso` | Redirect query `SAMLRequest`, optional `RelayState` | 200 HTML confirmation page |
| `POST /saml/idp/sso` | same query, confirmation form and browser cookies | 200 HTML that posts the signed assertion to the registered ACS |
| `POST /invitations/accept` | `{"token"}`, with or without a session | 200 `{"organization", "user", "role"}`; 401 `invalid_flow_token`, 403 `invitation_mismatch`, 404 `user_not_found` |

`POST /password/change` and `POST /email/change` are credential
endpoints for the `Limiter`, with the `session:` account, and so is
`POST /email/change/confirm` and `POST /invitations/accept`, with
`token:`. The built-in limiter applies both IP and credential limits to
these endpoints.

## Options

| Option | Default | |
|---|---|---|
| `Carrier` | `Cookie{}` | How the session token travels |
| `Codec` | `JSON{}` | How bodies are decoded and encoded |
| `ErrorMapper` | `DefaultErrorMapper` | How errors become responses; wrap it to log server errors |
| `Limiter` | Built-in IP and account limiter | Decides whether a request may go on. See [rate limiting](#rate-limiting). |
| `CounterStore` | `Auth.CounterStore()` | Supplies the counters for the built-in limiter. |
| `ChallengeVerifier` | nil | Validates bot challenge proofs for tenants that require one. |
| `TenantResolver` | `Host(a)` | Which tenant a request is for; see [tenants](#tenants) |
| `CrossOrigin` | `http.NewCrossOriginProtection()` | Cross-origin checks for cookie carriers |
| `SocialResponse` | `Handler.DefaultSocialResponse` | How the browser that a provider sends back is answered |
| `ClientIP` | The host of `RemoteAddr` | The client address that sessions record; see [rate limiting](#rate-limiting) behind a proxy |

- `Cookie` sets a `__Host-` cookie that is `Secure`, `HttpOnly`,
  host-only, for the path `/` and `SameSite=Lax`, named after the tenant
  (see [tenants](#tenants)). Chrome and Firefox treat
  `http://localhost` as secure, so it works there in development; other
  browsers may need HTTPS. A request with several such cookies is
  rejected.
- `Header` reads `Authorization: Bearer <token>` and returns new tokens in
  the response body, as `session.token`. Use it for clients that are not
  browsers.
- `JSON` accepts only `application/json` bodies of up to 64 KiB, and
  rejects duplicate members.

## Lockout and bot challenges

By default, after ten failed password sign-ins for an address within 15 minutes,
password sign-in returns 429 `account_locked` until the window expires.
Attempts against unknown addresses use the same rules. With a Mailer,
`POST /account-unlock/request` sends `MailAccountUnlock` to the verified
address of a locked account. Point the link to a page with an explicit
confirmation button. Submit its token as JSON to
`POST /account-unlock/complete`. Loading the page has no effect, including
when it is loaded by a mail scanner. Completion clears just the lock that
sent the mail and gives no session. See
[tenant lockout settings](tenant-security.md#password-minimum-length-and-lockout)
for changing the threshold and window.

Set `TenantSettings.RequireChallenge` and provide
`Options.ChallengeVerifier` to integrate CAPTCHA or another bot check.
Send its token in the `challenge` field of `POST /sign-up`, `POST /sign-in`,
`POST /email/start`, discoverable `POST /passkey/options` or public
`POST /social/{provider}/start`. Use the POST social start when a tenant
requires a challenge. The verifier receives the tenant, client IP, token
and action (`sign_in` or `sign_up`). It should verify the provider's
token for the expected site and action. A rejected or missing token is
a 403. Provider failures are 500 responses.

## Remembered devices

Configure `Config.RememberDeviceKey` and set
`TenantSettings.RememberDevice`. With the cookie carrier, include
`"remember_device": true` when completing a password sign-in with its
second factor on `POST /continue`. The handler sets a Secure, HttpOnly,
host-only cookie lasting 30 days by default.
[`RememberedDeviceTTL`](tenant-security.md#email-authentication-and-remembered-devices)
sets the tenant lifetime. Keep the signing key shared
between instances. Rotating it ends existing trust.

The browser can skip the second factor on later password sign-ins.
Sessions from these sign-ins record the `remembered_device` authentication
method and single-factor assurance. Operations requiring recent MFA still
need a real second factor. Ordinary sign-out leaves trust in place.
Explicitly revoking the session that granted trust or revoking all the
user's sessions ends it. Revoking other sessions also revokes other device
grants.

## Adaptive MFA

With the browser cookie carrier and
[`TenantSettings.AdaptiveMFA`](tenant-security.md#adaptive-mfa) enabled,
`POST /continue` sets a separate Secure, HttpOnly, host-only browser
recognition cookie after a password sign-in and its second factor.
`POST /sign-in` uses it automatically. Handle `second_factor` and
`enroll_factor` as for tenant-wide MFA.

With a custom transport, use `Tenant.RecognizeBrowser` to issue the
recognition token after successful MFA, store it in the browser, and
pass it as `PasswordSignInOptions.BrowserRecognitionToken` to
`Tenant.SignInPassword`. Use `RememberedDeviceToken` for any
separate token issued by `Tenant.RememberDevice`.

## Rate limiting

The default limiter uses `Auth.CounterStore()`, or the counters set in
`Options.CounterStore`. It counts by client IP within the resolved tenant and uses a separate IP
baseline if the tenant is unknown. It also counts by tenant and account
after decoding credentials. See [tenant rate rules](tenant-security.md#built-in-http-rate-limits)
for override names and bounds. It uses
a one-minute burst window and a five-minute window with three times the
burst budget. Recovery mail and sign-up default to 20 requests per
minute per IP and five per address. Password sign-in allows 40 per IP
and 20 per address. A refused request returns 429 `rate_limited`.

Override the policy with `Options.Limiter`. Use shared counters when
there is more than one server process. An error from a limiter is a 500.
With a custom limiter, an OAuth rejection uses `temporarily_unavailable`.

`Allow` is called twice for a credential:

1. For every request the Handler routes, before it resolves the tenant,
   with only `Request` and `Endpoint`, such as `"POST /sign-in"`. Count
   these by client address; requests for unknown tenants are limited
   here, before they read the store.
2. Once a credential endpoint has decoded its body, with `Tenant` and
   `Account`: `email:` and the normalized address for sign-up, sign-in
   and mail requests, or `session:`, `pending:` or `token:` and the hex
   SHA-256 digest of the session token, pending ID or mailed token. Count
   these per account, so that guesses at one account from many client
   addresses are still limited.

A Limiter that also implements `authhttp.Reporter` gets the outcome of
each attempt it allowed in step 2: nil for success, or the error. Use it
to count only failures or to reset a counter after a success.

Behind a reverse proxy, `RemoteAddr` is the proxy's address. Take the
client address from the header your own proxy sets: for
`X-Forwarded-For`, the rightmost entry once those your own proxies
appended are removed. The leftmost entries are chosen by the client.
`Require` and `Optional` do not call the Limiter.

## Social login

A link to `/auth/social/google/start?return_to=/home` signs in with the
provider `google` of the tenant (see [social login](social-login.md)).
The handler sets the cookie `__Host-authent_social.<tenant>`, which binds
the flow to the browser for 10 minutes, and redirects to the provider. The
provider sends the browser back to the provider's `RedirectURL`, which is
`/auth/social/google/callback` here. The callback ends the flow of the
cookie, so another browser cannot complete it; the cookie is `SameSite=Lax`
so that the browser sends it on the provider's redirect, and the callback
clears it.

On success, the callback issues the session with the `Carrier` and
redirects with 303 to `return_to`, or to `/`. Other outcomes, such as
`second_factor`, `account_exists` or `link_required`, are answered as
`POST /sign-in` is, in JSON. To show them on a page instead, set
`Options.SocialResponse`:

```go
var h *authhttp.Handler
h = authhttp.New(a, authhttp.Options{
	SocialResponse: func(w http.ResponseWriter, r *http.Request, res *authent.Result, err error) {
		if err != nil {
			http.Redirect(w, r, "/sign-in?error="+string(authent.CodeOf(err)), http.StatusSeeOther)
			return
		}
		h.DefaultSocialResponse(w, r, res, err)
	},
})
```

A page of the application can instead be the `RedirectURL`, and post the
provider's parameters to `POST /social/{provider}/callback`, which answers
in JSON. Use this with the `Header` carrier: a redirect cannot carry the
token, so the GET callback answers with the token in JSON.

To link an account, a signed-in page posts `{"link": true}` to
`POST /social/{provider}/start` and sends the browser to the returned
`url`. The callback must carry the same session.

## Tenants

By default, `authhttp.Host` finds the tenant whose
`TenantSettings.Domain` is the request's host, without its port. The
default tenant is found by the domain in `Config.Tenant`; without one, it
serves no host. A host that no tenant has gets 404 `tenant_not_found`, so
a request is never served by a tenant that nothing chose. To find tenants
otherwise, set `Options.TenantResolver`:

```go
// By path: the tenant ID is a path value of the application's mux.
h := authhttp.New(a, authhttp.Options{TenantResolver: authhttp.PathValue(a, "tenant")})
mux.HandleFunc("/t/{tenant}/auth/", func(w http.ResponseWriter, r *http.Request) {
	http.StripPrefix("/t/"+r.PathValue("tenant")+"/auth", h).ServeHTTP(w, r)
})
```

Any `func(*http.Request) (*authent.Tenant, error)` can be a resolver. The
Handler, `Require` and `Optional` resolve the tenant before anything else
reads the request, and store it for `authhttp.TenantFrom`; the Handler
asks the `Limiter` first. An unknown tenant is answered
with 404 `tenant_not_found`, and a disabled one with 403
`tenant_disabled`. Resolving reads the tenant from the store, once per
request.

The `Cookie` carrier names the cookie after the tenant ID, as in
`__Host-authent_session.acme` or `__Host-authent_session.default`.
Tenants on one host, as with `PathValue`, then keep separate sessions, and
signing in to one does not sign the browser out of another.

## Cross-site requests

With a cookie carrier, every state-changing request to the endpoints and
to handlers behind `Require` and `Optional` goes through
`http.CrossOriginProtection`, which rejects cross-origin requests from
browsers using `Sec-Fetch-Site` and `Origin`. Add origins that may call the
application with `CrossOrigin.AddTrustedOrigin`. The JSON codec's content
type requirement is a second barrier: browsers cannot send
`application/json` to another origin without a CORS preflight.

The OAuth endpoints that browser-based clients call from their own
origin skip this check, since they authenticate the client or a bearer
token and never read the session cookie: `/token`,
`/device_authorization`, `/register`, `/revoke`, `/introspect`,
`/userinfo`, `/jwks` and the discovery documents. They send
`Access-Control-Allow-Origin: *` and answer CORS preflight requests.
This includes the separate RFC 8414 handler mounted at
`/.well-known/oauth-authorization-server/auth` for an issuer such as
`https://auth.example.com/auth`.

A SAML identity provider posts its response to `POST /sso/saml/acs`
from its own site, so that endpoint skips the check too. The flow it
ends is bound by the single sign-on cookie, which is `SameSite=None` so
that the browser sends it with the cross-site POST, and the response
must answer that flow's request. See [SAML single sign-on](saml.md).

Relying parties may also post forms to `POST /authorize` and
`POST /end-session` from their own site. An authorization request is
answered as the same GET would be; the browser leaves the `SameSite=Lax`
cookie out of such a POST, so the user signs in again through the
`LoginURL`. A cross-site logout must carry an `id_token_hint` and is
redirected to `GET /end-session` with the same parameters, which the
browser sends with the cookie.

## Other frameworks

Applications on another framework, or on gRPC, call the methods of
`authent.Tenant` directly and transport the token themselves.

See [OpenID Connect Provider](openid-provider.md) for OAuth
endpoints and the login and consent interaction APIs.

## API keys

`h.RequireAPIKey(next)` lets a request through only with a valid API key
of its tenant in `Authorization: Bearer <key>`. `next` reads it with
`authhttp.APIKeyFrom` and authorizes with `Tenant.CheckAPIKey`. See
[API keys](organizations.md#api-keys).

## SCIM

`h.SCIM()` returns the SCIM 2.0 service provider through which the
directories of organizations provision users and groups. Mount it under
a prefix of its own:

```go
mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h.SCIM()))
```

It takes the bearer token of a SCIM connection instead of a session,
answers in the SCIM error format, and skips the cross-origin check. See
[SCIM provisioning](organizations.md#scim-provisioning).
