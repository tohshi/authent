# Social login

[← authent README](../README.md)

Users can sign in with an account at a social login provider: any OpenID
Provider, such as Google or a customer's identity provider, or GitHub.
authent links the account to a user of the tenant and signs that user in
with a session, like a password does.

## Providers

Providers are part of the settings of a tenant. For the default tenant,
they are in `Config.Tenant`:

```go
a, err := authent.New(authent.Config{
	Store:   st,
	Secrets: secrets, // to store the client secrets of other tenants
	Tenant: &authent.TenantSettings{
		Domain:  "example.com",
		Origins: []string{"https://example.com"},
		Providers: []authent.Provider{
			authent.Google(googleID, googleSecret, "https://example.com/auth/social/google/callback"),
			authent.GitHub(githubID, githubSecret, "https://example.com/auth/social/github/callback"),
			{
				ID:           "okta",
				Kind:         authent.ProviderOIDC,
				Issuer:       "https://acme.okta.com",
				ClientID:     oktaID,
				ClientSecret: oktaSecret,
				RedirectURL:  "https://example.com/auth/social/okta/callback",
			},
		},
	},
})
```

Other tenants list theirs in `TenantSettings.Providers` with
`CreateTenant` and `UpdateSettings`.

- `ID` names the provider in `StartSocial` and in the paths of `authhttp`.
- An OpenID Provider (`ProviderOIDC`) is found by OpenID Connect Discovery
  from its `Issuer`, which must be https. authent asks for the `openid` and
  `email` scopes, uses the authorization code flow with PKCE (S256) and a
  nonce, and verifies the ID token. The result of discovery is reused for
  an hour. If the ID token has no `email`, authent reads it from the
  UserInfo endpoint.
- GitHub (`ProviderGitHub`) has no ID token. authent asks for the
  `user:email` scope and reads the account's ID from `/user` and its
  primary address from `/user/emails`. A GitHub App needs read access to
  the email addresses of users.
- `RedirectURL` is the callback URL registered at the provider.
- `ClientSecret` may be empty for an OpenID Provider that registers authent
  as a public client. Stored settings keep it encrypted with
  `Config.Secrets`, bound to the tenant and to the provider's ID, kind,
  issuer and client ID, so that a secret moved to another provider in the
  database fails to open instead of being sent there. Storing a provider
  with a secret without `Config.Secrets` fails.
- `Config.HTTPClient` sends the requests to providers; by default they time
  out after 10 seconds.

An account is identified by the issuer of its provider and the subject
the provider gives it (`GitHubIssuer` and the numeric ID for GitHub),
never by its email address. Changing a provider's `Issuer` leaves the
accounts of the old issuer linked to nothing that signs in.

## Signing in

```go
r, err := t.StartSocial(ctx, "google", authent.SocialStart{ReturnTo: "/home"})
// Bind r.Pending to the browser, such as in an HttpOnly cookie, and
// redirect it to r.URL. The provider sends it back to RedirectURL:
res, err := t.CompleteSocial(ctx, authent.SocialCallback{
	Provider: "google",
	Pending:  pendingFromCookie,
	State:    q.Get("state"), Code: q.Get("code"), Error: q.Get("error"),
})
```

The state, nonce and PKCE verifier are kept in the ephemeral store for 10
minutes, under `Redirect.Pending`, and are used once, even by a failed
callback. `Pending` must come from the browser that started the flow:
otherwise an attacker could have a victim's browser complete the
attacker's sign-in. `authhttp` keeps it in a cookie.

`ReturnTo` must be a path, or a URL on one of the tenant's `Origins`;
anything else fails with `invalid_return_to`, so the flow cannot send users
to another site. It comes back in `Result.ReturnTo`.

`CompleteSocial` finds the user linked to the account. If there is none,
it looks at the account's email address, after the same normalization as
for passwords. The provider *vouches* for the address if it has
`TrustEmail` and says the address is verified.

| The address | Vouched for | Not vouched for, with a `Mailer` | Not vouched for, without a `Mailer` |
|---|---|---|---|
| has no user | A new user with a verified address | `link_required` | A new user with an unverified address |
| is a user's, verified | The account is linked to them | `link_required` | `account_exists` |
| is a user's, not verified | `account_exists` | `link_required` | `account_exists` |

- After `account_exists` or `link_required`, the user signs in another
  way and links the account (see below).
- With a `Mailer`, only a mail proves an address that no provider vouches
  for. authent does not create a user for such an address and mail it a
  verification link: whoever owns the address could click it and attach
  their address to an account that someone else's provider account signs
  in to. `link_required` is the answer whether or not the address has a
  user, so it does not reveal accounts, as `SignUp` does not.
- With a `Mailer`, a user whose address is not verified cannot sign in
  with a provider either: it fails with `email_not_verified`, as for a
  password.
- A user with a TOTP key or a passkey gets `second_factor`, as after a
  password. Complete the second factor with `Continue` and use its
  `ReturnTo` to resume the original request. A session completed with
  TOTP has the AMR `["fed", "otp"]`.
- A provider that sends no valid address fails with `invalid_email` for an
  account that is not linked yet.

Sessions from a provider have the AMR value `fed`, which RFC 8176 does not
define; the Microsoft identity platform uses it for federated sign-in.

### Trusting the email

`TrustEmail` says that the provider asserts an address only after
verifying that the account controls it, for every domain. `Google` and
`GitHub` set it; a provider built as a struct does not. Set it for an
identity provider only if it verifies addresses: a provider that asserts
an address it does not control can take over the account of its owner.

When a trusted provider vouches for the verified address of a user who has
a second factor, the account is linked only after the second factor
passes in `Continue`. A sign-in that stops at the second factor links
nothing.

A user whose address is not verified is never linked automatically, even
by a trusted provider. Whoever signed up with the address first, perhaps
not its owner, could otherwise keep a password to the account its owner
then signs in to.

A verification mail or a password reset proves control of the address.
When one of them verifies an address that was not verified yet, it
removes the accounts linked to the user: whoever registered the address,
perhaps while there was no `Mailer`, may have linked an account of their
own.

## Linking an account

A signed-in user links an account by starting the flow with their
session:

```go
r, err := t.StartSocial(ctx, "github", authent.SocialStart{SessionToken: token, ReturnTo: "/settings"})
...
res, err := t.CompleteSocial(ctx, authent.SocialCallback{..., SessionToken: token})
// res.Next == authent.StepLinked
```

- The session must have authenticated within the last 10 minutes, with a
  second factor if the user has one, as for enrolling a passkey; otherwise
  it fails with `reauthentication_required`. Call `StepUp` first.
- The callback must carry a session of the same user.
- An account linked to another user fails with `account_linked`; linking
  an account the user has already linked succeeds.
- The address of the account does not matter, and is not stored.

`t.Users().Links(ctx, id)` lists a user's accounts, and
`t.Users().Unlink(ctx, id, issuer, subject)` removes one. `Unlink` does not
check that the user can still sign in another way.

## Provider tokens

Stored tokens belong to a provider ID and a linked account, even when
multiple providers share an issuer. Existing tokens are upgraded when
read by the provider that stored them. Unlinking removes all tokens
for the link, including when ownership verification removes it.
A refresh rejection with `invalid_grant` removes only the stored
snapshot used for that refresh.

With `Provider.StoreTokens`, authent keeps the access and refresh tokens
that the provider issues when a user signs in or links an account, so
that the application, or an agent acting for the user, can call the
provider's API. Request the API's scopes with `Provider.Scopes`.

```go
tok, err := t.Users().ProviderToken(ctx, userID, "github")
if err != nil {
    return err // provider_token_not_found: sign in with the provider again
}
req.Header.Set("Authorization", tok.TokenType+" "+tok.AccessToken)
```

`ProviderToken` returns the token of the account linked to the user,
refreshed first if it expires within a minute and the provider issued a
refresh token. `RefreshProviderToken` refreshes it now, as when the
provider rejected it early. After a confirmed invalid grant,
`ProviderToken` fails with `provider_token_not_found` until the user signs
in with the provider again. Other refresh failures preserve stored
credentials. Refreshed ID tokens must describe the same account.

Tokens need `Config.Secrets` and are sealed for the tenant, the user, the
provider and the linked account. A sign-in that waits for a second factor stores them
once it succeeds. Unlinking the account or deleting the user deletes
them; a sign-in through an organization's provider stores none. Treat
the token as the user's credential at the provider: do not log it or
show it to others.

## HTTP

`authhttp` serves the flow at `/social/{provider}/start` and
`/social/{provider}/callback`; see [HTTP](http.md#social-login).

## Errors

| Code | Kind | |
|---|---|---|
| `provider_not_found` | `ErrNotFound` | The tenant has no provider with the ID |
| `invalid_return_to` | `ErrInvalidInput` | `ReturnTo` is neither a path nor on an origin of the tenant |
| `invalid_pending` | `ErrUnauthenticated` | The flow is unknown, expired, used, of another provider or tenant, or the state differs |
| `provider_denied` | `ErrUnauthenticated` | The provider sent an error, such as a user who did not consent |
| `invalid_credentials` | `ErrUnauthenticated` | The provider rejected the code (`invalid_grant`, or `bad_verification_code` from GitHub), the ID token failed verification, or the user is disabled |
| `account_exists` | `ErrConflict` | The account cannot be linked to the user with its address automatically |
| `link_required` | `ErrForbidden` | With a `Mailer`, the provider does not vouch for the address of an account that is not linked |
| `account_linked` | `ErrConflict` | The account is linked to another user |
| `invalid_email` | `ErrInvalidInput` | The provider sent no valid address for a new account |
| `email_not_verified` | `ErrUnauthenticated` | With a `Mailer`, the user has not verified their address |

A provider that cannot be reached, whose discovery fails, or that rejects
the client, such as with `invalid_client`, is a server error, not a
rejection, so that a broken configuration shows in logs instead of as
failed sign-ins.

## Storage

`sqlstore` keeps links in the `links` table; add it to your migrations
from `Schema()`. Provider tokens are kept, sealed, in the `oauth` table.
