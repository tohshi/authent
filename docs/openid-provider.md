# OpenID Connect Provider

[← authent README](../README.md)

Set the tenant's `Issuer` to the externally visible URL of the OP and mount
`authhttp.New` there. Configure `Config.Secrets` with an AES-256 key shared
by the instances that serve the tenant. For a SQL store, include the
`oauth` table and its indexes from `Store.Schema()` in your migrations.

Provision an active signing key and register each confidential client from
trusted application code.

```go
t := a.Default()
key, err := t.Keys().Stage(ctx, "") // RS256 by default, or "ES256"
if err != nil {
    return err
}
if err := t.Keys().Activate(ctx, key.ID); err != nil {
    return err
}
return t.Clients().Set(ctx, authent.OAuthClient{
    ID: "portal",
    Secret: portalSecret, // an independently generated high-entropy secret
    RedirectURIs: []string{"https://portal.example.com/callback"},
    PostLogoutRedirectURIs: []string{"https://portal.example.com/"},
    Scopes: []string{"openid", "email"},
})
```

Client redirects match the registered URL exactly. Clients authenticate with
`client_secret_basic` or `private_key_jwt`. For the latter, register the
client's public JWKS instead of a secret. Assertions use the client ID as
issuer and subject, the issuer or endpoint URL as audience, and a unique
`jti` with an expiration at most five minutes ahead. Replacing a client
registration invalidates its grants and consents.

ID tokens are signed with the client's `IDTokenSigningAlg`, its
`id_token_signed_response_alg`: RS256, the OpenID Connect default, unless
the client registers ES256. Each algorithm has its own staged and active
key, so a tenant whose clients do not all register ES256 needs an active
RS256 key; without a key for a client's algorithm, its token requests
fail with a server error. Access tokens use the same key, or, when no ID
token is issued, another active key.

To rotate, stage the next key of an algorithm and allow clients to fetch
the updated JWKS, then activate it. The JWKS and discovery documents may
be cached for five minutes, so wait at least that long between the two
steps. Activation retires the active key of the same algorithm, which
remains in JWKS so relying parties can verify existing tokens. Remove
retired keys after their retention period.

## Login and consent

Set `LoginURL` and `ConsentURL` to application pages on the issuer origin.
The OP sends the browser to each page with an opaque `interaction` query
parameter.

- For password or passkey sign-in, add `?interaction=<id>` to the normal
  sign-in request and to `/continue` for MFA. Navigate to the successful
  result's `return_to` URL. For social login, pass `interaction` to
  `/social/{provider}/start`. The callback redirects the browser after
  successful sign-in. If it returns `second_factor`, finish it with
  `/continue` and navigate to that result's `return_to`.
- For consent, read the client and requested scopes with
  `GET /authorize/consent?interaction=<id>`. Submit
  `{"interaction":"…","approve":true}` or `"approve":false` to
  `POST /authorize/consent`. It answers `{"url":"…"}`; navigate the
  browser to that URL, which returns the result to the client.
  Show the actual client and scopes before approving. The decision is
  bound to the session that reached the consent page.
- With a custom transport, call `Tenant.Authorize`, then use
  `AuthorizationReturnTo`, `ResumeAuthorization`, `AuthorizationConsent`
  and `CompleteConsent` for the interactive steps.

A user lists the clients they consented to, or that hold their tokens,
with `Tenant.Grants` or `GET /grants`, and disconnects one with
`Tenant.RevokeGrant` or `POST /grants/revoke`: its refresh tokens stop
working and it must ask for consent again (see
[account self-service](account.md#connected-applications)).

The OP honors `prompt=none`, `login`, and `consent`, as well as
`max_age` and the tenant's single-factor or MFA `acr_values`. Use
`Config.Ephemeral` with a `store.PendingStore` when moving interactions
or client assertion replay checks outside the main database.

## Endpoints and token lifetime

Discover endpoints at `<issuer>/.well-known/openid-configuration`. OAuth
token, revocation, and introspection requests are form-encoded.
Authorization requests are a GET with a query or a form POST. The
authorization code requires a matching S256 PKCE verifier and is
single-use. A code presented again revokes the grant it was exchanged for,
as RFC 6749 recommends. Access tokens are signed RFC 9068 JWTs with a five-minute
lifetime. Use the access token as a Bearer token at `/userinfo`. The
`email` scope releases the normalized email and its verification status.

Refresh tokens rotate within a grant with a 30-day lifetime. Reuse of a
previously issued refresh token revokes the grant. `/revoke` invalidates a
grant and `/introspect` reports whether an access token is active. A
resource verifying JWTs locally can accept a revoked JWT until it expires.

Use the discovery document's `end_session_endpoint` to end the OP browser
session. A post-logout redirect requires a signed ID token hint and an
exactly registered post-logout URI. The hint must be for the signed-in
user. The `sid` claim of ID tokens is the session's `Session.ID`, a random
value that stays the same through token rotation and step-up; a hint
issued in an earlier session of the same user still ends the current one.
A relying party may also post the logout form from its own site; it then
needs an ID token hint, and continues as a GET, which carries the session
cookie. Without a post-logout redirect, the browser gets a minimal
"signed out" page. The application can also submit a same-origin POST,
without a hint, to end its browser session; it gets 204.

- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)

For public OAuth clients and resource audiences, see [MCP authorization](mcp.md).
