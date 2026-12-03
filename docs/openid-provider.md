# OpenID Connect Provider

[← authent README](../README.md)

Configure `Hooks.Claims` to add application claims to access tokens, ID
tokens, and UserInfo. The hook receives the output type, tenant, subject,
client, audience and effective scopes. For client credentials,
`SubjectIsClient` identifies a client subject. Scope custom claims by the
granted scopes, including after refresh when a client can request fewer
scopes. The built-in protocol and email claims are reserved even when
absent from the output. A collision or hook error fails token issuance
or the UserInfo request.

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
`client_secret_basic`, `client_secret_post` or `private_key_jwt`, one
method per request. For the last, register the client's public JWKS
instead of a secret. Assertions use the client ID as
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
retired keys after their retention period. The server keeps retired
keys through the longest supported token lifetime and the logout-hint
window, including when a tenant shortens its token lifetimes.

## Token lifetimes

`TenantSettings.Policy` sets access-token and ID-token lifetimes
independently, and controls whether refresh tokens are available. A
refresh grant expires at its original deadline, including after rotation.
A refreshed access token is capped at that deadline. Client assertions
and authorization codes keep their independent five-minute bounds.

## Dynamic client registration

`TenantSettings.ClientRegistration` enables Dynamic Client Registration
(RFC 7591) at `/register` and in the discovery documents as
`registration_endpoint`. Its `GrantTypes` and `Scopes` limit what a
client may register; by default the authorization code and refresh
grants, and `openid`. An open policy cannot allow the client
credentials or token exchange grants, with which anyone could get
tokens to the tenant's resources without a user.

```go
settings.ClientRegistration = &authent.ClientRegistrationPolicy{
    GrantTypes: []string{authent.GrantAuthorizationCode, authent.GrantRefreshToken},
    Scopes: []string{"openid", "email"},
}
```

Unless the policy is `Open`, a client registers with an initial access
token as a Bearer token. `Clients().CreateInitialAccessToken` returns one
that registers one client and expires at the given time, at most 30
days ahead; authent keeps only its hash. authhttp limits registrations
per IP address.

A client posts its metadata as JSON: `redirect_uris`,
`post_logout_redirect_uris`, `backchannel_logout_uri`, `grant_types`, `response_types`,
`token_endpoint_auth_method`, `client_name`, `scope`, `jwks` and
`id_token_signed_response_alg`; other members are ignored. authent
generates the client ID and, for `client_secret_basic`, the default, or
`client_secret_post`, a secret that does not expire. `none` registers a
public client, and `private_key_jwt` one with the inline `jwks`;
`jwks_uri` is not supported. The response, with status 201, has the
metadata as registered. Invalid metadata gets `invalid_client_metadata`
or `invalid_redirect_uri`.

The client name is the client's own claim: show the client ID next to
it on the consent page.

## Manage saved clients

Use `Tenant.Clients().Get(ctx, id)` and `Tenant.Clients().List(ctx)` to
read saved registrations, including those created through Dynamic Client
Registration. List returns clients ordered by ID. The results include
effective grant types, scopes, and ID-token signing algorithm, plus any
public keys used for client authentication. Client secrets and their
hashes are excluded. These methods operate on saved registrations. The
application authenticates the administrator and authorizes the tenant,
client, and requested action before reading or changing registrations.

`Tenant.Clients().Update(ctx, id, patch)` edits the saved registration in
place. Nil fields leave their existing values, including credentials.
An empty URL slice or empty optional string clears that setting where
valid. An empty grant-type or scope slice restores the default. Setting
`Secret` to a pointer to an empty string or `JWKS` to a non-nil empty
slice clears that credential. Use a single patch to change authentication
methods so the resulting registration has the correct credentials. The
application's management policy governs these trusted updates. The
Dynamic Client Registration policy governs client-initiated registration.

```go
clients := t.Clients()
reg, err := clients.Get(ctx, clientID)
if err != nil {
    return err
}
return clients.Update(ctx, reg.ID, authent.OAuthClientPatch{
    RedirectURIs: append(reg.RedirectURIs, "https://portal.example.com/new-callback"),
})
```

No-op patches preserve grants and consent. Changing the display name,
logout settings or ID-token signing algorithm also preserves them, as
does adding allowed grant types, scopes, or authorization redirect
URIs. Removing any of those permissions, changing client
authentication, or requiring DPoP where it was optional invalidates all
grants and consents for that registration. Restoring an older setting
does not restore its grants or consents. `Set` always invalidates
grants and consents when it replaces a registration, even with the
same settings. `Delete` ends the registration and its grants and
consents.

An `Update` that overlaps a change to the same stored registration can
return `ErrConflict`. Read the latest settings and reapply the intended
edit if it still applies.

## Grant types

`OAuthClient.GrantTypes` lists the grants a client may use. The default
is `GrantAuthorizationCode` and `GrantRefreshToken`; a client without the
refresh grant gets no refresh tokens, and one without the authorization
code grant needs no redirect URIs and gets `unauthorized_client` from
`/authorize`. The token endpoint answers `unauthorized_client` for a
grant the client is not registered for.

### Client credentials

A confidential client with `GrantClientCredentials` gets tokens for
itself, for a machine-to-machine call.

```go
err := t.Clients().Set(ctx, authent.OAuthClient{
    ID: "billing-worker",
    Secret: workerSecret,
    GrantTypes: []string{authent.GrantClientCredentials},
    Scopes: []string{"invoices:read"},
})
```

The request names a registered resource with `resource` or `audience`,
and optionally scopes, which must be permitted for both the client and
the resource. Without `scope`, the token gets every scope they share;
`openid` is never granted. The token has no refresh token and no ID
token. Its `sub` and `client_id` are the client ID, as RFC 9068
recommends; authent never issues a user token whose `sub` equals its
`client_id`, so the two cannot be confused. The token can be introspected
and revoked like any other, and replacing or deleting the client ends it.

### Token exchange

A confidential client with `GrantTokenExchange` exchanges an access
token of a user for one to another resource, with which it acts for the
user (RFC 8693). Send `subject_token` with `subject_token_type`
`urn:ietf:params:oauth:token-type:access_token`, and `resource` or
`audience`. The client is the actor; `actor_token` is not accepted. Only
access tokens of this tenant are accepted, and only from their holder:
the client they were issued to, or a client that the subject token's
resource lists in `OAuthResource.ExchangeClients`, such as the resource
server that received it.

```go
authent.OAuthResource{
    URI: "https://files.example.com/",
    Scopes: []string{"files:read"},
    ExchangeClients: []string{"files-server"},
}
```

The new token has only scopes that the subject token, the client and the
target resource all have, so an exchange narrows. Its `sub` is the user,
its `client_id` the client, and its `act` claim names the client, with
the previous actors nested inside (RFC 8693 section 4.1); introspection
returns `act` too. The response has `issued_token_type` and no refresh
token. A chain allows four exchanges. Revoking the grant a token was
exchanged from, as when the user disconnects the client, ends the
tokens exchanged from it.

Enable token exchange only for clients you trust with these resources:
the user consented to the client of the subject token, not to the
actor.

### Device authorization

A client on a device without a browser, such as a CLI, uses the device
authorization grant (RFC 8628) with `GrantDeviceCode`; public clients
may. Set `TenantSettings.DeviceURL` to an application page on the
issuer origin, which enables the grant and the
`device_authorization_endpoint`.

The client posts `client_id` and `scope`, and optionally `resource`, to
`/device_authorization`, shows the user the `user_code` and
`verification_uri`, or a QR code of `verification_uri_complete`, and
polls `/token` with `grant_type`
`urn:ietf:params:oauth:grant-type:device_code` and the `device_code`.
Until the user approves, polls get `authorization_pending`, and a poll
sooner than the interval gets `slow_down`, which adds five seconds to
it. Then they get the tokens once, or `access_denied` or
`expired_token`. Codes expire after ten minutes. User codes are eight
letters from an alphabet without vowels, written `XXXX-XXXX`; case,
hyphens and spaces do not matter.

The device page reads `user_code` from its query, or asks for it, and
posts `{"user_code":"…"}` to `POST /device/verify` with the session
cookie, or calls `Tenant.VerifyUserCode`. It answers `{"url":"…"}`;
navigate the browser there. The approval continues through the login and
consent pages as an authorization request does. A device always asks for
consent, and `ConsentRequest.Device` is set: tell the user to approve
only a sign-in they started on a device of their own, since anyone can
start one and send its code. The browser returns to the device page with
`status=approved`, or with an error such as `status=access_denied`. A
code that is unknown, expired or used gets `invalid_user_code`; authhttp
limits user code attempts per IP address.

### DPoP

A client binds its tokens to a key by sending a DPoP proof (RFC 9449)
in the `DPoP` header of its token request, with the token endpoint URL
as `htu`. The access token then has a `cnf` claim with the key's
thumbprint and the `DPoP` token type, and a public client's refresh
token can be used only with a proof of the same key; a confidential
client's refresh token stays bound to its client authentication. Every
grant takes a proof. Proofs are accepted for a minute and only once,
which `Config.Ephemeral` or the main database records.
`OAuthClient.DPoPBoundAccessTokens` makes proofs required for a client,
and the `dpop_jkt` authorization request parameter binds a code to a
key.

`/userinfo` takes a bound token with the `DPoP` scheme and a proof that
has the token's hash, and refuses it as a Bearer token. Introspection
returns `cnf` and the `DPoP` token type. A bound token is exchanged only
with a proof of its key, which a resource server listed in
`ExchangeClients` does not hold. `Tenant.AuthenticateAccessToken` takes
no proof, so it refuses bound tokens; resource servers verify them with
`authent/resource` and `resource.Config.DPoP`.

### Access tokens in the application

An application that serves a resource in the same process verifies a
token with `Tenant.AuthenticateAccessToken`, which takes the expected
audience, and authorizes it with `Tenant.CheckAccessToken`. A user
token checks `user:<id>` with the organization policies that the
session in which the user authorized the client meets. A delegated token
checks the user; `AccessToken.Actors` names the clients acting. A
client token checks `client:<id>`, so a client gets access only where
the schema relates the `client` type. Scopes are not checked; use
`AccessToken.HasScope`. Other resource servers use `authent/resource`.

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
as RFC 6749 recommends. Access tokens are signed RFC 9068 JWTs. The
default lifetime is five minutes and can be changed with
`TenantPolicy.AccessTokenTTL`. An exchanged token expires at or before
its parent grant. Use the access token as a Bearer token at `/userinfo`. The
`email` scope releases the normalized email and its verification status.

Refresh tokens rotate within a grant. The default grant lifetime is
30 days and can be changed with `TenantPolicy.RefreshGrantTTL`. Reuse of a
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

### Back-channel logout

A relying party with `OAuthClient.BackchannelLogoutURI`, or a
`backchannel_logout_uri` in its registration, gets a logout token when
a session that signed in to it ends (OpenID Connect Back-Channel Logout
1.0): on sign-out, `EndSession`, the revocation of one, other or all
sessions, a password reset, and when the user is disabled or deleted.
Relying-party membership is tracked for the lifetime of a session,
independently of the access or refresh grant.
The token is a JWT of type `logout+jwt`, signed like the client's ID
tokens, with `iss`, `aud`, `iat`, `exp` two minutes later, `jti`, `sub`,
the session's `sid` and the back-channel logout event. authent posts it
as the `logout_token` form parameter and waits up to five seconds for
all relying parties of a sign-out; a failure, or a status other than
2xx, does not fail the sign-out, and the Observer gets an
`OpBackchannelLogout` error. Logout URIs require HTTPS and public
addresses. Delivery uses a dedicated client with no proxy or redirects.
The tokens of the client's grants stay valid. Revoke them with
`RevokeGrant` if the sign-out should end them too.

For deletion in an application-owned SQL transaction, authent records
the logout job with the deletion. Call `Tenant.DeliverPendingLogouts`
after commit or from a periodic worker. The worker claims each job before
attempting delivery. Pending jobs expire after 24 hours.

- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
- [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)
- [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)
- [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)
- [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)
- [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)

For public OAuth clients and resource audiences, see [MCP authorization](mcp.md).
