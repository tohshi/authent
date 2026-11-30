# MCP authorization

[← authent README](../README.md)

The authorization profile targets MCP **2026-07-28**. Use a tenant as the
authorization server and `authent/resource` to protect the MCP server's
HTTP handler.

## Authorization server

Set the tenant issuer, login page, consent page, signing key, and
`Config.Secrets` as described in the [OpenID Provider guide](openid-provider.md).
Each resource has a canonical URL and a list of permitted scopes.

```go
settings := authent.TenantSettings{
    Domain: "auth.example.com",
    Issuer: "https://auth.example.com/t/acme",
    LoginURL: "/login",
    ConsentURL: "/consent",
    ClientMetadataDocuments: true,
    OAuthResources: []authent.OAuthResource{{
        URI: "https://mcp.example.com/files",
        Scopes: []string{"files:read", "files:write"},
    }},
}
```

For a root issuer, `authhttp.New` serves RFC 8414 metadata directly.
For a path issuer such as the example above, mount the extra metadata
handler at the origin, ahead of the issuer path.

```go
h := authhttp.New(a, authhttp.Options{})
mux.Handle("/t/acme/", http.StripPrefix("/t/acme", h))
mux.Handle("/.well-known/oauth-authorization-server/t/acme",
    h.AuthorizationServerMetadata())
```

Public clients use authorization code and S256 PKCE. Register a known
client with `Tenant.Clients().Set` and `OAuthClient.Public = true`,
enable Client ID Metadata Documents per tenant, or let clients register
themselves with [Dynamic Client Registration](openid-provider.md#dynamic-client-registration). Metadata documents must
name their full HTTPS URL as `client_id`, and contain a `client_name`
and `redirect_uris`. authent accepts public metadata clients with the
`none` authentication method. Show the URL as well as the asserted client
name on the consent page. Every authorization by a metadata client
requires consent. A metadata client can request refresh tokens by listing
`refresh_token` in `grant_types`, and ES256 ID tokens with
`id_token_signed_response_alg`. All refresh tokens rotate on use. Grants
and consents of a metadata client end when what it is allowed changes:
its redirect URIs, scopes, refresh grant or ID token algorithm. Changing
its name or the formatting of the document ends nothing.

The built-in fetcher resolves public addresses and connects to the
validated address directly. Fetches refuse redirects and have five-second
and 32 KiB limits. Valid responses are cached according to HTTP freshness
headers, up to an hour, and failures for 30 seconds. Concurrent requests
for one document share a fetch. At most 32 fetches run at once, and a
fetch waits up to two seconds for one of them; a tenant has at most 8,
and a registrable domain at most 2. A fetch beyond these limits fails
with `CodeRateLimited`. A custom RoundTripper set through
`Config.ClientMetadataHTTPClient` is responsible for enforcing
public-address egress itself.

Send the registered resource URI in both the authorization and token
requests. The authorization fixes the audience of the grant. A token or
refresh request cannot switch it. A grant targets one resource. Scopes
must be permitted for that resource and, for registered clients, for that
client. A resource grant without `openid` is plain OAuth.

An MCP server that calls another resource for the user can exchange
the token it received for one to that resource, if the resource it
serves lists it in `ExchangeClients`; agents that run without a user use
the client credentials grant. See
[grant types](openid-provider.md#grant-types).

## Protected resource

```go
v, err := resource.New(resource.Config{
    Resource: "https://mcp.example.com/files",
    Issuer: "https://auth.example.com/t/acme",
    JWKSURL: "https://auth.example.com/t/acme/jwks",
    ScopesSupported: []string{"files:read"},
})
if err != nil {
    return err
}
mux.Handle("/.well-known/oauth-protected-resource/files", v.MetadataHandler())
mux.Handle("/files", v.RequireAccessToken(mcpHandler, "files:read"))
```

`resource.TokenFrom` retrieves the verified claims. The middleware checks
the issuer, resource audience, and required scopes, and returns an RFC
9728 `resource_metadata` challenge for missing credentials, invalid tokens
or insufficient scopes.

Use `resource.Config.Introspection` to verify tokens online. To use
authent's introspection endpoint, register a confidential client in the
tenant and add its ID to the target resource's `IntrospectionClients`.
For an external OAuth server, configure its issuer and its trusted JWKS or
introspection endpoint.

If the authorization server issues DPoP-bound tokens, as authent does
for clients that send a [DPoP proof](openid-provider.md#dpop), set
`Config.DPoP` with a shared `store.PendingStore` for proof replay
detection. Mount the
middleware before stripping path prefixes so it can check the public URI.
Bearer requests cannot use tokens bound to a DPoP key.

- [MCP 2026-07-28 authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)
- [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
- [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)
