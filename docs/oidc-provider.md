# OIDC Provider core

[← authent README](../README.md)

`oidcprovider` supplies the protocol decisions needed for a small OpenID Connect
authorization-code service. It is intended for a first-party application with
statically registered confidential clients. The application owns user login,
registration, consent, HTTP routing, client configuration and durable stores.

```go
signer, _ := jwt.NewSigner(jwt.RS256, privateKey, jwt.WithKeyID("key-1"))
provider, _ := oidcprovider.New(oidcprovider.Config{
    Issuer: "https://identity.example/realms/example",
    Signer: signer,
    Store: oidcprovider.NewMemoryStore(), // development only
    Clients: []oidcprovider.Client{{
        ID: "web", Secret: "secret", RedirectURI: "https://web.example/callback",
        Audience: "api",
    }},
})

request, err := provider.ValidateAuthorizationRequest(r.URL.Query())
// Keep request on the server, authenticate the user, then:
redirect, err := provider.Authorize(ctx, request, subjectID, authTime)
// At the token endpoint, authenticate the client with client_secret_basic:
tokens, err := provider.Exchange(ctx, clientID, secret, code, redirectURI, codeVerifier)
// At the introspection endpoint, authenticate the resource server:
access, active, err := provider.Introspect(ctx, resourceClientID, secret, rawToken)
```

Authorization requests require an exact registered redirect URI, `code` flow,
`openid` scope, a nonce, and S256 PKCE. Codes are valid for five minutes and
must be consumed atomically. The store receives only SHA-256 hashes of codes
and access tokens. ID tokens are signed with an asymmetric key and expire after
five minutes. Access tokens are opaque and expire after five minutes. `JWKS`
returns the public verification key. The issuer and published endpoints must
use HTTPS; local loopback redirect URIs may use HTTP for development.

`MemoryStore` is only for a single process and loses all codes and tokens on
restart. A deployment that runs multiple instances needs a shared store whose
`ConsumeCode` is atomic. The caller also needs rate limits, durable signing
keys and rotation, consent and account recovery, audit, logout and revocation,
operational monitoring, and protocol conformance review. This package does
not implement a complete general-purpose OAuth or OpenID Provider.
