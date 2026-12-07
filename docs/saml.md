# SAML single sign-on

[← authent README](../README.md)

- [Sign in through an organization’s SAML IdP](#authent-as-a-service-provider)
- [Sign in to a downstream SAML application](#authent-as-an-identity-provider)

## authent as a service provider

Many enterprise customers can only offer a SAML 2.0 identity provider,
such as AD FS, Okta, Microsoft Entra ID or Google Workspace. authent acts
as the SAML service provider for an [organization](organizations.md): the
organization's identity provider signs its users in, as an organization's
OpenID Provider does, with the same domain routing, just-in-time
provisioning and policy.

The implementation uses only the Go standard library, including the XML
signature verification, and accepts a deliberately narrow profile.

## Setup

Each organization has its own identity provider. Import its metadata,
choose the entity ID and assertion consumer service (ACS) URL of
authent, and store them in the organization's settings:

```go
p, err := authent.ParseSAMLMetadata(metadataXML) // EntityID, SSOURL, Certificates
if err != nil {
	return err
}
p.SPEntityID = "https://app.example.com/saml/" + org.ID
p.ACSURL = "https://app.example.com/auth/sso/saml/acs"
err = orgs.UpdateSettings(ctx, org.ID, authent.OrganizationSettings{
	SAML:            p,
	JoinRole:        "member",
	RequireProvider: true,
})
```

- `SPEntityID` is the audience that assertions must name. It must end
  with the organization ID. The ACS URL is shared, so an organization that
  could copy another's entity ID, which its metadata shows, would have
  that organization's identity provider sign its users in to the copy.
- `ACSURL` is where the identity provider posts responses: with
  `authhttp`, `/sso/saml/acs` under the handler's prefix. Both URLs are
  compared exactly, so they must be what the identity provider has.
- An organization has either an OpenID `Provider` or `SAML`, not both.

Give the identity provider administrator the service provider metadata,
or the values in it:

```go
md, err := orgs.SAMLMetadata(ctx, org.ID)
```

`authhttp` serves the same at `GET /sso/saml/metadata?organization=<id>`.
Configure the identity provider to

- sign the assertion, the response, or both, with RSA or ECDSA and SHA-256
  or longer (SHA-1 is refused);
- send the user's address in an `email`, `mail`,
  `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, or
  `urn:oid:0.9.2342.19200300.100.1.3` attribute. With the defaults, a
  NameID in the `emailAddress` format is a fallback. Setting
  `SAMLProvider.EmailAttribute` requires that specific attribute;
- send a persistent NameID if it can. The NameID identifies the account,
  so it should not change; a transient NameID is refused.

## Signing in

Sign-in starts at authent, as for an OpenID Provider:

```go
r, err := t.StartSSO(ctx, authent.SSOStart{Email: email, ReturnTo: "/"})
// Bind r.Pending to the browser and send it to r.URL.
res, err := t.CompleteSSO(ctx, authent.SocialCallback{
	Pending:      pending,      // from the browser's cookie
	SAMLResponse: samlResponse, // the posted form value
})
```

`StartSSO` sends an authentication request by the HTTP-Redirect binding.
The identity provider posts its response to the ACS URL, and
`CompleteSSO` verifies it against the request of the browser's flow, so a
response cannot be used in another browser or for another request.
Responses that no request asked for, which identity providers send for
sign-ins started from their dashboard, are rejected: link the dashboard
tile to `/sso/start?organization=<id>`. The browser shows a confirmation
page and starts the flow only when the user submits it. This starts an
[organization-scoped sign-in](organizations.md#organization-scoped-sign-in)
for members. Use the invitation token flow for invited users.

The result is that of [social login](social-login.md) through an
organization's provider:

- the account is identified by the NameID, linked to the user under the
  issuer `saml:<organization ID>:<entity ID>`, so that the links of one
  organization's identity provider never sign in users through another
  organization's;
- the address counts as verified only if its domain is a verified domain
  of the organization; other addresses are treated as unverified, and an
  address of an existing user whose address is not verified fails with
  `account_exists`;
- `Session.SSO` lists the organization, which `RequireProvider` asks for,
  and `JoinRole` adds the user to the organization.

Errors: `provider_denied` for a response with a status other than
success, `invalid_pending` for a response to another request or a flow
that is not the browser's, and `invalid_credentials` for a response that
fails verification.

## What is verified

- **Parsing.** Decoded responses up to 512 KiB, including base64 wrapped
  at 76 columns with CRLF, nested at most 32 deep, with at
  most 10,000 elements and 256 namespace declarations. Document type
  declarations, and so every entity but the predefined ones, are
  rejected, as are processing instructions, undeclared prefixes, and
  duplicate `ID` attributes.
- **Signatures.** A signature must be a child of the element it signs,
  with one reference to that element's `ID`, exactly the
  enveloped-signature and exclusive canonicalization transforms, and no
  `Object`. Canonicalization is exclusive XML canonicalization without
  comments; its output is bounded to 2 MiB, since a namespace
  declaration repeats on every element that uses it. `KeyInfo` is
  ignored: only the configured certificates verify. Every signature
  present must verify, and the response or its assertion must be
  signed.
- **Structure.** Exactly one assertion, which must be the child of the
  response, and nothing encrypted. Assertions anywhere else, such as in
  extensions or advice, are rejected, which defeats signature wrapping.
- **Text.** Comments are not part of a value, so a comment in a NameID
  cannot truncate it: the value is read whole, as it was signed.
- **Exchange.** The response's `InResponseTo` must match the request.
  `Destination` and `Issuer` must match when present. A signed response
  must include `Destination`. The assertion requires its issuer and a bearer
  subject confirmation for the request, the ACS URL and an unexpired time,
  `NotBefore` and `NotOnOrAfter`, an audience restriction that names
  `SPEntityID`, and the session's `SessionNotOnOrAfter`. Times allow
  three minutes of clock skew. Unknown conditions are rejected.
- **Replay.** A request is answered once, and each assertion ID is
  recorded in the `PendingStore` until it expires.

The tests include responses signed by an independent implementation
(signxml with libxml2's canonicalization), signature wrapping and comment
injection attacks, and fuzz targets for verification and
canonicalization.

## Certificate rotation

`Certificates` may hold up to 10 certificates, and a signature by any of
them is accepted. When the identity provider announces a new
certificate, add it, let the identity provider switch, then remove the
old one. authent uses the certificates as keys: their validity dates and
chains are not checked, since identity providers commonly sign with
self-signed and expired certificates.

## Not supported

IdP-initiated sign-in, signed authentication requests, encrypted
assertions, the HTTP-Artifact binding, and single logout. A literal tab
or line break in a signed
attribute value fails verification; serializers write character
references, which verify.

## HTTP

`authhttp` serves

- `GET` and `POST /sso/start`, which redirect to the identity provider
  for an organization with SAML as for one with an OpenID Provider;
- `POST /sso/saml/acs`, the ACS, which takes the form
  `SAMLResponse` (a `RelayState` is ignored), ends the flow of the
  browser's cookie, and responds as `GET /sso/callback` does;
- `GET /sso/saml/metadata?organization=<id>`, the service provider
  metadata.

The identity provider posts to the ACS from its own site, so the ACS
skips the cross-origin check, and the cookie that binds a single sign-on
to the browser is `SameSite=None`, since browsers leave `Lax` cookies out
of a cross-site POST. The cookie's value, which only that browser has,
binds the flow. The response must still answer the request of that
flow.

## authent as an identity provider

A downstream service provider (SP) can sign in a user who already has an
authent session. The SP sends an unsigned SAML 2.0 authentication request
by HTTP-Redirect. The browser confirms the registered application, then
authent signs a bearer assertion and posts the response to the
application's registered assertion consumer service (ACS).

### Register the application

Set `TenantSettings.SAMLServiceProviders` on `Config.Tenant` for the
default tenant, or use `Auth.CreateTenant` or `Tenant.UpdateSettings` for
other tenants. Register the SP's exact entity ID and ACS URL.

```go
settings.SAMLServiceProviders = []authent.SAMLServiceProvider{{
    EntityID:     "urn:example:payroll",
    ACSURL:       "https://payroll.example.com/saml/acs",
    NameIDFormat: authent.SAMLNameIDPersistent,
    Attributes: map[string]authent.SAMLAttributeSource{
        "email": authent.SAMLAttributeEmail,
    },
}}
```

The default, `SAMLNameIDPersistent`, derives a stable identifier from the
IdP entity ID, SP entity ID and Authent user ID. `SAMLNameIDUnspecified`
uses the same value with the unspecified SAML format.
`SAMLNameIDEmail` requires a verified email address. An email change can
change that NameID. Attribute mappings release only the fields listed
in the registration. `SAMLAttributeSubject` is the Authent user ID.
`SAMLAttributeEmail` is omitted until the address is verified.

### Configure metadata and signing

Configure the IdP by tenant ID in `Config.SAMLIdentityProviders`.
Provide a stable, unique entity ID, the public SSO endpoint, and an RSA
signer with its DER-encoded X.509 certificate. The active key must
match the certificate, and the certificate must be valid at issuance.
Configure all replicas of a tenant with the same keys, and share a
`store.PendingStore` for request replay protection.

```go
config.SAMLIdentityProviders = map[string]authent.SAMLIdentityProvider{
    authent.DefaultTenantID: {
        EntityID:    "https://login.example.com/auth/saml/idp/metadata",
        SSOURL:      "https://login.example.com/auth/saml/idp/sso",
        Signer:      signingKey,
        Certificate: signingCertificateDER,
    },
}
```

Use a different entity ID and SSO URL for each tenant. Include the
handler's mount prefix and any tenant path segment in the endpoint URL.
Give the SP administrator the metadata at `GET /saml/idp/metadata`
relative to the handler mount. It advertises the Redirect endpoint and
the signing certificates. Configure the SP to send unsigned requests
and accept HTTP-POST responses with RSA-SHA256 signed assertions.

To rotate a signing key:

1. Publish the new certificate in `AdditionalCertificates` on every
   replica while the old key continues to sign.
2. Wait for each SP to import the new certificate. The metadata's cache
   lifetime is five minutes. SPs that import certificates manually need
   an explicit update.
3. Switch `Signer` and `Certificate` to the new key pair and keep the old
   certificate in `AdditionalCertificates` during rollout.
4. Remove the old certificate after all replicas have switched and
   outstanding assertions from the old key have expired.

### Request and response

With `authhttp`, `GET /saml/idp/sso` validates the incoming request and
shows the registered SP. The same-origin confirmation POST proves that
the browser saw that request and uses its current tenant session. Users
without a session need to sign in to the application hosting authent
before retrying from the SP. Custom transports can validate the request
with `Tenant.SAMLSignInServiceProvider`, then call
`Tenant.CompleteSAMLSignIn` after confirming the application and
binding the request to the browser. Post the returned `SAMLResponse`
and any `RelayState` to the returned `ACSURL`.

The request must be less than five minutes old, with up to one minute
of future clock skew. The SP's ACS URL and the IdP destination must
match their configured values when supplied. The single registered ACS
is also index zero. The IdP answers a request ID once within its acceptance window for
the tenant and SP.
The response and signed bearer confirmation name the request ID. The
assertion also names the SP audience and ACS recipient, lasts up to two
minutes, and expires no later than the authent session's absolute
expiration. The SP must verify the signature, correlate the response to
its own browser flow, and prevent assertion replay at its ACS.
[OASIS Web Browser SSO Profile](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=15)

This profile supports existing sessions and reports authentication context
as unspecified. Forced or passive authentication, requested authentication
contexts, signed or HTTP-POST authentication requests, unsolicited sign-in,
encrypted assertions, and single logout are outside the supported profile.
