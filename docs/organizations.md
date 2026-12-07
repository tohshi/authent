# Organizations

[← authent README](../README.md)

A [tenant](tenants.md) separates whole customers. Organizations group
users within one tenant, as a B2B application needs: a user signs in once
and can belong to several organizations, with a role in each.

Organizations are built on [ReBAC](rebac.md). A member is a user related
to the organization object by one of its roles, so `Tenant.Check` and
`authhttp.Handler.RequirePermission` authorize members with no other code.

## Setup

Define the `organization` type with a relation for each role, and list
the roles in `Config.Organizations`, from the most to the least
privileged. Each role must be a direct relation to concrete `user` objects.

```go
schema, err := rebac.ParseSchema(`
type user
type organization {
	relation owner: [user]
	relation admin: [user]
	relation member: [user]
	relation manage: owner or admin
	relation view: manage or member
}
type project {
	relation org: [organization]
	relation viewer: [user] or view from org
}`, nil)
if err != nil {
	return err
}
a, err := authent.New(authent.Config{
	Store: st, Password: &authent.PasswordPolicy{Breaches: authent.PwnedPasswords(nil)}, Mailer: mailer,
	ReBAC:         schema,
	Organizations: &authent.OrganizationPolicy{Roles: []string{"owner", "admin", "member"}},
})
```

Permissions such as `manage` above are ordinary relations of the schema.
Write a tuple such as `project:apollo#org@organization:<id>` to share a
project with every member.

## Managing organizations

`Tenant.Organizations()` is for trusted application code: it does not
check who asks. Check the signed-in user first, for example with
`t.Check(ctx, s, "manage", rebac.Obj(authent.OrganizationType, id))`.

```go
orgs := t.Organizations()
org, err := orgs.Create(ctx, "Acme")
rev, err := orgs.SetMember(ctx, org.ID, userID, "owner")
members, err := orgs.Members(ctx, org.ID)       // []Membership, by user ID
mine, err := orgs.Memberships(ctx, userID)      // the user's organizations
rev, err = orgs.RemoveMember(ctx, org.ID, userID)
```

- `Create` gives the organization a new UUIDv7 ID. Names are 1 to 200
  bytes and need not be unique. `Get`, `List` (paged by ID), `Rename` and
  `Delete` complete the set.
- `SetMember` gives a user one role and removes the others in one write.
  A user with tuples for several roles, such as tuples the application
  wrote directly, counts as having the most privileged one.
- `RemoveMember` deletes every tuple that relates the user directly to
  the organization, whatever its relation, and the organization's pending
  invitations for the user's address. The user, their sessions and
  their other organizations stay; checks that go through the
  organization deny access from the returned revision on. authent does
  not stop the removal of the last owner: check that first if your
  application needs one.
- Pass the returned revisions to `rebac.AtLeast` for checks that must see
  the change.

`Organizations.Delete` removes the organization, its pending invitations
and every live tuple that refers to it, as object or subject, in one
transaction. `Users.Delete` already removes every tuple of the user,
including their memberships.

## Invitations

Invitations need `Config.Mailer`. `Invite` stores the invitation and
mails a `MailInvitation` whose `Token` accepts it. The mail carries the
organization ID and role, for the application's message.

```go
inv, err := orgs.Invite(ctx, org.ID, authent.Invite{
	Email: "bob@example.com", Role: "member", InvitedBy: s.Subject,
})
list, err := orgs.Invitations(ctx, org.ID)
inv, err = orgs.ResendInvitation(ctx, org.ID, inv.ID) // new token; the old one stops working
err = orgs.RevokeInvitation(ctx, org.ID, inv.ID)
```

- An organization has one invitation per address. Inviting the address
  again fails with `invitation_exists` until it expires; resend it
  instead. Inviting a member fails with `already_member`.
- Invitations expire after `OrganizationPolicy.InvitationTTL`, 7 days by
  default and at most 30. Expired ones stay listed until they are
  revoked or replaced.
- If the Mailer fails, `Invite` keeps no invitation and returns the error.

The invitee accepts with the token:

```go
m, err := t.AcceptInvitation(ctx, authent.InvitationAcceptance{
	Token:        token,
	SessionToken: sessionToken, // optional
})
```

With a session, the session's user must have the invited address;
otherwise it fails with `invitation_mismatch`. Without one, the
invitation is for the user with the invited address. An address without
a user fails with `user_not_found` and the invitation stays, so the
invitee can sign up and accept it afterwards.

The token was mailed to the invited address, so accepting verifies the
user's email, as `VerifyEmail` does: if it was not verified, the user's
other verification tokens and linked accounts are removed, since whoever
registered the address before may have made them. This also ends the
pending sign-ups of the address, whose password takes effect only
through their own verification mail: a user who signed up should verify
the address first, or reset the password after accepting.

Accepting makes the user a member with the invitation's role, or keeps
the role of a user who is a member already, and ends the invitation, in
one transaction with the tenant's other relationship writes. Tokens that are unknown, expired, revoked, used,
or of a disabled user fail with `invalid_flow_token`.

`authhttp` serves acceptance at `POST /invitations/accept` with
`{"token"}`, with or without a session, and answers
`{"organization", "user", "role"}`.

## Domains

An organization proves that it controls an email domain with a DNS TXT
record. Verified domains route single sign-on and just-in-time
provisioning, and make the organization's provider trusted for the
addresses in them.

```go
d, err := orgs.AddDomain(ctx, org.ID, "acme.com")
// Publish: TXT d.RecordName = d.RecordValue
//   _authent-challenge.acme.com  "authent-domain-verification=<token>"
d, err = orgs.VerifyDomain(ctx, org.ID, "acme.com")
list, err := orgs.Domains(ctx, org.ID)
err = orgs.RemoveDomain(ctx, org.ID, "acme.com")
```

- `VerifyDomain` looks the record up with `Config.Resolver`, by default
  `net.DefaultResolver`, and fails with `domain_verification_failed`
  when no value matches. A failed lookup other than a missing record is
  returned as an error without a code. The record can be removed once the
  domain is verified.
- Several organizations in the same tenant can verify a domain. Each
  organization publishes its own TXT value and verifies its own claim.
  An unverified claim has no effect on routing.
- Domains are stored in lowercase A-labels and need at least two labels.

## Enterprise sign-in

An organization can have its own OpenID Provider, such as its Okta or
Microsoft Entra ID tenant, or a SAML identity provider (see
[SAML single sign-on](saml.md)). Configure it in the organization's
settings:

```go
err := orgs.UpdateSettings(ctx, org.ID, authent.OrganizationSettings{
	Provider: &authent.Provider{
		Kind: authent.ProviderOIDC, Issuer: "https://acme.okta.com",
		ClientID: id, ClientSecret: secret,
		RedirectURL: "https://app.example.com/auth/sso/callback",
	},
	JoinRole:        "member",
	RequireProvider: true,
})
```

The client secret is stored encrypted with `Config.Secrets`.
`Tenant.StartSSO` selects the identity provider. `Tenant.CompleteSSO`
finishes the flow at the callback, as for [social login](social-login.md).
To route from an address alone, use `SSOStart.Email`. This selects the
organization only when exactly one organization verified the domain.

```go
r, err := t.StartSSO(ctx, authent.SSOStart{Email: email, ReturnTo: "/"})
if authent.CodeOf(err) == authent.CodeSSONotConfigured {
	// No SSO provider is configured for this route.
}
if authent.CodeOf(err) == authent.CodeSSOOrganizationRequired {
	// Ask the user to choose an organization or use an invitation.
}
```

For explicit SSO, the provider vouches for addresses in its organization's
verified domains, including shared domains. Email-only SSO vouches for
addresses in domains verified exclusively by the routed organization.
An existing identity link can identify the user even when the provider
omits the address. Creating a link by email for an existing account
requires both a vouched-for address and an already verified account
address. Configure providers you trust to assert addresses in their
verified domains.

Sessions record which organization's provider signed the user in, in
`Session.SSO`.

`authhttp` serves `GET /sso/start?email=…` (or `organization=`), which
asks the user to confirm before redirecting to the provider. It also
serves JSON `POST /sso/start` with `{"email"}` or
`{"organization"}`, or `{"invitation_token"}`, which answers `{"url"}`,
and `GET` and
`POST /sso/callback`, and `POST /sso/saml/acs` for SAML. They bind the
flow to the browser with the cookie of social login, which is
`SameSite=None` for single sign-on, so that a SAML identity provider's
cross-site POST carries it.

## Organization-scoped sign-in

Pass the organization ID selected by the application or the token
from a `MailInvitation` to sign in for a specific organization.

```go
result, err := t.SignInPassword(ctx, authent.Password{Email: email, Password: password},
	authent.PasswordSignInOptions{Organization: org.ID})

redirect, err := t.StartSSO(ctx, authent.SSOStart{
	InvitationToken: invitationToken, ReturnTo: "/home",
})
```

- The authenticated user must have a membership or present a live
  invitation for their email address. An invitation determines the
  organization and any supplied organization ID must match. It is
  consumed after the required factors pass and grants the invited role.
  For password sign-in the user first needs a working password. An
  invited SSO user can create an account if SSO sign-up is enabled.
- `RequireProvider` sends password callers to SSO with `sso_required`.
  `RequireMFA` requires a second factor even with a remembered device.
  If no factor is enrolled, an eligible user with a verified email
  address can receive an enrollment link when mail and a factor are
  configured. After enrollment, start sign-in again for the same
  organization.
- Callback and continuation state bind the organization. The result
  and the issued session expose it as `Organization`. Compare the
  session's organization with the application's selected organization
  when resuming an organization-specific login. The session identifies
  a tenant user and `Tenant.Check` continues to evaluate authorization
  using current relationships and organization policy.
- With `authhttp`, send `organization` or `invitation_token` in the JSON
  body of `POST /sign-in` or `POST /sso/start`. Send invitation tokens in
  POST bodies. Read `organization` in sign-in results or from `GET /session`
  after a browser SSO redirect.

## Just-in-time provisioning

With `OrganizationSettings.JoinRole`, unscoped sign-in can add a user
with a verified email address when exactly one organization has verified
its domain. For email-routed SSO, the routed organization must also be
that organization. Existing members keep their roles. Joining occurs
after any second factor. A removed member may rejoin at their next
unscoped sign-in while the domain remains exclusive and `JoinRole`
is set.

When the domain is shared, an unscoped password sign-in creates a regular
tenant session without adding memberships. Email-only SSO returns
`sso_organization_required`. Scoped sign-in uses membership or invitations
regardless of `JoinRole`. An organization that provisions members with
SCIM should keep `JoinRole` empty.

## Policy

`OrganizationSettings.RequireProvider` and `RequireMFA` restrict what
the organization's membership grants:

- `RequireProvider`: the session must have signed in through the
  organization's provider (`Session.SSO` lists it).
- `RequireMFA`: the session must have passed two factors
  (`Session.ACR` is `urn:authent:acr:mfa`).

`Tenant.Check`, and so `RequirePermission`, applies them for every
organization where the user holds a configured membership role. If the
session does not meet the policy, the check withholds that membership
while preserving other relations. The original graph must also grant
access. A check on the organization
object itself, and a check that only such a membership would allow, fail
with `sso_required` or `mfa_required` (`ErrForbidden`), which wraps an
`*OrganizationPolicyError` naming the organization, so that the
application can send the user to `StartSSO` or `StepUp`. The graph
queries of `Relationships` take explicit subjects and do not apply
policies.

## SCIM provisioning

An organization's directory, such as Okta or Microsoft Entra ID, can
provision its users and groups with SCIM 2.0 (RFC 7643, RFC 7644).
Create a connection for the organization and give the directory its
bearer token and the URL of the SCIM handler:

```go
conn, token, err := orgs.CreateSCIMConnection(ctx, org.ID, authent.SCIMSettings{
	DefaultRole: "member",
	GroupRoles:  map[string]string{"Acme Admins": "admin"},
})
// The directory sends: Authorization: Bearer <token>
mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", h.SCIM()))
```

- authent keeps only a hash of the token. `RotateSCIMToken` replaces it
  at once; `DeleteSCIMConnection` ends the connection and forgets what it
  provisioned, but keeps the users and their memberships.
- The handler serves `/Users` and `/Groups` (list with
  `attribute eq "value"` filters on `userName`, `externalId` and
  `displayName`, `startIndex` and `count`; create, replace, patch,
  delete), and `/ServiceProviderConfig`, `/ResourceTypes` and
  `/Schemas`. Attributes it does not keep, such as enterprise extension
  attributes and passwords, are accepted and ignored. Patches accept the
  forms Okta and Microsoft Entra ID send, including `"False"` as a
  string and member removal with a value list. It resolves the tenant as
  the `Handler` does and asks the `Limiter` with an `Endpoint` that starts
  with `SCIM `.

A provisioned user is a user of the tenant. Verify the email domain
before provisioning users. Provisioning a matching address links an
existing user to the connection or creates a verified user without a
password. The address needs a domain exclusively verified by the
connection's organization, otherwise provisioning returns
`scim_unverified_domain`. The user signs in
through the organization's provider or sets a password with a reset.
A directory changes a user's address only if the old and new addresses
are both in domains exclusively verified by that organization. Otherwise the address
stays and only the directory's `userName` changes.

The organization role of a provisioned user follows the directory:

- an active user gets the most privileged role of the groups they are
  in, by `GroupRoles` and the order of `OrganizationPolicy.Roles`, or
  `DefaultRole` if they are in none;
- an inactive user, a deleted one, or one with neither has no
  membership: authent removes it as `RemoveMember` does, and keeps the
  user, who may belong to other organizations.

Group membership changes retry on concurrent updates, so a directory
that adds several members at once loses none. `Tenant.Directory(ctx,
token)` exposes the same operations to applications that serve SCIM
another way.

## API keys

`Config.APIKeys` enables API keys, with which programs act as a user or
an organization. They are not tied to organizations: a user can have
keys in an application without them.

```go
a, err := authent.New(authent.Config{ /* ... */ APIKeys: &authent.APIKeyPolicy{Prefix: "acme"}})

key, secret, err := t.APIKeys().Create(ctx, authent.NewAPIKey{
	Owner:     rebac.Obj(authent.OrganizationType, org.ID), // or rebac.Obj("user", userID)
	Name:      "CI deploys",
	Scopes:    []string{"deploy"},
	ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
})
// Show secret once: "acme_<id>_<secret>". authent keeps its SHA-256 hash.
list, err := t.APIKeys().List(ctx, key.Owner)
err = t.APIKeys().Revoke(ctx, key.ID)
```

- Keys have the format of `internal/apikey`: the prefix, a public ID and
  a secret with a checksum, so that secret scanners recognize them and
  mistyped keys fail before a store lookup. Every key expires, at most
  `APIKeyPolicy.MaxLifetime` (one year by default) after it is created.
- `t.AuthenticateAPIKey(ctx, secret)` returns the key. Keys that are
  malformed, unknown, revoked or expired, or whose owner is deleted or a
  disabled user, fail with `invalid_api_key`; Events tell
  `api_key_revoked` and `api_key_expired` apart.
- `t.CheckAPIKey(ctx, key, permission, object)` checks with the owner as
  the subject: `user:<id>`, or `organization:<id>`, which the schema
  must allow where organizations get access, such as
  `relation reader: [user, organization]`. A user's key passes no
  organization policy, so organizations that require their provider or
  two factors deny access through their membership. Scopes are for the
  application: check them with `key.HasScope`.
- Deleting a user or an organization deletes its keys.

`authhttp.Handler.RequireAPIKey` authenticates `Authorization: Bearer
<key>` and stores the key for `authhttp.APIKeyFrom`.
