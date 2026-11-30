# Organizations

[← authent README](../README.md)

A [tenant](tenants.md) separates whole customers. Organizations group
users within one tenant, as a B2B application needs: a user signs in once
and can belong to several organizations, with a role in each.

Organizations are built on [ReBAC](rebac.md). A member is a user related
to the organization object by one of its roles, so `Tenant.Check` and
`authhttp.RequirePermission` authorize members with no other code.

## Setup

Define the `organization` type with a relation for each role, and list
the roles in `Config.Organizations`, from the most to the least
privileged. Each role must allow `user` directly.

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
	Store: st, Password: &authent.PasswordPolicy{}, Mailer: mailer,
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
