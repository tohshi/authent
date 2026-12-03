package authent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// Invitation is an invitation to join an organization, mailed to an
// address.
type Invitation struct {
	ID           string
	Organization string
	// Email is the invited address, in normal form.
	Email string
	// Role is the role that accepting gives.
	Role string
	// InvitedBy is Invite.InvitedBy.
	InvitedBy string
	CreatedAt time.Time
	// ExpiresAt is when the token of the last mail expires. An expired
	// invitation can be sent again.
	ExpiresAt time.Time
}

// Invite is a request to invite an address to an organization.
type Invite struct {
	// Email is the address to invite.
	Email string
	// Role is the role that accepting gives, one of
	// OrganizationPolicy.Roles.
	Role string
	// InvitedBy optionally records who invited, such as the ID of the
	// signed-in user who asked. It is at most 255 bytes.
	InvitedBy string
}

func invitation(c core.Invitation) *Invitation {
	return &Invitation{
		ID: c.ID, Organization: c.Organization, Email: c.Email, Role: c.Role,
		InvitedBy: c.Inviter, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt,
	}
}

// Invite invites an address to organization org and mails it a
// MailInvitation with a token that Tenant.AcceptInvitation takes. It
// requires Config.Mailer.
//
// It fails with CodeInvalidEmail, CodeInvalidRole,
// CodeOrganizationNotFound, CodeAlreadyMember if the address belongs to
// a member, and CodeInvitationExists if the organization has invited the
// address and the invitation has not expired; ResendInvitation sends it
// again. If the Mailer fails, no invitation is kept.
func (o *Organizations) Invite(ctx context.Context, org string, in Invite) (*Invitation, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpInvite)
	inv, err := o.invite(ctx, org, in)
	return inv, obs.done(ctx, "", err)
}

func (o *Organizations) invite(ctx context.Context, org string, in Invite) (*Invitation, error) {
	p, err := o.enabled()
	if err != nil {
		return nil, err
	}
	a := o.t.a
	if a.mailer == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	email, err := NormalizeEmail(in.Email)
	if err != nil {
		return nil, err
	}
	if p.roleRank(in.Role) < 0 {
		return nil, reject(ErrInvalidInput, CodeInvalidRole)
	}
	if len(in.InvitedBy) > 255 {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if _, err := o.load(ctx, org); err != nil {
		return nil, err
	}
	switch user, err := a.core.IdentityByEmail(ctx, o.t.id, email); {
	case err == nil:
		role, err := o.role(ctx, p, org, user.ID)
		if err != nil {
			return nil, err
		}
		if role != "" {
			return nil, reject(ErrConflict, CodeAlreadyMember)
		}
	case !errors.Is(err, core.ErrNotFound):
		return nil, fmt.Errorf("authent: looking up email: %w", err)
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	now := a.now()
	c := core.Invitation{
		ID: core.NewUUIDv7(), Organization: org, Email: email, Role: in.Role, Inviter: in.InvitedBy,
		TokenHash: pendingHash(token), CreatedAt: now, ExpiresAt: now.Add(p.invitationTTL()),
	}
	switch err := a.core.CreateInvitation(ctx, o.t.id, c, now); {
	case errors.Is(err, core.ErrExists):
		return nil, reject(ErrConflict, CodeInvitationExists)
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeOrganizationNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: creating invitation: %w", err)
	}
	if err := o.sendInvitation(ctx, c, token); err != nil {
		operation := core.AdminOperationFrom(ctx)
		operation.Origin = "invitation_delivery"
		if delErr := a.core.DeleteInvitation(core.WithAdminOperation(ctx, operation), o.t.id, c.ID); delErr != nil && !errors.Is(delErr, core.ErrNotFound) {
			err = errors.Join(err, fmt.Errorf("authent: deleting unsent invitation: %w", delErr))
		}
		return nil, err
	}
	return invitation(c), nil
}

func (p *OrganizationPolicy) invitationTTL() time.Duration {
	if p.InvitationTTL == 0 {
		return defaultInvitationTTL
	}
	return p.InvitationTTL
}

func (o *Organizations) sendInvitation(ctx context.Context, c core.Invitation, token string) error {
	err := o.t.a.mailer.Send(ctx, Mail{
		Tenant: o.t.id, To: c.Email, Kind: MailInvitation, Token: token, ExpiresAt: c.ExpiresAt,
		Organization: c.Organization, Role: c.Role,
	})
	if err != nil {
		return fmt.Errorf("authent: sending invitation mail: %w", err)
	}
	return nil
}

// Invitations returns the invitations of organization org that were not
// accepted or revoked, expired ones included, oldest first.
func (o *Organizations) Invitations(ctx context.Context, org string) ([]Invitation, error) {
	if _, err := o.load(ctx, org); err != nil {
		return nil, err
	}
	list, err := o.t.a.core.Invitations(ctx, o.t.id, org)
	if err != nil {
		return nil, fmt.Errorf("authent: listing invitations: %w", err)
	}
	out := make([]Invitation, len(list))
	for i, c := range list {
		out[i] = *invitation(c)
	}
	return out, nil
}

// loadInvitation returns invitation id of organization org or fails
// with CodeInvitationNotFound.
func (o *Organizations) loadInvitation(ctx context.Context, org, id string) (core.Invitation, error) {
	if _, err := o.enabled(); err != nil {
		return core.Invitation{}, err
	}
	c, err := o.t.a.core.Invitation(ctx, o.t.id, id)
	switch {
	case errors.Is(err, core.ErrNotFound) || err == nil && c.Organization != org:
		return core.Invitation{}, reject(ErrNotFound, CodeInvitationNotFound)
	case err != nil:
		return core.Invitation{}, fmt.Errorf("authent: loading invitation: %w", err)
	}
	return c, nil
}

// ResendInvitation mails invitation id of organization org again with a
// new token, which expires after OrganizationPolicy.InvitationTTL. The
// token of the earlier mail stops working. An unknown invitation, or one
// of another organization, fails with CodeInvitationNotFound.
func (o *Organizations) ResendInvitation(ctx context.Context, org, id string) (*Invitation, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpResendInvitation)
	inv, err := o.resendInvitation(ctx, org, id)
	return inv, obs.done(ctx, "", err)
}

func (o *Organizations) resendInvitation(ctx context.Context, org, id string) (*Invitation, error) {
	c, err := o.loadInvitation(ctx, org, id)
	if err != nil {
		return nil, err
	}
	a := o.t.a
	if a.mailer == nil {
		return nil, reject(ErrInvalidInput, CodeMethodDisabled)
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	c.TokenHash, c.ExpiresAt = pendingHash(token), a.now().Add(o.t.policy.orgs.invitationTTL())
	switch err := a.core.RenewInvitation(ctx, o.t.id, c.ID, c.TokenHash, c.ExpiresAt); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeInvitationNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: renewing invitation: %w", err)
	}
	if err := o.sendInvitation(ctx, c, token); err != nil {
		return nil, err
	}
	return invitation(c), nil
}

// RevokeInvitation deletes invitation id of organization org, so that
// its token no longer works. An unknown invitation, or one of another
// organization, fails with CodeInvitationNotFound.
func (o *Organizations) RevokeInvitation(ctx context.Context, org, id string) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpRevokeInvitation)
	err := o.revokeInvitation(ctx, org, id)
	return obs.done(ctx, "", err)
}

func (o *Organizations) revokeInvitation(ctx context.Context, org, id string) error {
	if _, err := o.loadInvitation(ctx, org, id); err != nil {
		return err
	}
	switch err := o.t.a.core.DeleteInvitation(ctx, o.t.id, id); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeInvitationNotFound)
	case err != nil:
		return fmt.Errorf("authent: revoking invitation: %w", err)
	}
	return nil
}

// InvitationAcceptance accepts an invitation.
type InvitationAcceptance struct {
	// Token is the Token of the MailInvitation.
	Token string
	// SessionToken, if set, accepts the invitation for the user of the
	// session, whose email must be the invited address. Without it, the
	// invitation is accepted for the user with the invited address.
	SessionToken string
}

// AcceptInvitation makes a user a member of the organization of an
// invitation, with its role, and ends the invitation. A user who is a
// member already keeps their role.
//
// The token was mailed to the invited address, so accepting also
// verifies the email of the user, as VerifyEmail does. A user who signed
// up with the invited address should verify it with its own mail first:
// accepting an unverified address ends every pending sign-up for it,
// whose password takes effect only through its verification mail, so the
// user then needs a password reset to sign in with a password.
//
// A token that is unknown, expired, revoked or used, or of a disabled
// user, fails with CodeInvalidFlowToken. With a session of another
// address, it fails with CodeInvitationMismatch; without a session, an
// address that has no user fails with CodeUserNotFound, and the
// invitation stays, so that the user can sign up and accept it.
func (t *Tenant) AcceptInvitation(ctx context.Context, in InvitationAcceptance) (*Membership, error) {
	ctx = adminOperation(ctx, "invitation")
	o := t.observe(OpAcceptInvitation)
	m, err := t.acceptInvitation(ctx, in)
	subject := ""
	if m != nil {
		subject = m.User
	}
	return m, o.done(ctx, subject, err)
}

func (t *Tenant) acceptInvitation(ctx context.Context, in InvitationAcceptance) (*Membership, error) {
	if err := t.usable(); err != nil {
		return nil, err
	}
	orgs := t.Organizations()
	p, err := orgs.enabled()
	if err != nil {
		return nil, err
	}
	a := t.a
	invalid := reject(ErrUnauthenticated, CodeInvalidFlowToken)
	if in.Token == "" {
		return nil, invalid
	}
	now := a.now()
	inv, err := a.core.InvitationByToken(ctx, t.id, pendingHash(in.Token), now)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, invalid
	case err != nil:
		return nil, fmt.Errorf("authent: loading invitation: %w", err)
	}
	var user core.Identity
	if in.SessionToken != "" {
		s, err := t.Session(ctx, in.SessionToken)
		if err != nil {
			return nil, err
		}
		if user, err = a.core.Identity(ctx, t.id, s.Subject); err != nil {
			return nil, fmt.Errorf("authent: loading user: %w", err)
		}
		if user.Email != inv.Email {
			return nil, reject(ErrForbidden, CodeInvitationMismatch)
		}
	} else {
		user, err = a.core.IdentityByEmail(ctx, t.id, inv.Email)
		switch {
		case errors.Is(err, core.ErrNotFound):
			return nil, reject(ErrNotFound, CodeUserNotFound)
		case err != nil:
			return nil, fmt.Errorf("authent: looking up email: %w", err)
		}
	}
	if user.Disabled {
		return nil, invalid
	}
	if p.roleRank(inv.Role) < 0 {
		// The role was removed from the policy after the invitation.
		return nil, reject(ErrInvalidInput, CodeInvalidRole)
	}
	role, _, err := a.core.AcceptInvitation(ctx, t.id, inv, user.ID, now, p.Roles)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, invalid
	case err != nil:
		return nil, fmt.Errorf("authent: accepting invitation: %w", err)
	}
	return &Membership{Organization: inv.Organization, User: user.ID, Role: role}, nil
}
