package core

import (
	"context"
	"time"

	"github.com/tohshi/authent/internal/rebac"
)

// OrganizationType is the schema type that represents organizations.
// Membership is kept as tuples on objects of this type.
const OrganizationType = "organization"

// Organization is a stored organization of a tenant.
type Organization struct {
	ID   string
	Name string
	// Settings are the other settings, encoded by authent.
	Settings  []byte
	CreatedAt time.Time
}

// Invitation is a pending invitation to an organization. TokenHash is
// the hash of the token mailed to Email.
type Invitation struct {
	ID           string
	Organization string
	Email        string
	Role         string
	Inviter      string
	TokenHash    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// OrganizationStore keeps the organizations of tenants and their
// invitations. Membership is kept as relationship tuples; the writes
// here change them atomically with the organization records.
type OrganizationStore interface {
	// CreateOrganization stores a new organization. It returns ErrExists
	// if the tenant has an organization with the same ID.
	CreateOrganization(ctx context.Context, tenant string, o Organization) error
	// Organization returns the organization with the given ID or
	// ErrNotFound.
	Organization(ctx context.Context, tenant, id string) (Organization, error)
	// ListOrganizations returns organizations of the tenant whose IDs sort
	// after after, in byte order of their IDs, at most limit of them.
	ListOrganizations(ctx context.Context, tenant, after string, limit int) ([]Organization, error)
	// UpdateOrganization replaces the name and settings of the
	// organization with the ID of o. It returns ErrNotFound if there is
	// none.
	UpdateOrganization(ctx context.Context, tenant string, o Organization) error
	// DeleteOrganization deletes an organization, its invitations, and
	// the live tuples that refer to it as an object or subject,
	// atomically. It returns ErrNotFound if there is no such
	// organization.
	DeleteOrganization(ctx context.Context, tenant, id string) error
	// WriteMembership applies writes and deletes, validated by the caller,
	// as RelationshipStore.Write does, in a transaction that first checks
	// that organization org exists. It returns ErrNotFound if it does not,
	// or if a user that writes refer to does not exist. Concurrent
	// deletion of the organization cannot leave tuples that refer to it.
	WriteMembership(ctx context.Context, tenant, org string, writes, deletes []rebac.Tuple) (rebac.Revision, error)

	// CreateInvitation stores inv. It returns ErrNotFound if its
	// organization does not exist, and ErrExists if the organization has
	// an invitation for the same email that expires after now. An expired
	// one is replaced.
	CreateInvitation(ctx context.Context, tenant string, inv Invitation, now time.Time) error
	// Invitation returns the invitation with the given ID, expired or
	// not, or ErrNotFound.
	Invitation(ctx context.Context, tenant, id string) (Invitation, error)
	// Invitations returns the invitations of organization org, expired
	// ones included, oldest first.
	Invitations(ctx context.Context, tenant, org string) ([]Invitation, error)
	// RenewInvitation replaces the token hash and expiry of invitation
	// id. It returns ErrNotFound if there is no such invitation.
	RenewInvitation(ctx context.Context, tenant, id, hash string, expires time.Time) error
	// DeleteInvitation deletes invitation id or returns ErrNotFound.
	DeleteInvitation(ctx context.Context, tenant, id string) error
	// InvitationByToken returns the invitation whose token hash is hash
	// if it expires after now, or ErrNotFound.
	InvitationByToken(ctx context.Context, tenant, hash string, now time.Time) (Invitation, error)
	// AcceptInvitation consumes invitation inv for identity user in one
	// transaction. It deletes the invitation if it still has
	// inv.TokenHash and expires after now; checks that user exists and
	// has the email inv.Email; marks the email verified, deleting the
	// identity's other verification tokens and its links if it was not,
	// as VerifyWithToken does; and applies writes and deletes as
	// WriteMembership does for inv.Organization. It returns ErrNotFound,
	// changing nothing, if any of these do not hold.
	AcceptInvitation(ctx context.Context, tenant string, inv Invitation, user string, now time.Time, writes, deletes []rebac.Tuple) (rebac.Revision, error)
}
