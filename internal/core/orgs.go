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

// Domain is an email domain that an organization claims. It is verified
// once VerifiedAt is set; a domain is verified for at most one
// organization of a tenant.
type Domain struct {
	Organization string
	Domain       string
	// Token is the value the organization publishes in DNS to prove that
	// it controls the domain.
	Token      string
	CreatedAt  time.Time
	VerifiedAt time.Time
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
	// DeleteOrganization deletes an organization, its invitations,
	// domains, API keys and SCIM connections with their resources, and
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

	// JoinOrganization makes user a member of org with role, unless the
	// user has a direct tuple for one of roles there without a caveat. It
	// reads and writes in one transaction serialized with the tenant's
	// other relationship writes, and returns the first of roles that the
	// user has afterwards, and the revision. It returns ErrNotFound if org
	// or user does not exist.
	JoinOrganization(ctx context.Context, tenant, org, user, role string, roles []string) (string, rebac.Revision, error)
	// RemoveMembership deletes every live tuple that relates user directly
	// to org, whatever its relation, and the invitations of org for the
	// user's email, in one transaction. It returns how many tuples it
	// deleted and the revision, or ErrNotFound if org does not exist.
	RemoveMembership(ctx context.Context, tenant, org, user string) (int, rebac.Revision, error)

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
	// inv.TokenHash and expires after now; checks that user exists, is
	// not disabled, and has the email inv.Email; marks the email
	// verified, deleting the identity's other verification tokens and its
	// links if it was not, as VerifyWithToken does; and makes the user a
	// member with inv.Role as JoinOrganization does. It returns the role
	// and revision of JoinOrganization, or ErrNotFound, changing nothing,
	// if any of these do not hold.
	AcceptInvitation(ctx context.Context, tenant string, inv Invitation, user string, now time.Time, roles []string) (string, rebac.Revision, error)

	// AddDomain stores a claim of d.Organization to d.Domain. It returns
	// ErrNotFound if the organization does not exist, and ErrExists if it
	// claims the domain already.
	AddDomain(ctx context.Context, tenant string, d Domain) error
	// Domains returns the domains that organization org claims, in byte
	// order.
	Domains(ctx context.Context, tenant, org string) ([]Domain, error)
	// VerifyDomain marks the claim of org to domain verified at at,
	// unless it is verified already. It returns ErrNotFound if org does
	// not claim the domain, and ErrExists if another organization of the
	// tenant has verified it.
	VerifyDomain(ctx context.Context, tenant, org, domain string, at time.Time) error
	// RemoveDomain deletes the claim of org to domain, or returns
	// ErrNotFound.
	RemoveDomain(ctx context.Context, tenant, org, domain string) error
	// OrganizationByDomain returns the organization that has verified
	// domain, or ErrNotFound.
	OrganizationByDomain(ctx context.Context, tenant, domain string) (Organization, error)
}

// BestRole returns the first of roles that a tuple without a caveat
// gives, or "".
func BestRole(tuples []rebac.Tuple, roles []string) string {
	for _, role := range roles {
		for _, t := range tuples {
			if t.Relation == role && t.Caveat.Name == "" {
				return role
			}
		}
	}
	return ""
}
