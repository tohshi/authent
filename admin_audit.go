package authent

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/rebac"
)

// AdminActorKind identifies the principal that requested a management operation.
type AdminActorKind string

const (
	AdminActorHuman   AdminActorKind = "human"
	AdminActorService AdminActorKind = "service"
	AdminActorSCIM    AdminActorKind = "scim"
	AdminActorSystem  AdminActorKind = "system"
	// AdminActorUnattributed is recorded when the application supplies no actor.
	AdminActorUnattributed AdminActorKind = "unattributed"
)

// AdminActor identifies an authenticated principal by an opaque, stable ID.
// For a SCIM connection use its connection ID. For system work use the
// identifier of the job or component. The ID must not contain secrets.
type AdminActor struct {
	Kind AdminActorKind `json:"kind"`
	ID   string         `json:"id,omitempty"`
	// Tenant identifies the tenant that authenticated a human actor. An empty
	// Tenant means the human actor belongs to the event's target tenant.
	Tenant string `json:"tenant,omitempty"`
}

type adminActorKey struct{}

type adminAuditContext struct {
	actor     AdminActor
	requestID string
}

// WithAdminActor supplies attribution from trusted application code. It does
// not authenticate the actor or authorize an operation. Actor IDs are required
// and limited to 255 bytes. The optional request ID is limited to 128 bytes.
// Both must be UTF-8 without control characters and must not contain secrets.
// A nonempty actor tenant is allowed for human actors and must be a valid tenant ID.
func WithAdminActor(ctx context.Context, actor AdminActor, requestID string) (context.Context, error) {
	switch actor.Kind {
	case AdminActorHuman, AdminActorService, AdminActorSCIM, AdminActorSystem:
	default:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if actor.ID == "" || !validAuditMetadata(actor.ID, 255) || !validAuditMetadata(requestID, 128) {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if actor.Tenant != "" && (actor.Kind != AdminActorHuman || !validTenantID(actor.Tenant)) {
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	return context.WithValue(ctx, adminActorKey{}, adminAuditContext{actor, requestID}), nil
}

func validAuditMetadata(s string, maxBytes int) bool {
	return len(s) <= maxBytes && utf8.ValidString(s) && !strings.ContainsFunc(s, isControl)
}

// AdminActorFrom returns the actor and request ID supplied with WithAdminActor.
// Without attribution it returns an unattributed actor and an empty request ID.
func AdminActorFrom(ctx context.Context) (AdminActor, string) {
	if c, ok := ctx.Value(adminActorKey{}).(adminAuditContext); ok {
		return c.actor, c.requestID
	}
	return AdminActor{Kind: AdminActorUnattributed}, ""
}

// AdminAuditAction identifies a covered management operation.
type AdminAuditAction string

//go:generate go run ./internal/cmd/genadminaudit

const (
	AdminUpdateTenantSettings       AdminAuditAction = "tenant.settings.update"
	AdminRemoveUserFactors          AdminAuditAction = "user.factors.remove"
	AdminCreateOrganization         AdminAuditAction = "organization.create"
	AdminRenameOrganization         AdminAuditAction = "organization.rename"
	AdminUpdateOrganizationSettings AdminAuditAction = "organization.settings.update"
	AdminDeleteOrganization         AdminAuditAction = "organization.delete"
	AdminAddDomain                  AdminAuditAction = "organization.domain.add"
	AdminVerifyDomain               AdminAuditAction = "organization.domain.verify"
	AdminRemoveDomain               AdminAuditAction = "organization.domain.remove"
	AdminCreateInvitation           AdminAuditAction = "organization.invitation.create"
	AdminRenewInvitation            AdminAuditAction = "organization.invitation.renew"
	AdminRevokeInvitation           AdminAuditAction = "organization.invitation.revoke"
	AdminAcceptInvitation           AdminAuditAction = "organization.invitation.accept"
	AdminChangeMembership           AdminAuditAction = "organization.membership.change"
	AdminCreateSCIMConnection       AdminAuditAction = "scim.connection.create"
	AdminUpdateSCIMConnection       AdminAuditAction = "scim.connection.update"
	AdminRotateSCIMToken            AdminAuditAction = "scim.connection.token.rotate"
	AdminDeleteSCIMConnection       AdminAuditAction = "scim.connection.delete"
	AdminCreateSCIMUser             AdminAuditAction = "scim.user.create"
	AdminUpdateSCIMUser             AdminAuditAction = "scim.user.update"
	AdminDeactivateSCIMUser         AdminAuditAction = "scim.user.deactivate"
	AdminDeleteSCIMUser             AdminAuditAction = "scim.user.delete"
	AdminCreateSCIMGroup            AdminAuditAction = "scim.group.create"
	AdminUpdateSCIMGroup            AdminAuditAction = "scim.group.update"
	AdminDeleteSCIMGroup            AdminAuditAction = "scim.group.delete"
	AdminCreateOAuthClient          AdminAuditAction = "oauth.client.create"
	AdminUpdateOAuthClient          AdminAuditAction = "oauth.client.update"
	AdminReplaceOAuthClient         AdminAuditAction = "oauth.client.replace"
	AdminDeleteOAuthClient          AdminAuditAction = "oauth.client.delete"
	AdminIssueRegistrationToken     AdminAuditAction = "oauth.registration_token.issue"
	AdminConsumeRegistrationToken   AdminAuditAction = "oauth.registration_token.use"
	AdminStageSigningKey            AdminAuditAction = "oauth.signing_key.stage"
	AdminActivateSigningKey         AdminAuditAction = "oauth.signing_key.activate"
	AdminRetireSigningKey           AdminAuditAction = "oauth.signing_key.retire"
	AdminRemoveSigningKey           AdminAuditAction = "oauth.signing_key.remove"
	AdminIssueAPIKey                AdminAuditAction = "api_key.issue"
	AdminRevokeAPIKey               AdminAuditAction = "api_key.revoke"
	AdminProvisionUser              AdminAuditAction = "user.provision"
	AdminSuspendUser                AdminAuditAction = "user.suspend"
	AdminEnableUser                 AdminAuditAction = "user.enable"
	AdminDeleteUser                 AdminAuditAction = "user.delete"
	AdminRequirePasswordReset       AdminAuditAction = "user.password.reset_required"
	AdminIssueMFAEnrollmentProof    AdminAuditAction = "user.mfa.enrollment_proof.issue"
	AdminRevokeUserSession          AdminAuditAction = "user.session.revoke"
	AdminRevokeUserSessions         AdminAuditAction = "user.sessions.revoke"
	AdminQueueLogout                AdminAuditAction = "user.logout.queue"
	AdminNotifyLogout               AdminAuditAction = "user.logout.notify"
	AdminUpdateUserEmail            AdminAuditAction = "user.email.update"
	AdminReadUser                   AdminAuditAction = "user.read"
	AdminReadUserSessions           AdminAuditAction = "user.sessions.read"
	AdminReadOrganization           AdminAuditAction = "organization.read"
	AdminReadOAuthClient            AdminAuditAction = "oauth.client.read"
	AdminReadAPIKey                 AdminAuditAction = "api_key.read"
	AdminReadSCIMConnection         AdminAuditAction = "scim.connection.read"
)

// AdminAuditOutcome records the result of a mutation or a separately
// recorded attempt. On mutation events success refers to the committed step.
type AdminAuditOutcome string

const (
	AdminAuditSucceeded AdminAuditOutcome = "succeeded"
	AdminAuditDenied    AdminAuditOutcome = "denied"
	AdminAuditRejected  AdminAuditOutcome = "rejected"
	AdminAuditFailed    AdminAuditOutcome = "failed"
)

// AdminAuditTarget identifies the affected scope and resource. Use public,
// nonsecret resource identifiers.
type AdminAuditTarget struct {
	Tenant       string `json:"tenant"`
	Organization string `json:"organization,omitempty"`
	ResourceID   string `json:"resource_id"`
}

// AdminAuditDetails contains the allowlisted change details for version 1.
type AdminAuditDetails struct {
	// ChangedPolicyFields contains only the names of changed, allowlisted
	// policy fields. It contains no policy values.
	ChangedPolicyFields   []string `json:"changed_policy_fields,omitempty"`
	ChangedSettingsFields []string `json:"changed_settings_fields,omitempty"`
	// FactorsRemoved is set on MFA removal and reports whether any factor
	// rows were deleted.
	FactorsRemoved *bool `json:"factors_removed,omitempty"`

	// OperationID links independently persisted steps within a single operation.
	OperationID string `json:"operation_id,omitempty"`
	// Origin identifies the flow that initiated the change.
	Origin       string `json:"origin,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
	// RelatedID identifies a related user, owner, session, client or signing key.
	RelatedID   string         `json:"related_id,omitempty"`
	LogoutJobID string         `json:"logout_job_id,omitempty"`
	OldRole     string         `json:"old_role,omitempty"`
	NewRole     string         `json:"new_role,omitempty"`
	OldRoles    []string       `json:"old_roles,omitempty"`
	NewRoles    []string       `json:"new_roles,omitempty"`
	Revision    rebac.Revision `json:"revision,omitempty"`
	// GrantsAndConsentInvalidated indicates that the previous OAuth client
	// registration no longer authorizes use of its grants and consents.
	GrantsAndConsentInvalidated bool `json:"grants_and_consent_invalidated,omitempty"`
	// Affected records the number of stored rows changed when available.
	Affected *int64 `json:"affected,omitempty"`
	// Certificate fingerprints are SHA-256 hashes of the configured SAML certificates.
	OldCertificateFingerprints []string `json:"old_certificate_fingerprints,omitempty"`
	NewCertificateFingerprints []string `json:"new_certificate_fingerprints,omitempty"`
}

// AdminAuditEvent is a durable management record from the SQL store.
type AdminAuditEvent struct {
	Version    int                `json:"version"`
	ID         string             `json:"id"`
	OccurredAt time.Time          `json:"occurred_at"`
	Action     AdminAuditAction   `json:"action"`
	Actor      AdminActor         `json:"actor"`
	Target     AdminAuditTarget   `json:"target"`
	Outcome    AdminAuditOutcome  `json:"outcome"`
	RequestID  string             `json:"request_id,omitempty"`
	Details    *AdminAuditDetails `json:"details,omitempty"`
}

func adminOperation(ctx context.Context, origin string) context.Context {
	return core.WithAdminOperation(ctx, core.AdminOperation{ID: core.NewUUIDv7(), Origin: origin})
}

func adminWrite(ctx context.Context, action AdminAuditAction, resource string) context.Context {
	op := core.AdminOperationFrom(ctx)
	op.Action, op.ResourceID = string(action), resource
	return core.WithAdminOperation(ctx, op)
}

func membershipAudit(ctx context.Context, roles []string, user string) context.Context {
	op := core.AdminOperationFrom(ctx)
	op.Roles, op.MembershipUser = roles, user
	return core.WithAdminOperation(ctx, op)
}
