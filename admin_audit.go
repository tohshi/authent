package authent

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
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
func WithAdminActor(ctx context.Context, actor AdminActor, requestID string) (context.Context, error) {
	switch actor.Kind {
	case AdminActorHuman, AdminActorService, AdminActorSCIM, AdminActorSystem:
	default:
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if actor.ID == "" || !validAuditMetadata(actor.ID, 255) || !validAuditMetadata(requestID, 128) {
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

const (
	AdminUpdateTenantSettings AdminAuditAction = "tenant.settings.update"
	AdminRemoveUserFactors    AdminAuditAction = "user.factors.remove"
)

// AdminAuditOutcome records the result of a mutation or a separately
// recorded attempt. Success refers to the committed SQL mutation.
type AdminAuditOutcome string

const (
	AdminAuditSucceeded AdminAuditOutcome = "succeeded"
	AdminAuditDenied    AdminAuditOutcome = "denied"
	AdminAuditRejected  AdminAuditOutcome = "rejected"
	AdminAuditFailed    AdminAuditOutcome = "failed"
)

// AdminAuditTarget identifies the affected scope and resource. ResourceID
// is a tenant ID for AdminUpdateTenantSettings or a user ID for
// AdminRemoveUserFactors. Use opaque, nonsecret IDs.
type AdminAuditTarget struct {
	Tenant       string `json:"tenant"`
	Organization string `json:"organization,omitempty"`
	ResourceID   string `json:"resource_id"`
}

// AdminAuditDetails contains the allowlisted change details for version 1.
type AdminAuditDetails struct {
	// ChangedPolicyFields contains only the names of changed, allowlisted
	// TenantPolicy overrides. It contains no policy values.
	ChangedPolicyFields []string `json:"changed_policy_fields,omitempty"`
	// FactorsRemoved is set on MFA removal and reports whether any factor
	// rows were deleted.
	FactorsRemoved *bool `json:"factors_removed,omitempty"`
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
