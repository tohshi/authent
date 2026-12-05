package sqlstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/rebac"
)

const adminAuditCols = "tenant_id, event_id, version, occurred_at, action, actor_kind, actor_id, actor_tenant, organization_id, resource_id, outcome, request_id, details"

func (s *Store) adminAuditSchema() []string {
	events := s.createTable("admin_audit_events", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"event_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
		"version INTEGER NOT NULL",
		"occurred_at BIGINT NOT NULL",
		"action " + s.pick("TEXT", "VARBINARY(32)", "TEXT") + " NOT NULL",
		"actor_kind " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"actor_id " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"actor_tenant " + s.tenantType() + " NOT NULL DEFAULT ''",
		"organization_id " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"resource_id " + s.pick("BYTEA", "VARBINARY(255)", "BLOB") + " NOT NULL",
		"outcome " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"request_id " + s.pick("TEXT", "VARBINARY(128)", "TEXT") + " NOT NULL",
		"details " + s.pick("BYTEA", "BLOB", "BLOB") + " NOT NULL",
		"PRIMARY KEY (tenant_id, event_id)",
	}, nil)
	if s.dialect == Postgres {
		// Use byte order for cursors even when the database uses another collation.
		events = append(events, "CREATE INDEX IF NOT EXISTS "+s.quote(s.prefix+"admin_audit_order_idx")+
			" ON "+s.table("admin_audit_events")+` (tenant_id, event_id COLLATE "C")`)
	}
	return append(events, s.createTable("admin_audit_state", []string{
		"tenant_id " + s.tenantType() + " NOT NULL PRIMARY KEY",
		"last_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
		"pruned_through_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
	}, nil)...)
}

func (s *Store) writeAdminAudit(ctx context.Context, conn Connection, action authent.AdminAuditAction, target authent.AdminAuditTarget, outcome authent.AdminAuditOutcome, details *authent.AdminAuditDetails) error {
	actor, requestID := authent.AdminActorFrom(ctx)
	data, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("sqlstore: encoding admin audit details: %w", err)
	}
	state, err := s.lockAdminAuditState(ctx, conn, target.Tenant)
	if err != nil {
		return err
	}
	state.last, err = nextAdminAuditID(state.last, core.NewUUIDv7())
	if err != nil {
		return err
	}
	if err := s.saveAdminAuditState(ctx, conn, target.Tenant, state); err != nil {
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("admin_audit_events") + " (" + adminAuditCols + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
	if _, err := conn.ExecContext(ctx, q, target.Tenant, state.last, 1, s.now().UnixNano(), string(action),
		string(actor.Kind), actor.ID, actor.Tenant, target.Organization, []byte(target.ResourceID), string(outcome), requestID, data); err != nil {
		return fmt.Errorf("sqlstore: inserting admin audit event: %w", err)
	}
	return nil
}

// RecordAdminAuditAttempt writes a denial, rejection or failure independently
// of any application transaction in ctx. Call it before any mutation (for a
// denial) or after the failed transaction has ended. It returns any write
// error to the caller. Only trusted application code should call it.
func (s *Store) RecordAdminAuditAttempt(ctx context.Context, action authent.AdminAuditAction, target authent.AdminAuditTarget, outcome authent.AdminAuditOutcome) error {
	switch outcome {
	case authent.AdminAuditDenied, authent.AdminAuditRejected, authent.AdminAuditFailed:
	default:
		return fmt.Errorf("sqlstore: invalid admin audit attempt outcome")
	}
	if !validAdminAction(action) {
		return fmt.Errorf("sqlstore: invalid admin audit action")
	}
	return s.recordAdminBoundary(ctx, action, target, outcome)
}

// RecordAdminAuditRead records a completed privileged read at the application
// boundary. Call it after applying authorization and before disclosing data.
func (s *Store) RecordAdminAuditRead(ctx context.Context, action authent.AdminAuditAction, target authent.AdminAuditTarget) error {
	switch action {
	case authent.AdminReadUser, authent.AdminReadUserSessions, authent.AdminReadOrganization, authent.AdminReadOAuthClient, authent.AdminReadAPIKey, authent.AdminReadSCIMConnection:
		return s.recordAdminBoundary(ctx, action, target, authent.AdminAuditSucceeded)
	default:
		return fmt.Errorf("sqlstore: invalid admin audit read action")
	}
}

func (s *Store) recordAdminBoundary(ctx context.Context, action authent.AdminAuditAction, target authent.AdminAuditTarget, outcome authent.AdminAuditOutcome) error {
	if action == authent.AdminUpdateTenantSettings && target.ResourceID != target.Tenant {
		return fmt.Errorf("sqlstore: invalid tenant audit target")
	}
	if !validAuditTargetID(target.Tenant, 64) || !validAuditTargetID(target.ResourceID, 255) ||
		target.Organization != "" && !validAuditTargetID(target.Organization, 255) {
		return fmt.Errorf("sqlstore: invalid admin audit target ID")
	}
	return s.inTx(WithConnection(ctx, nil), func(ctx context.Context, tx Connection) error {
		return s.writeAdminAudit(ctx, tx, action, target, outcome, nil)
	})
}

func validAdminAction(action authent.AdminAuditAction) bool {
	switch action {
	case authent.AdminUpdateTenantSettings, authent.AdminRemoveUserFactors,
		authent.AdminCreateOrganization, authent.AdminRenameOrganization, authent.AdminUpdateOrganizationSettings,
		authent.AdminDeleteOrganization, authent.AdminAddDomain, authent.AdminVerifyDomain,
		authent.AdminRemoveDomain, authent.AdminCreateInvitation, authent.AdminRenewInvitation,
		authent.AdminRevokeInvitation, authent.AdminAcceptInvitation, authent.AdminChangeMembership,
		authent.AdminCreateSCIMConnection, authent.AdminUpdateSCIMConnection, authent.AdminRotateSCIMToken,
		authent.AdminDeleteSCIMConnection, authent.AdminCreateSCIMUser, authent.AdminUpdateSCIMUser,
		authent.AdminDeactivateSCIMUser, authent.AdminDeleteSCIMUser, authent.AdminCreateSCIMGroup,
		authent.AdminUpdateSCIMGroup, authent.AdminDeleteSCIMGroup, authent.AdminCreateOAuthClient,
		authent.AdminReplaceOAuthClient, authent.AdminUpdateOAuthClient, authent.AdminDeleteOAuthClient, authent.AdminIssueRegistrationToken, authent.AdminConsumeRegistrationToken,
		authent.AdminStageSigningKey, authent.AdminActivateSigningKey, authent.AdminRetireSigningKey,
		authent.AdminRemoveSigningKey, authent.AdminIssueAPIKey, authent.AdminRevokeAPIKey,
		authent.AdminProvisionUser, authent.AdminSuspendUser, authent.AdminEnableUser,
		authent.AdminDeleteUser, authent.AdminRequirePasswordReset, authent.AdminIssueMFAEnrollmentProof,
		authent.AdminRevokeUserSession, authent.AdminRevokeUserSessions, authent.AdminQueueLogout,
		authent.AdminNotifyLogout, authent.AdminUpdateUserEmail, authent.AdminReadUser,
		authent.AdminReadUserSessions, authent.AdminReadOrganization, authent.AdminReadOAuthClient,
		authent.AdminReadAPIKey, authent.AdminReadSCIMConnection:
		return true
	}
	return false
}

func (s *Store) auditChange(ctx context.Context, tx Connection, action authent.AdminAuditAction, tenant, org, id string, details authent.AdminAuditDetails) error {
	op := core.AdminOperationFrom(ctx)
	details.OperationID, details.Origin = op.ID, op.Origin
	if details.ConnectionID == "" {
		details.ConnectionID = op.ConnectionID
	}
	if org == "" {
		org = op.Organization
	}
	return s.writeAdminAudit(ctx, tx, action, authent.AdminAuditTarget{Tenant: tenant, Organization: org, ResourceID: id}, authent.AdminAuditSucceeded, &details)
}

func validAuditTargetID(id string, maxBytes int) bool {
	return id != "" && len(id) <= maxBytes && utf8.ValidString(id) && !strings.ContainsFunc(id, unicode.IsControl)
}

// AdminAuditEvents reads up to limit records for tenant in event ID order.
// Start with an empty afterID and pass the last ID to read the next page.
// It uses the transaction in ctx when supplied. A nonpositive limit returns
// no records.
func (s *Store) AdminAuditEvents(ctx context.Context, tenant, afterID string, limit int) ([]authent.AdminAuditEvent, error) {
	if limit <= 0 {
		return nil, nil
	}
	q := s.rebind("SELECT " + adminAuditCols + " FROM " + s.table("admin_audit_events") +
		" WHERE tenant_id = ? AND event_id > ? ORDER BY event_id LIMIT ?")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing admin audit events: %w", err)
	}
	defer rows.Close()
	var out []authent.AdminAuditEvent
	for rows.Next() {
		e, err := scanAdminAuditEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// The optional prefix holds metadata returned in the same SELECT as the event.
func scanAdminAuditEvent(row Row, prefix ...any) (authent.AdminAuditEvent, error) {
	var e authent.AdminAuditEvent
	var at int64
	var resource, details []byte
	if err := row.Scan(append(prefix, &e.Target.Tenant, &e.ID, &e.Version, &at, &e.Action, &e.Actor.Kind, &e.Actor.ID, &e.Actor.Tenant,
		&e.Target.Organization, &resource, &e.Outcome, &e.RequestID, &details)...); err != nil {
		return e, fmt.Errorf("sqlstore: reading admin audit event: %w", err)
	}
	if e.ID == "" { // An empty page still returns its metadata.
		return e, nil
	}
	e.OccurredAt = unixNano(at).UTC()
	e.Target.ResourceID = string(resource)
	if err := json.Unmarshal(details, &e.Details); err != nil {
		return e, fmt.Errorf("sqlstore: decoding admin audit details: %w", err)
	}
	return e, nil
}

// Compare the persisted policy under the mutation's lock. Only fixed field
// names can enter the record, and no setting values are serialized into it.
func changedTenantPolicyFields(old, next []byte) []string {
	type settings struct {
		Policy map[string]json.RawMessage `json:"policy"`
	}
	var before, after settings
	if json.Unmarshal(old, &before) != nil || json.Unmarshal(next, &after) != nil {
		// Core callers can supply opaque settings. Preserve their write and
		// omit the policy details when the settings do not use this format.
		return nil
	}
	var fields []string
	for _, field := range []string{
		"access_token_ttl", "argon2id", "authorization_code_ttl", "breach_failure",
		"device_code_ttl", "email_address_attempts", "email_address_window", "email_change_ttl",
		"email_proof_attempts", "email_proof_ttl", "email_verification_ttl", "http_rate_limits",
		"id_token_ttl", "invitation_ttl", "mfa_ttl", "oauth_client_max_lifetimes",
		"organizations_enabled", "passkey_attestation", "passkey_enabled", "passkey_ttl",
		"password_enabled", "password_failure_window", "password_failures", "password_lockout",
		"password_max_length", "password_min_length", "password_reset_ttl", "password_sign_up",
		"password_webauthn_discoverable", "password_webauthn_user_verification", "reauthentication", "reauthentication_window",
		"refresh_enabled", "refresh_grant_ttl", "remembered_device_ttl", "require_breach_check",
		"require_mfa", "require_verified_email", "reset_compromised", "social_sign_up",
		"social_ttl", "step_up_attempts", "totp_enabled",
	} {
		if !bytes.Equal(before.Policy[field], after.Policy[field]) {
			fields = append(fields, field)
		}
	}
	return fields
}

func changedAuditFields(before, after map[string]json.RawMessage, allowlist ...string) []string {
	var fields []string
	for _, name := range allowlist {
		if !bytes.Equal(before[name], after[name]) {
			fields = append(fields, name)
		}
	}
	return fields
}

func organizationAuditDetails(old, next []byte) authent.AdminAuditDetails {
	before, after := auditSettings(old), auditSettings(next)
	details := authent.AdminAuditDetails{ChangedPolicyFields: changedAuditFields(before, after, "join_role", "provider", "require_mfa", "require_provider", "saml")}
	oldCertificates := certificateFingerprints(before["saml"])
	newCertificates := certificateFingerprints(after["saml"])
	if !slices.Equal(oldCertificates, newCertificates) {
		details.OldCertificateFingerprints, details.NewCertificateFingerprints = oldCertificates, newCertificates
	}
	return details
}

func auditSettings(data []byte) map[string]json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return nil
	}
	return fields
}

func certificateFingerprints(data []byte) []string {
	var cfg struct {
		Certificates [][]byte `json:"certificates"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return nil
	}
	var hashes []string
	for _, der := range cfg.Certificates {
		hashes = append(hashes, fmt.Sprintf("%x", sha256.Sum256(der)))
	}
	slices.Sort(hashes)
	return hashes
}

func auditRole(tuples []rebac.Tuple, ranks []string) string {
	if role := core.BestRole(tuples, ranks); role != "" {
		return role
	}
	// Keep a role that was removed from the policy but is still stored.
	var role string
	for _, tuple := range tuples {
		if role == "" || tuple.Relation < role {
			role = tuple.Relation
		}
	}
	return role
}

func (s *Store) auditMembership(ctx context.Context, tx Connection, tenant, org, user string, before, after []rebac.Tuple, rev rebac.Revision) error {
	ranks := core.AdminOperationFrom(ctx).Roles
	oldRole, newRole := auditRole(before, ranks), auditRole(after, ranks)
	oldRoles, newRoles := membershipRoles(before), membershipRoles(after)
	if oldRole == newRole && slices.Equal(oldRoles, newRoles) {
		return nil
	}
	return s.auditChange(ctx, tx, authent.AdminChangeMembership, tenant, org, user, authent.AdminAuditDetails{
		OldRole: oldRole, NewRole: newRole, OldRoles: oldRoles, NewRoles: newRoles, Revision: rev,
	})
}

func membershipRoles(tuples []rebac.Tuple) []string {
	roles := make([]string, 0, len(tuples))
	for _, tuple := range tuples {
		roles = append(roles, tuple.Relation)
	}
	slices.Sort(roles)
	return slices.Compact(roles)
}

// RecordAdminLogoutDelivery records the result of an administrative notification
// attempt after the local write committed. The relying party's HTTP response
// indicates delivery only.
func (s *Store) RecordAdminLogoutDelivery(ctx context.Context, tenant, subject, client string, delivered bool) error {
	op := core.AdminOperationFrom(ctx)
	if op.ID == "" || op.Origin != "support" {
		return fmt.Errorf("sqlstore: missing admin logout attribution")
	}
	outcome := authent.AdminAuditFailed
	if delivered {
		outcome = authent.AdminAuditSucceeded
	}
	return s.inTx(WithConnection(ctx, nil), func(ctx context.Context, tx Connection) error {
		return s.writeAdminAudit(ctx, tx, authent.AdminNotifyLogout,
			authent.AdminAuditTarget{Tenant: tenant, ResourceID: subject}, outcome,
			&authent.AdminAuditDetails{OperationID: op.ID, Origin: op.Origin, RelatedID: client, LogoutJobID: op.RelatedID})
	})
}

// RecordAdminSessionRevocation records a revocation observed in a separate
// session store. There is no shared transaction across the two stores.
func (s *Store) RecordAdminSessionRevocation(ctx context.Context, tenant, subject string) error {
	op := core.AdminOperationFrom(ctx)
	if op.ID == "" || op.Origin != "support" {
		return fmt.Errorf("sqlstore: missing admin session revocation attribution")
	}
	action := authent.AdminRevokeUserSessions
	if op.Action == string(authent.AdminRevokeUserSession) {
		action = authent.AdminRevokeUserSession
	} else {
		op.ResourceID = ""
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		return s.auditChange(ctx, tx, action, tenant, "", subject, authent.AdminAuditDetails{RelatedID: op.ResourceID})
	})
}
