package sqlstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

const adminAuditCols = "tenant_id, event_id, version, occurred_at, action, actor_kind, actor_id, organization_id, resource_id, outcome, request_id, details"

func (s *Store) adminAuditSchema() []string {
	return s.createTable("admin_audit_events", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"event_id " + s.pick("TEXT", "VARBINARY(36)", "TEXT") + " NOT NULL",
		"version INTEGER NOT NULL",
		"occurred_at BIGINT NOT NULL",
		"action " + s.pick("TEXT", "VARBINARY(32)", "TEXT") + " NOT NULL",
		"actor_kind " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"actor_id " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"organization_id " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"resource_id " + s.pick("BYTEA", "VARBINARY(255)", "BLOB") + " NOT NULL",
		"outcome " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"request_id " + s.pick("TEXT", "VARBINARY(128)", "TEXT") + " NOT NULL",
		"details " + s.pick("BYTEA", "BLOB", "BLOB") + " NOT NULL",
		"PRIMARY KEY (tenant_id, event_id)",
	}, nil)
}

func (s *Store) writeAdminAudit(ctx context.Context, conn Connection, action authent.AdminAuditAction, target authent.AdminAuditTarget, outcome authent.AdminAuditOutcome, details *authent.AdminAuditDetails) error {
	actor, requestID := authent.AdminActorFrom(ctx)
	data, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("sqlstore: encoding admin audit details: %w", err)
	}
	q := s.rebind("INSERT INTO " + s.table("admin_audit_events") + " (" + adminAuditCols + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
	if _, err := conn.ExecContext(ctx, q, target.Tenant, core.NewUUIDv7(), 1, s.now().UnixNano(), string(action),
		string(actor.Kind), actor.ID, target.Organization, []byte(target.ResourceID), string(outcome), requestID, data); err != nil {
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
	switch action {
	case authent.AdminUpdateTenantSettings:
		if target.ResourceID != target.Tenant {
			return fmt.Errorf("sqlstore: invalid tenant audit target")
		}
	case authent.AdminRemoveUserFactors:
	default:
		return fmt.Errorf("sqlstore: invalid admin audit action")
	}
	if !validAuditTargetID(target.Tenant, 64) || !validAuditTargetID(target.ResourceID, 255) ||
		target.Organization != "" && !validAuditTargetID(target.Organization, 255) {
		return fmt.Errorf("sqlstore: invalid admin audit target ID")
	}
	return s.writeAdminAudit(ctx, s.db, action, target, outcome, nil)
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
		var e authent.AdminAuditEvent
		var at int64
		var resource, details []byte
		if err := rows.Scan(&e.Target.Tenant, &e.ID, &e.Version, &at, &e.Action, &e.Actor.Kind, &e.Actor.ID,
			&e.Target.Organization, &resource, &e.Outcome, &e.RequestID, &details); err != nil {
			return nil, fmt.Errorf("sqlstore: reading admin audit event: %w", err)
		}
		e.OccurredAt = unixNano(at).UTC()
		e.Target.ResourceID = string(resource)
		if err := json.Unmarshal(details, &e.Details); err != nil {
			return nil, fmt.Errorf("sqlstore: decoding admin audit details: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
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
		"access_token_ttl", "email_change_ttl", "email_verification_ttl", "id_token_ttl",
		"invitation_ttl", "mfa_ttl", "organizations_enabled", "passkey_attestation",
		"passkey_enabled", "passkey_ttl", "password_enabled", "password_max_length",
		"password_min_length", "password_reset_ttl", "password_sign_up", "reauthentication_window",
		"refresh_enabled", "refresh_grant_ttl", "require_breach_check", "require_mfa",
		"require_verified_email", "social_sign_up", "social_ttl", "step_up_attempts", "totp_enabled",
	} {
		if !bytes.Equal(before.Policy[field], after.Policy[field]) {
			fields = append(fields, field)
		}
	}
	return fields
}
