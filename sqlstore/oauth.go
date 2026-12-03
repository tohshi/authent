package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

func (s *Store) oauthSchema() []string {
	return s.createTable("oauth", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"kind " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"record_key " + s.pick("TEXT", "VARBINARY(128)", "TEXT") + " NOT NULL",
		"subject " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"version BIGINT NOT NULL",
		"expires_at BIGINT NOT NULL",
		"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"PRIMARY KEY (tenant_id, kind, record_key)",
	}, map[string]string{"oauth_subject_idx": "tenant_id, subject", "oauth_expires_idx": "expires_at"})
}

func (s *Store) OAuth(ctx context.Context, tenant, kind, key string) (core.OAuthRecord, error) {
	r := core.OAuthRecord{Kind: kind, Key: key}
	var expires int64
	q := s.rebind("SELECT subject, version, expires_at, data FROM " + s.table("oauth") + " WHERE tenant_id = ? AND kind = ? AND record_key = ?")
	err := s.conn(ctx).QueryRowContext(ctx, q, tenant, kind, key).Scan(&r.Subject, &r.Version, &expires, &r.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return core.OAuthRecord{}, core.ErrNotFound
	}
	if expires != 0 {
		r.ExpiresAt = time.Unix(0, expires)
	}
	return r, err
}

func (s *Store) WriteOAuth(ctx context.Context, tenant string, r core.OAuthRecord) error {
	change := core.ProviderTokenChangeFrom(ctx)
	admin := oauthAdminOperation(ctx, r.Kind)
	kind := oauthAccountEvent(ctx, r)
	eventSubject := r.Subject
	if r.Kind == "device" && core.DeviceConsent(ctx) != "" {
		kind, eventSubject = core.AccountOAuthConsented, core.DeviceConsent(ctx)
	}
	if admin.Action == "" && kind == "" && change.Link == nil && change.Legacy == nil && (r.Version != 0 || r.Subject == "" && s.dialect != MySQL) {
		return s.writeOAuth(ctx, s.conn(ctx), tenant, r)
	}
	// Serialize new subject-owned rows against deletion of the identity.
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if r.Version == 0 && r.Subject != "" || change.Link != nil || r.Kind == "device" && eventSubject != "" {
			i, err := s.lockIdentity(ctx, tx, tenant, eventSubject)
			if err != nil {
				return err
			}
			if i.Disabled {
				return core.ErrNotFound
			}
		}
		if link := change.Link; link != nil {
			user, err := s.lookUpLink(ctx, tx, tenant, link.Issuer, link.Subject, true)
			if err != nil {
				return err
			}
			if user != r.Subject {
				return core.ErrNotFound
			}
		}
		if err := s.writeOAuth(ctx, tx, tenant, r); err != nil {
			return err
		}
		if change.Legacy != nil {
			legacy := *change.Legacy
			cas := core.WithProviderTokenChange(ctx, core.ProviderTokenChange{Expected: legacy.Data})
			legacy.Data = nil
			if err := s.writeOAuth(cas, tx, tenant, legacy); err != nil {
				return err
			}
		}
		if kind != "" {
			if err := s.writeAccountEvent(ctx, tx, tenant, eventSubject, kind, ""); err != nil {
				return err
			}
		}
		if admin.Action == "" {
			return nil
		}
		action := authent.AdminAuditAction(admin.Action)
		details := authent.AdminAuditDetails{ChangedPolicyFields: admin.PolicyFields, RelatedID: admin.RelatedID,
			GrantsAndConsentInvalidated: action == authent.AdminReplaceOAuthClient || action == authent.AdminDeleteOAuthClient || admin.GrantsAndConsentInvalidated}
		if action == authent.AdminQueueLogout {
			details.LogoutJobID = r.Key
		}
		if err := s.auditChange(ctx, tx, action, tenant, "", admin.ResourceID, details); err != nil {
			return err
		}
		if action == authent.AdminActivateSigningKey && admin.RelatedID != "" {
			return s.auditChange(ctx, tx, authent.AdminRetireSigningKey, tenant, "", admin.RelatedID, authent.AdminAuditDetails{RelatedID: admin.ResourceID})
		}
		return nil
	})
	if err != nil && r.Version == 0 && s.dialect == MySQL && !errors.Is(err, core.ErrNotFound) {
		// A plain insert makes duplicate detection independent of the
		// connection's CLIENT_FOUND_ROWS setting.
		q := s.rebind("SELECT version FROM " + s.table("oauth") + " WHERE tenant_id = ? AND kind = ? AND record_key = ? FOR SHARE")
		var v int64
		if lookupErr := s.conn(ctx).QueryRowContext(ctx, q, tenant, r.Kind, r.Key).Scan(&v); lookupErr == nil {
			return core.ErrOAuthChanged
		}
	}
	return err
}

func oauthAccountEvent(ctx context.Context, r core.OAuthRecord) core.AccountEventType {
	if r.Subject == "" {
		return ""
	}
	switch {
	case r.Data == nil && (r.Kind == "grant" || r.Kind == "consent"):
		return core.AccountOAuthRevoked
	case r.Version == 0 && (r.Kind == "consent" || r.Kind == "code" && core.ConsentEvent(ctx)):
		return core.AccountOAuthConsented
	default:
		return ""
	}
}

func (s *Store) writeOAuth(ctx context.Context, tx Connection, tenant string, r core.OAuthRecord) error {
	table := s.table("oauth")
	where := " WHERE tenant_id = ? AND kind = ? AND record_key = ? AND subject = ? AND version = ?"
	args := []any{tenant, r.Kind, r.Key, r.Subject, r.Version}
	if expected := core.OAuthExpectedData(ctx); expected != nil {
		where += " AND data = ?"
		args = append(args, expected)
	}
	var expires int64
	if !r.ExpiresAt.IsZero() {
		expires = r.ExpiresAt.UnixNano()
	}
	var result sql.Result
	var err error
	switch {
	case r.Data == nil:
		result, err = tx.ExecContext(ctx, s.rebind("DELETE FROM "+table+where), args...)
	case r.Version == 0:
		q := "INSERT INTO " + table + " (tenant_id, kind, record_key, subject, version, expires_at, data) VALUES (?,?,?,?,1,?,?)"
		if s.dialect != MySQL {
			q += " ON CONFLICT (tenant_id, kind, record_key) DO NOTHING"
		}
		result, err = tx.ExecContext(ctx, s.rebind(q), tenant, r.Kind, r.Key, r.Subject, expires, r.Data)
	default:
		q := "UPDATE " + table + " SET version = version+1, expires_at = ?, data = ?" + where
		result, err = tx.ExecContext(ctx, s.rebind(q), append([]any{expires, r.Data}, args...)...)
	}
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return core.ErrOAuthChanged
	}
	return err
}

func oauthAdminOperation(ctx context.Context, kind string) core.AdminOperation {
	op := core.AdminOperationFrom(ctx)
	action := authent.AdminAuditAction(op.Action)
	switch {
	case kind == "client" && (action == authent.AdminCreateOAuthClient || action == authent.AdminReplaceOAuthClient || action == authent.AdminUpdateOAuthClient || action == authent.AdminDeleteOAuthClient):
		return op
	case kind == "logout_job" && action == authent.AdminQueueLogout:
		op.RelatedID = ""
		return op
	case kind == "keys" && (action == authent.AdminStageSigningKey || action == authent.AdminActivateSigningKey || action == authent.AdminRemoveSigningKey):
		return op
	case kind == "initial_token" && (action == authent.AdminIssueRegistrationToken || action == authent.AdminConsumeRegistrationToken):
		return op
	}
	return core.AdminOperation{}
}
