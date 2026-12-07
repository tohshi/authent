package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

const tenantCols = "tenant_id, domain, disabled, settings"

func domainArg(domain string) any {
	if domain == "" {
		return nil
	}
	return domain
}

func (s *Store) CreateTenant(ctx context.Context, t core.Tenant) error {
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		// Look first, so that a taken ID or domain is reported cleanly,
		// before PostgreSQL would abort the transaction on a unique
		// violation.
		taken, err := s.tenantTaken(ctx, tx, false, t, true)
		if err != nil {
			return err
		}
		if taken {
			return core.ErrExists
		}
		q := s.rebind("INSERT INTO " + s.table("tenants") + " (" + tenantCols + ", updated_at) VALUES (?, ?, ?, ?, ?)")
		if _, err := tx.ExecContext(ctx, q, t.ID, domainArg(t.Domain), t.Disabled, nonNil(t.Settings), s.now().UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: creating tenant: %w", err)
		}
		return nil
	})
	if err != nil && !errors.Is(err, core.ErrExists) {
		// A racing creation makes the insert fail with a unique
		// violation, which drivers report differently. Once the failed
		// work is rolled back, a fresh read tells.
		if taken, lookErr := s.tenantTaken(ctx, s.conn(ctx), true, t, true); lookErr == nil && taken {
			return core.ErrExists
		}
	}
	return err
}

// tenantTaken reports whether a tenant other than t has the domain of t,
// or, if byID, whether a tenant has the ID of t. latest makes it a
// locking read, which sees rows committed after the transaction's
// snapshot.
func (s *Store) tenantTaken(ctx context.Context, tx Connection, latest bool, t core.Tenant, byID bool) (bool, error) {
	q := "SELECT tenant_id, domain FROM " + s.table("tenants") + " WHERE tenant_id = ? OR domain = ?"
	if latest && s.dialect != SQLite {
		q += " FOR SHARE"
	}
	rows, err := tx.QueryContext(ctx, s.rebind(q), t.ID, domainArg(t.Domain))
	if err != nil {
		return false, fmt.Errorf("sqlstore: looking up tenant: %w", err)
	}
	defer rows.Close()
	taken := false
	for rows.Next() {
		var id string
		var domain sql.NullString
		if err := rows.Scan(&id, &domain); err != nil {
			return false, fmt.Errorf("sqlstore: looking up tenant: %w", err)
		}
		sameDomain := t.Domain != "" && domain.String == t.Domain && id != t.ID
		taken = taken || sameDomain || byID && id == t.ID
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("sqlstore: looking up tenant: %w", err)
	}
	return taken, nil
}

func (s *Store) Tenant(ctx context.Context, id string) (core.Tenant, error) {
	q := s.rebind("SELECT " + tenantCols + " FROM " + s.table("tenants") + " WHERE tenant_id = ?")
	t, err := scanTenant(s.conn(ctx).QueryRowContext(ctx, q, id))
	if err == nil && t.ID != id {
		return core.Tenant{}, core.ErrNotFound
	}
	return t, err
}

func (s *Store) TenantByDomain(ctx context.Context, domain string) (core.Tenant, error) {
	if domain == "" {
		return core.Tenant{}, core.ErrNotFound
	}
	q := s.rebind("SELECT " + tenantCols + " FROM " + s.table("tenants") + " WHERE domain = ?")
	t, err := scanTenant(s.conn(ctx).QueryRowContext(ctx, q, domain))
	if err == nil && t.Domain != domain {
		return core.Tenant{}, core.ErrNotFound
	}
	return t, err
}

func scanTenant(row Row) (core.Tenant, error) {
	var t core.Tenant
	var domain sql.NullString
	err := row.Scan(&t.ID, &domain, &t.Disabled, &t.Settings)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Tenant{}, core.ErrNotFound
	case err != nil:
		return core.Tenant{}, fmt.Errorf("sqlstore: reading tenant: %w", err)
	}
	t.Domain = domain.String
	return t, nil
}

func (s *Store) UpdateTenant(ctx context.Context, t core.Tenant) error {
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := "SELECT " + tenantCols + " FROM " + s.table("tenants") + " WHERE tenant_id = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		old, err := scanTenant(tx.QueryRowContext(ctx, s.rebind(q), t.ID))
		if err != nil {
			return err
		}
		if old.ID != t.ID {
			return core.ErrNotFound
		}
		taken, err := s.tenantTaken(ctx, tx, false, t, false)
		if err != nil {
			return err
		}
		if taken {
			return core.ErrExists
		}
		// MySQL counts only changed rows, so the count of an update with
		// the stored values is 0; the read above found the row.
		q = s.rebind("UPDATE " + s.table("tenants") + " SET domain = ?, disabled = ?, settings = ?, updated_at = ? WHERE tenant_id = ?")
		if _, err := tx.ExecContext(ctx, q, domainArg(t.Domain), t.Disabled, nonNil(t.Settings), s.now().UnixNano(), t.ID); err != nil {
			return fmt.Errorf("sqlstore: updating tenant: %w", err)
		}
		details := authent.AdminAuditDetails{
			ChangedPolicyFields: changedTenantPolicyFields(old.Settings, t.Settings),
			ChangedSettingsFields: changedAuditFields(auditSettings(old.Settings), auditSettings(t.Settings),
				"absolute_timeout", "adaptive_mfa", "client_metadata_documents", "client_registration", "consent_url", "device_url", "idle_timeout",
				"issuer", "login_url", "name", "oauth_resources", "origins", "passwordless", "providers", "remember_device", "require_challenge", "rp_id"),
		}
		if old.Disabled != t.Disabled {
			details.ChangedSettingsFields = append(details.ChangedSettingsFields, "disabled")
		}
		if old.Domain != t.Domain {
			details.ChangedSettingsFields = append(details.ChangedSettingsFields, "domain")
		}
		return s.auditChange(ctx, tx, authent.AdminUpdateTenantSettings, t.ID, "", t.ID, details)
	})
	if err != nil && !errors.Is(err, core.ErrExists) && !errors.Is(err, core.ErrNotFound) {
		if taken, lookErr := s.tenantTaken(ctx, s.conn(ctx), true, t, false); lookErr == nil && taken {
			return core.ErrExists
		}
	}
	return err
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
