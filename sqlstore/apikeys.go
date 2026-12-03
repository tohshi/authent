package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

func (s *Store) apiKeySchema() []string {
	text := s.pick(`TEXT COLLATE "C"`, "VARBINARY(255)", "TEXT")
	return s.createTable("api_keys", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"key_id " + s.pick(`TEXT COLLATE "C"`, "VARBINARY(64)", "TEXT") + " NOT NULL",
		"owner_type " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"owner_id " + text + " NOT NULL",
		"secret_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"expires_at BIGINT NOT NULL",
		"revoked_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, key_id)",
	}, map[string]string{"api_keys_owner_idx": "tenant_id, owner_type, owner_id"})
}

const apiKeyCols = "key_id, owner_type, owner_id, secret_hash, data, created_at, expires_at, revoked_at"

func scanAPIKey(row Row) (core.APIKey, error) {
	var k core.APIKey
	var created, expires, revoked int64
	err := row.Scan(&k.ID, &k.OwnerType, &k.OwnerID, &k.SecretHash, &k.Data, &created, &expires, &revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.APIKey{}, core.ErrNotFound
	case err != nil:
		return core.APIKey{}, fmt.Errorf("sqlstore: reading API key: %w", err)
	}
	k.CreatedAt, k.ExpiresAt = unixNano(created), unixNano(expires)
	if revoked != 0 {
		k.RevokedAt = unixNano(revoked)
	}
	return k, nil
}

func (s *Store) CreateAPIKey(ctx context.Context, tenant string, k core.APIKey) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		switch k.OwnerType {
		case core.UserType:
			u, err := s.lockIdentity(ctx, tx, tenant, k.OwnerID)
			if err != nil {
				return err
			}
			if u.ID != k.OwnerID {
				return core.ErrNotFound
			}
		case core.OrganizationType:
			if _, err := s.lockOrganization(ctx, tx, tenant, k.OwnerID, false); err != nil {
				return err
			}
		default:
			return core.ErrNotFound
		}
		switch _, err := s.apiKey(ctx, tx, tenant, k.ID); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		q := s.rebind("INSERT INTO " + s.table("api_keys") + " (tenant_id, " + apiKeyCols + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)")
		if _, err := tx.ExecContext(ctx, q, tenant, k.ID, k.OwnerType, k.OwnerID, k.SecretHash, nonNil(k.Data),
			k.CreatedAt.UnixNano(), k.ExpiresAt.UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: creating API key: %w", err)
		}
		return s.auditChange(ctx, tx, authent.AdminIssueAPIKey, tenant, apiKeyOrganization(k), k.ID, authent.AdminAuditDetails{RelatedID: k.OwnerID})
	})
}

func (s *Store) apiKey(ctx context.Context, db Connection, tenant, id string) (core.APIKey, error) {
	q := s.rebind("SELECT " + apiKeyCols + " FROM " + s.table("api_keys") + " WHERE tenant_id = ? AND key_id = ?")
	k, err := scanAPIKey(db.QueryRowContext(ctx, q, tenant, id))
	if err == nil && k.ID != id {
		return core.APIKey{}, core.ErrNotFound
	}
	return k, err
}

func (s *Store) APIKey(ctx context.Context, tenant, id string) (core.APIKey, error) {
	return s.apiKey(ctx, s.conn(ctx), tenant, id)
}

func (s *Store) APIKeys(ctx context.Context, tenant, ownerType, ownerID string) ([]core.APIKey, error) {
	q := s.rebind("SELECT " + apiKeyCols + " FROM " + s.table("api_keys") +
		" WHERE tenant_id = ? AND owner_type = ? AND owner_id = ? ORDER BY created_at, key_id")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, ownerType, ownerID)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing API keys: %w", err)
	}
	defer rows.Close()
	var out []core.APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		if k.OwnerType == ownerType && k.OwnerID == ownerID {
			out = append(out, k)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing API keys: %w", err)
	}
	return out, nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, tenant, id string, at time.Time) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		k, err := s.apiKey(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		q := s.rebind("UPDATE " + s.table("api_keys") + " SET revoked_at = ? WHERE tenant_id = ? AND key_id = ? AND revoked_at = 0")
		result, err := tx.ExecContext(ctx, q, at.UnixNano(), tenant, id)
		if err != nil {
			return fmt.Errorf("sqlstore: revoking API key: %w", err)
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return s.auditChange(ctx, tx, authent.AdminRevokeAPIKey, tenant, apiKeyOrganization(k), k.ID, authent.AdminAuditDetails{RelatedID: k.OwnerID})
	})
}

// deleteAPIKeys deletes the keys of an owner in tx.
func (s *Store) deleteAPIKeys(ctx context.Context, tx Connection, tenant, ownerType, ownerID string) error {
	q := s.rebind("DELETE FROM " + s.table("api_keys") + " WHERE tenant_id = ? AND owner_type = ? AND owner_id = ?")
	if _, err := tx.ExecContext(ctx, q, tenant, ownerType, ownerID); err != nil {
		return fmt.Errorf("sqlstore: deleting API keys: %w", err)
	}
	return nil
}

func apiKeyOrganization(k core.APIKey) string {
	if k.OwnerType == core.OrganizationType {
		return k.OwnerID
	}
	return ""
}
