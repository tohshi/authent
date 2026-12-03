package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

func (s *Store) scimSchema() []string {
	id := s.pick(`TEXT COLLATE "C"`, "VARBINARY(64)", "TEXT")
	out := s.createTable("scim_connections", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"conn_id " + id + " NOT NULL",
		"org_id " + id + " NOT NULL",
		"token_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"settings " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, conn_id)",
		"UNIQUE (tenant_id, token_hash)",
	}, map[string]string{"scim_connections_org_idx": "tenant_id, org_id"})
	text := s.pick(`TEXT COLLATE "C"`, "VARBINARY(1024)", "TEXT")
	return append(out, s.createTable("scim_resources", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"conn_id " + id + " NOT NULL",
		"resource_type " + s.pick("TEXT", "VARBINARY(16)", "TEXT") + " NOT NULL",
		"resource_id " + s.pick(`TEXT COLLATE "C"`, "VARBINARY(255)", "TEXT") + " NOT NULL",
		"external_id " + text + " NOT NULL",
		"name " + text + " NOT NULL",
		"data " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"version BIGINT NOT NULL",
		"created_at BIGINT NOT NULL",
		"updated_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, conn_id, resource_type, resource_id)",
	}, map[string]string{
		"scim_resources_name_idx":     "tenant_id, conn_id, resource_type, name",
		"scim_resources_external_idx": "tenant_id, conn_id, resource_type, external_id",
		"scim_resources_id_idx":       "tenant_id, resource_type, resource_id",
	})...)
}

const scimConnCols = "conn_id, org_id, token_hash, settings, created_at"

func scanSCIMConnection(row Row) (core.SCIMConnection, error) {
	var c core.SCIMConnection
	var created int64
	err := row.Scan(&c.ID, &c.Organization, &c.TokenHash, &c.Settings, &created)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.SCIMConnection{}, core.ErrNotFound
	case err != nil:
		return core.SCIMConnection{}, fmt.Errorf("sqlstore: reading SCIM connection: %w", err)
	}
	c.CreatedAt = unixNano(created)
	return c, nil
}

func (s *Store) CreateSCIMConnection(ctx context.Context, tenant string, c core.SCIMConnection) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := s.lockOrganization(ctx, tx, tenant, c.Organization, false); err != nil {
			return err
		}
		q := "SELECT " + scimConnCols + " FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND (conn_id = ? OR token_hash = ?)"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		switch _, err := scanSCIMConnection(tx.QueryRowContext(ctx, s.rebind(q), tenant, c.ID, c.TokenHash)); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		q = s.rebind("INSERT INTO " + s.table("scim_connections") + " (tenant_id, " + scimConnCols + ") VALUES (?, ?, ?, ?, ?, ?)")
		if _, err := tx.ExecContext(ctx, q, tenant, c.ID, c.Organization, c.TokenHash, nonNil(c.Settings), c.CreatedAt.UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: creating SCIM connection: %w", err)
		}
		return s.auditChange(ctx, tx, authent.AdminCreateSCIMConnection, tenant, c.Organization, c.ID, authent.AdminAuditDetails{ConnectionID: c.ID, ChangedPolicyFields: scimPolicyFields(nil, c.Settings)})
	})
}

// lockSCIMConnection reads connection id, locking it like
// lockOrganization.
func (s *Store) lockSCIMConnection(ctx context.Context, tx Connection, tenant, id string, update bool) (core.SCIMConnection, error) {
	q := "SELECT " + scimConnCols + " FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND conn_id = ?"
	switch {
	case s.dialect == SQLite:
	case update:
		q += " FOR UPDATE"
	default:
		q += " FOR SHARE"
	}
	c, err := scanSCIMConnection(tx.QueryRowContext(ctx, s.rebind(q), tenant, id))
	if err == nil && c.ID != id {
		return core.SCIMConnection{}, core.ErrNotFound
	}
	return c, err
}

func (s *Store) SCIMConnection(ctx context.Context, tenant, id string) (core.SCIMConnection, error) {
	q := s.rebind("SELECT " + scimConnCols + " FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND conn_id = ?")
	c, err := scanSCIMConnection(s.conn(ctx).QueryRowContext(ctx, q, tenant, id))
	if err == nil && c.ID != id {
		return core.SCIMConnection{}, core.ErrNotFound
	}
	return c, err
}

func (s *Store) SCIMConnectionByToken(ctx context.Context, tenant, hash string) (core.SCIMConnection, error) {
	q := s.rebind("SELECT " + scimConnCols + " FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND token_hash = ?")
	c, err := scanSCIMConnection(s.conn(ctx).QueryRowContext(ctx, q, tenant, hash))
	if err == nil && c.TokenHash != hash {
		return core.SCIMConnection{}, core.ErrNotFound
	}
	return c, err
}

func (s *Store) SCIMConnections(ctx context.Context, tenant, org string) ([]core.SCIMConnection, error) {
	q := s.rebind("SELECT " + scimConnCols + " FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND org_id = ? ORDER BY created_at, conn_id")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, org)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing SCIM connections: %w", err)
	}
	defer rows.Close()
	var out []core.SCIMConnection
	for rows.Next() {
		c, err := scanSCIMConnection(rows)
		if err != nil {
			return nil, err
		}
		if c.Organization == org {
			out = append(out, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing SCIM connections: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateSCIMConnection(ctx context.Context, tenant string, c core.SCIMConnection) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		previous, err := s.lockSCIMConnection(ctx, tx, tenant, c.ID, true)
		if err != nil {
			return err
		}
		action := authent.AdminUpdateSCIMConnection
		switch authent.AdminAuditAction(core.AdminOperationFrom(ctx).Action) {
		case authent.AdminUpdateSCIMConnection:
			c.TokenHash = previous.TokenHash
		case authent.AdminRotateSCIMToken:
			action = authent.AdminRotateSCIMToken
			c.Settings = previous.Settings
		}
		q := s.rebind("SELECT conn_id FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND token_hash = ? AND conn_id <> ?")
		var other string
		switch err := tx.QueryRowContext(ctx, q, tenant, c.TokenHash, c.ID).Scan(&other); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("sqlstore: looking up SCIM token: %w", err)
		}
		q = s.rebind("UPDATE " + s.table("scim_connections") + " SET token_hash = ?, settings = ? WHERE tenant_id = ? AND conn_id = ?")
		if _, err := tx.ExecContext(ctx, q, c.TokenHash, nonNil(c.Settings), tenant, c.ID); err != nil {
			return fmt.Errorf("sqlstore: updating SCIM connection: %w", err)
		}
		return s.auditChange(ctx, tx, action, tenant, previous.Organization, c.ID, authent.AdminAuditDetails{ConnectionID: c.ID, ChangedPolicyFields: scimPolicyFields(previous.Settings, c.Settings)})
	})
}

func (s *Store) DeleteSCIMConnection(ctx context.Context, tenant, id string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		c, err := s.lockSCIMConnection(ctx, tx, tenant, id, true)
		if err != nil {
			return err
		}
		if err := s.deleteSCIMConnection(ctx, tx, tenant, "conn_id", id); err != nil {
			return err
		}
		return s.auditChange(ctx, tx, authent.AdminDeleteSCIMConnection, tenant, c.Organization, id, authent.AdminAuditDetails{ConnectionID: id})
	})
}

// deleteSCIMConnection deletes the connections whose column col is
// value, and their resources.
func (s *Store) deleteSCIMConnection(ctx context.Context, tx Connection, tenant, col, value string) error {
	q := s.rebind("DELETE FROM " + s.table("scim_resources") + " WHERE tenant_id = ? AND conn_id IN (SELECT conn_id FROM " +
		s.table("scim_connections") + " WHERE tenant_id = ? AND " + col + " = ?)")
	if _, err := tx.ExecContext(ctx, q, tenant, tenant, value); err != nil {
		return fmt.Errorf("sqlstore: deleting SCIM resources: %w", err)
	}
	q = s.rebind("DELETE FROM " + s.table("scim_connections") + " WHERE tenant_id = ? AND " + col + " = ?")
	if _, err := tx.ExecContext(ctx, q, tenant, value); err != nil {
		return fmt.Errorf("sqlstore: deleting SCIM connections: %w", err)
	}
	return nil
}

const scimResourceCols = "conn_id, resource_type, resource_id, external_id, name, data, version, created_at, updated_at"

func scanSCIMResource(row Row) (core.SCIMResource, error) {
	var r core.SCIMResource
	var created, updated int64
	err := row.Scan(&r.Connection, &r.Type, &r.ID, &r.ExternalID, &r.Name, &r.Data, &r.Version, &created, &updated)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.SCIMResource{}, core.ErrNotFound
	case err != nil:
		return core.SCIMResource{}, fmt.Errorf("sqlstore: reading SCIM resource: %w", err)
	}
	r.CreatedAt, r.UpdatedAt = unixNano(created), unixNano(updated)
	return r, nil
}

func (s *Store) PutSCIMResource(ctx context.Context, tenant string, r core.SCIMResource) (int64, error) {
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		c, err := s.lockSCIMConnection(ctx, tx, tenant, r.Connection, false)
		if err != nil {
			return err
		}
		if r.Type == core.SCIMUser {
			u, err := s.lockIdentity(ctx, tx, tenant, r.ID)
			if err != nil {
				return err
			}
			if u.ID != r.ID {
				return core.ErrNotFound
			}
		}
		q := "SELECT " + scimResourceCols + " FROM " + s.table("scim_resources") + " WHERE tenant_id = ? AND conn_id = ? AND resource_type = ? AND resource_id = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		old, err := scanSCIMResource(tx.QueryRowContext(ctx, s.rebind(q), tenant, r.Connection, r.Type, r.ID))
		switch {
		case err == nil && r.Version == 0:
			return core.ErrExists
		case err == nil && old.Version != r.Version, errors.Is(err, core.ErrNotFound) && r.Version != 0:
			return core.ErrChanged
		case err == nil:
			q = s.rebind("UPDATE " + s.table("scim_resources") + " SET external_id = ?, name = ?, data = ?, version = ?, updated_at = ?" +
				" WHERE tenant_id = ? AND conn_id = ? AND resource_type = ? AND resource_id = ?")
			_, err = tx.ExecContext(ctx, q, r.ExternalID, r.Name, nonNil(r.Data), r.Version+1, r.UpdatedAt.UnixNano(), tenant, r.Connection, r.Type, r.ID)
		case errors.Is(err, core.ErrNotFound):
			q = s.rebind("INSERT INTO " + s.table("scim_resources") + " (tenant_id, " + scimResourceCols + ") VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)")
			_, err = tx.ExecContext(ctx, q, tenant, r.Connection, r.Type, r.ID, r.ExternalID, r.Name, nonNil(r.Data), r.CreatedAt.UnixNano(), r.UpdatedAt.UnixNano())
		default:
			return err
		}
		if err != nil {
			return fmt.Errorf("sqlstore: writing SCIM resource: %w", err)
		}
		action := authent.AdminUpdateSCIMGroup
		switch {
		case r.Type == core.SCIMUser && r.Version == 0:
			action = authent.AdminCreateSCIMUser
		case r.Type == core.SCIMUser && scimActive(old.Data) && !scimActive(r.Data):
			action = authent.AdminDeactivateSCIMUser
		case r.Type == core.SCIMUser:
			action = authent.AdminUpdateSCIMUser
		case r.Version == 0:
			action = authent.AdminCreateSCIMGroup
		}
		return s.auditChange(ctx, tx, action, tenant, c.Organization, r.ID, authent.AdminAuditDetails{ConnectionID: c.ID})
	})
	if err != nil {
		if r.Version == 0 && !errors.Is(err, core.ErrNotFound) && !errors.Is(err, core.ErrExists) {
			// A racing creation fails with a unique violation.
			if _, lookErr := s.SCIMResource(ctx, tenant, r.Connection, r.Type, r.ID); lookErr == nil {
				return 0, core.ErrExists
			}
		}
		return 0, err
	}
	return r.Version + 1, nil
}

func (s *Store) SCIMResource(ctx context.Context, tenant, conn, typ, id string) (core.SCIMResource, error) {
	q := s.rebind("SELECT " + scimResourceCols + " FROM " + s.table("scim_resources") + " WHERE tenant_id = ? AND conn_id = ? AND resource_type = ? AND resource_id = ?")
	r, err := scanSCIMResource(s.conn(ctx).QueryRowContext(ctx, q, tenant, conn, typ, id))
	if err == nil && (r.Connection != conn || r.Type != typ || r.ID != id) {
		return core.SCIMResource{}, core.ErrNotFound
	}
	return r, err
}

func (s *Store) SCIMResources(ctx context.Context, tenant, conn, typ string, f core.SCIMFilter, offset, limit int) ([]core.SCIMResource, int, error) {
	where := " WHERE tenant_id = ? AND conn_id = ? AND resource_type = ?"
	args := []any{tenant, conn, typ}
	if f.Name != "" {
		where, args = where+" AND name = ?", append(args, f.Name)
	}
	if f.ExternalID != "" {
		where, args = where+" AND external_id = ?", append(args, f.ExternalID)
	}
	db := s.conn(ctx)
	var total int
	if err := db.QueryRowContext(ctx, s.rebind("SELECT COUNT(*) FROM "+s.table("scim_resources")+where), args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("sqlstore: counting SCIM resources: %w", err)
	}
	q := s.rebind("SELECT " + scimResourceCols + " FROM " + s.table("scim_resources") + where +
		" ORDER BY resource_id LIMIT " + strconv.Itoa(limit) + " OFFSET " + strconv.Itoa(offset))
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("sqlstore: listing SCIM resources: %w", err)
	}
	defer rows.Close()
	var out []core.SCIMResource
	for rows.Next() {
		r, err := scanSCIMResource(rows)
		if err != nil {
			return nil, 0, err
		}
		if r.Connection == conn && r.Type == typ && (f.Name == "" || r.Name == f.Name) && (f.ExternalID == "" || r.ExternalID == f.ExternalID) {
			out = append(out, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("sqlstore: listing SCIM resources: %w", err)
	}
	return out, total, nil
}

func (s *Store) DeleteSCIMResource(ctx context.Context, tenant, conn, typ, id string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		c, err := s.lockSCIMConnection(ctx, tx, tenant, conn, false)
		if err != nil {
			return err
		}
		if _, err := s.SCIMResource(ctx, tenant, conn, typ, id); err != nil {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("scim_resources") + " WHERE tenant_id = ? AND conn_id = ? AND resource_type = ? AND resource_id = ?")
		res, err := tx.ExecContext(ctx, q, tenant, conn, typ, id)
		if err != nil {
			return fmt.Errorf("sqlstore: deleting SCIM resource: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return core.ErrNotFound
		}
		action := authent.AdminDeleteSCIMGroup
		if typ == core.SCIMUser {
			action = authent.AdminDeleteSCIMUser
		}
		return s.auditChange(ctx, tx, action, tenant, c.Organization, id, authent.AdminAuditDetails{ConnectionID: conn})
	})
}

func scimPolicyFields(old, next []byte) []string {
	return changedAuditFields(auditSettings(old), auditSettings(next), "DefaultRole", "GroupRoles")
}

func scimActive(data []byte) bool {
	var user struct{ Active bool }
	return json.Unmarshal(data, &user) == nil && user.Active
}
