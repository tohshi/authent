package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

func (s *Store) organizationSchema() []string {
	id := s.pick(`TEXT COLLATE "C"`, "VARBINARY(64)", "TEXT")
	out := s.createTable("organizations", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"org_id " + id + " NOT NULL",
		"name " + s.pick("TEXT", "VARBINARY(1024)", "TEXT") + " NOT NULL",
		"settings " + s.pick("BYTEA", "LONGBLOB", "BLOB") + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, org_id)",
	}, nil)
	return append(out, s.createTable("invitations", []string{
		"tenant_id " + s.tenantType() + " NOT NULL",
		"invitation_id " + id + " NOT NULL",
		"org_id " + id + " NOT NULL",
		"email " + s.pick("TEXT", "VARBINARY(254)", "TEXT") + " NOT NULL",
		"role " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"inviter " + s.pick("TEXT", "VARBINARY(255)", "TEXT") + " NOT NULL",
		"token_hash " + s.pick("TEXT", "VARBINARY(64)", "TEXT") + " NOT NULL",
		"created_at BIGINT NOT NULL",
		"expires_at BIGINT NOT NULL",
		"PRIMARY KEY (tenant_id, invitation_id)",
		"UNIQUE (tenant_id, token_hash)",
		"UNIQUE (tenant_id, org_id, email)",
	}, nil)...)
}

const orgCols = "org_id, name, settings, created_at"

func scanOrganization(row Row) (core.Organization, error) {
	var o core.Organization
	var created int64
	err := row.Scan(&o.ID, &o.Name, &o.Settings, &created)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Organization{}, core.ErrNotFound
	case err != nil:
		return core.Organization{}, fmt.Errorf("sqlstore: reading organization: %w", err)
	}
	o.CreatedAt = unixNano(created)
	return o, nil
}

func (s *Store) CreateOrganization(ctx context.Context, tenant string, o core.Organization) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		switch _, err := s.lockOrganization(ctx, tx, tenant, o.ID, false); {
		case err == nil:
			return core.ErrExists
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		q := s.rebind("INSERT INTO " + s.table("organizations") + " (tenant_id, " + orgCols + ") VALUES (?, ?, ?, ?, ?)")
		if _, err := tx.ExecContext(ctx, q, tenant, o.ID, o.Name, nonNil(o.Settings), o.CreatedAt.UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: creating organization: %w", err)
		}
		return nil
	})
}

// lockOrganization reads organization id. update takes a lock that
// excludes membership writes; otherwise the read shares the row with
// them. On SQLite, callers hold the database's write lock instead.
func (s *Store) lockOrganization(ctx context.Context, tx Connection, tenant, id string, update bool) (core.Organization, error) {
	q := "SELECT " + orgCols + " FROM " + s.table("organizations") + " WHERE tenant_id = ? AND org_id = ?"
	switch {
	case s.dialect == SQLite:
	case update:
		q += " FOR UPDATE"
	default:
		q += " FOR SHARE"
	}
	o, err := scanOrganization(tx.QueryRowContext(ctx, s.rebind(q), tenant, id))
	if err == nil && o.ID != id {
		return core.Organization{}, core.ErrNotFound
	}
	return o, err
}

func (s *Store) Organization(ctx context.Context, tenant, id string) (core.Organization, error) {
	q := s.rebind("SELECT " + orgCols + " FROM " + s.table("organizations") + " WHERE tenant_id = ? AND org_id = ?")
	o, err := scanOrganization(s.conn(ctx).QueryRowContext(ctx, q, tenant, id))
	if err == nil && o.ID != id {
		return core.Organization{}, core.ErrNotFound
	}
	return o, err
}

func (s *Store) ListOrganizations(ctx context.Context, tenant, after string, limit int) ([]core.Organization, error) {
	q := s.rebind("SELECT " + orgCols + " FROM " + s.table("organizations") +
		" WHERE tenant_id = ? AND org_id > ? ORDER BY org_id LIMIT " + fmt.Sprint(limit))
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, after)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing organizations: %w", err)
	}
	defer rows.Close()
	var out []core.Organization
	for rows.Next() {
		o, err := scanOrganization(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing organizations: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateOrganization(ctx context.Context, tenant string, o core.Organization) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := s.lockOrganization(ctx, tx, tenant, o.ID, true); err != nil {
			return err
		}
		q := s.rebind("UPDATE " + s.table("organizations") + " SET name = ?, settings = ? WHERE tenant_id = ? AND org_id = ?")
		if _, err := tx.ExecContext(ctx, q, o.Name, nonNil(o.Settings), tenant, o.ID); err != nil {
			return fmt.Errorf("sqlstore: updating organization: %w", err)
		}
		return nil
	})
}

func (s *Store) DeleteOrganization(ctx context.Context, tenant, id string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		r := relationships{s, tenant}
		if s.dialect == SQLite {
			if err := r.seed(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := s.lockOrganization(ctx, tx, tenant, id, true); err != nil {
			return err
		}
		if err := r.deleteReference(ctx, tx, core.OrganizationType, id); err != nil {
			return err
		}
		for _, table := range []string{"invitations", "organizations"} {
			q := s.rebind("DELETE FROM " + s.table(table) + " WHERE tenant_id = ? AND org_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
				return fmt.Errorf("sqlstore: deleting organization's %s: %w", table, err)
			}
		}
		return nil
	})
}

func (s *Store) WriteMembership(ctx context.Context, tenant, org string, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	var rev rebac.Revision
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		r := relationships{s, tenant}
		if s.dialect == SQLite {
			if err := r.seed(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := s.lockOrganization(ctx, tx, tenant, org, false); err != nil {
			return err
		}
		var err error
		rev, err = r.Write(ctx, writes, deletes)
		return err
	})
	return rev, err
}

const invitationCols = "invitation_id, org_id, email, role, inviter, token_hash, created_at, expires_at"

func scanInvitation(row Row) (core.Invitation, error) {
	var inv core.Invitation
	var created, expires int64
	err := row.Scan(&inv.ID, &inv.Organization, &inv.Email, &inv.Role, &inv.Inviter, &inv.TokenHash, &created, &expires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Invitation{}, core.ErrNotFound
	case err != nil:
		return core.Invitation{}, fmt.Errorf("sqlstore: reading invitation: %w", err)
	}
	inv.CreatedAt, inv.ExpiresAt = unixNano(created), unixNano(expires)
	return inv, nil
}

func (s *Store) CreateInvitation(ctx context.Context, tenant string, inv core.Invitation, now time.Time) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if s.dialect == SQLite {
			if err := (relationships{s, tenant}).seed(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := s.lockOrganization(ctx, tx, tenant, inv.Organization, false); err != nil {
			return err
		}
		q := "SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND (invitation_id = ? OR (org_id = ? AND email = ?))"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		rows, err := tx.QueryContext(ctx, s.rebind(q), tenant, inv.ID, inv.Organization, inv.Email)
		if err != nil {
			return fmt.Errorf("sqlstore: looking up invitations: %w", err)
		}
		var expired []string
		var taken bool
		for rows.Next() {
			other, err := scanInvitation(rows)
			if err != nil {
				rows.Close()
				return err
			}
			switch {
			case other.ID == inv.ID:
				taken = true
			case other.Organization == inv.Organization && other.Email == inv.Email:
				if other.ExpiresAt.After(now) {
					taken = true
				} else {
					expired = append(expired, other.ID)
				}
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("sqlstore: looking up invitations: %w", err)
		}
		if taken {
			return core.ErrExists
		}
		for _, id := range expired {
			if err := s.deleteInvitation(ctx, tx, tenant, id); err != nil {
				return err
			}
		}
		q = s.rebind("INSERT INTO " + s.table("invitations") + " (tenant_id, " + invitationCols + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
		if _, err := tx.ExecContext(ctx, q, tenant, inv.ID, inv.Organization, inv.Email, inv.Role, inv.Inviter, inv.TokenHash,
			inv.CreatedAt.UnixNano(), inv.ExpiresAt.UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: creating invitation: %w", err)
		}
		return nil
	})
}

func (s *Store) deleteInvitation(ctx context.Context, tx Connection, tenant, id string) error {
	q := s.rebind("DELETE FROM " + s.table("invitations") + " WHERE tenant_id = ? AND invitation_id = ?")
	res, err := tx.ExecContext(ctx, q, tenant, id)
	if err != nil {
		return fmt.Errorf("sqlstore: deleting invitation: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return core.ErrNotFound
	}
	return nil
}

func (s *Store) Invitation(ctx context.Context, tenant, id string) (core.Invitation, error) {
	q := s.rebind("SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND invitation_id = ?")
	inv, err := scanInvitation(s.conn(ctx).QueryRowContext(ctx, q, tenant, id))
	if err == nil && inv.ID != id {
		return core.Invitation{}, core.ErrNotFound
	}
	return inv, err
}

func (s *Store) Invitations(ctx context.Context, tenant, org string) ([]core.Invitation, error) {
	q := s.rebind("SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND org_id = ? ORDER BY created_at, invitation_id")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, org)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing invitations: %w", err)
	}
	defer rows.Close()
	var out []core.Invitation
	for rows.Next() {
		inv, err := scanInvitation(rows)
		if err != nil {
			return nil, err
		}
		if inv.Organization == org {
			out = append(out, inv)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing invitations: %w", err)
	}
	return out, nil
}

func (s *Store) RenewInvitation(ctx context.Context, tenant, id, hash string, expires time.Time) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := "SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND invitation_id = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		inv, err := scanInvitation(tx.QueryRowContext(ctx, s.rebind(q), tenant, id))
		if err != nil {
			return err
		}
		if inv.ID != id {
			return core.ErrNotFound
		}
		q = s.rebind("UPDATE " + s.table("invitations") + " SET token_hash = ?, expires_at = ? WHERE tenant_id = ? AND invitation_id = ?")
		if _, err := tx.ExecContext(ctx, q, hash, expires.UnixNano(), tenant, id); err != nil {
			return fmt.Errorf("sqlstore: renewing invitation: %w", err)
		}
		return nil
	})
}

func (s *Store) DeleteInvitation(ctx context.Context, tenant, id string) error {
	if _, err := s.Invitation(ctx, tenant, id); err != nil {
		return err
	}
	return s.deleteInvitation(ctx, s.conn(ctx), tenant, id)
}

func (s *Store) InvitationByToken(ctx context.Context, tenant, hash string, now time.Time) (core.Invitation, error) {
	q := s.rebind("SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND token_hash = ? AND expires_at > ?")
	inv, err := scanInvitation(s.conn(ctx).QueryRowContext(ctx, q, tenant, hash, now.UnixNano()))
	if err == nil && inv.TokenHash != hash {
		return core.Invitation{}, core.ErrNotFound
	}
	return inv, err
}

func (s *Store) AcceptInvitation(ctx context.Context, tenant string, inv core.Invitation, user string, now time.Time, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	var rev rebac.Revision
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		r := relationships{s, tenant}
		if s.dialect == SQLite {
			if err := r.seed(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := s.lockOrganization(ctx, tx, tenant, inv.Organization, false); err != nil {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("invitations") +
			" WHERE tenant_id = ? AND invitation_id = ? AND org_id = ? AND email = ? AND token_hash = ? AND expires_at > ?")
		res, err := tx.ExecContext(ctx, q, tenant, inv.ID, inv.Organization, inv.Email, inv.TokenHash, now.UnixNano())
		if err != nil {
			return fmt.Errorf("sqlstore: consuming invitation: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			// Revoked, renewed, or accepted concurrently.
			return core.ErrNotFound
		}
		id, err := s.lockIdentity(ctx, tx, tenant, user)
		if err != nil {
			return err
		}
		if id.Email != inv.Email {
			return core.ErrNotFound
		}
		changed, err := s.markVerified(ctx, tx, tenant, id.ID)
		if err != nil {
			return err
		}
		if changed {
			arg, err := s.idArg(id.ID)
			if err != nil {
				return core.ErrNotFound
			}
			// As for VerifyWithToken: the address is proven now, so
			// sign-ups and links made before may be anyone's.
			q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND user_id = ? AND kind = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, arg, "verify"); err != nil {
				return fmt.Errorf("sqlstore: deleting verification tokens: %w", err)
			}
			if err := s.removeLinks(ctx, tx, tenant, arg); err != nil {
				return err
			}
		}
		rev, err = r.Write(ctx, writes, deletes)
		return err
	})
	return rev, err
}
