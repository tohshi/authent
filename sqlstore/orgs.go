package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tohshi/authent"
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
		return s.auditChange(ctx, tx, authent.AdminCreateOrganization, tenant, o.ID, o.ID, authent.AdminAuditDetails{})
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
		old, err := s.lockOrganization(ctx, tx, tenant, o.ID, true)
		if err != nil {
			return err
		}
		action := authent.AdminRenameOrganization
		switch authent.AdminAuditAction(core.AdminOperationFrom(ctx).Action) {
		case authent.AdminRenameOrganization:
			o.Settings = old.Settings
		case authent.AdminUpdateOrganizationSettings:
			o.Name = old.Name
			action = authent.AdminUpdateOrganizationSettings
		default:
			if !bytes.Equal(old.Settings, o.Settings) {
				action = authent.AdminUpdateOrganizationSettings
			}
		}
		q := s.rebind("UPDATE " + s.table("organizations") + " SET name = ?, settings = ? WHERE tenant_id = ? AND org_id = ?")
		if _, err := tx.ExecContext(ctx, q, o.Name, nonNil(o.Settings), tenant, o.ID); err != nil {
			return fmt.Errorf("sqlstore: updating organization: %w", err)
		}
		var details authent.AdminAuditDetails
		if action == authent.AdminUpdateOrganizationSettings {
			details = organizationAuditDetails(old.Settings, o.Settings)
		}
		return s.auditChange(ctx, tx, action, tenant, o.ID, o.ID, details)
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
		if err := s.deleteAPIKeys(ctx, tx, tenant, core.OrganizationType, id); err != nil {
			return err
		}
		if err := s.deleteSCIMConnection(ctx, tx, tenant, "org_id", id); err != nil {
			return err
		}
		for _, table := range []string{"invitations", "organization_domains", "organizations"} {
			q := s.rebind("DELETE FROM " + s.table(table) + " WHERE tenant_id = ? AND org_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, id); err != nil {
				return fmt.Errorf("sqlstore: deleting organization's %s: %w", table, err)
			}
		}
		return s.auditChange(ctx, tx, authent.AdminDeleteOrganization, tenant, id, id, authent.AdminAuditDetails{})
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
	err := s.createInvitation(ctx, tenant, inv, now)
	if err != nil && !errors.Is(err, core.ErrExists) && !errors.Is(err, core.ErrNotFound) {
		// A racing invitation for the address makes the insert fail with
		// a unique violation, or a deadlock in MySQL, which drivers
		// report differently. Once the failed work is rolled back, a
		// fresh read tells.
		q := s.rebind("SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND org_id = ? AND email = ?")
		if other, lookErr := scanInvitation(s.conn(ctx).QueryRowContext(ctx, q, tenant, inv.Organization, inv.Email)); lookErr == nil &&
			other.ID != inv.ID && other.Email == inv.Email && other.ExpiresAt.After(now) {
			return core.ErrExists
		}
	}
	return err
}

func (s *Store) createInvitation(ctx context.Context, tenant string, inv core.Invitation, now time.Time) error {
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
		return s.auditChange(ctx, tx, authent.AdminCreateInvitation, tenant, inv.Organization, inv.ID, authent.AdminAuditDetails{NewRole: inv.Role})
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
		return s.auditChange(ctx, tx, authent.AdminRenewInvitation, tenant, inv.Organization, inv.ID, authent.AdminAuditDetails{NewRole: inv.Role})
	})
}

func (s *Store) DeleteInvitation(ctx context.Context, tenant, id string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		inv, err := s.Invitation(ctx, tenant, id)
		if err != nil {
			return err
		}
		if err := s.deleteInvitation(ctx, tx, tenant, id); err != nil {
			return err
		}
		return s.auditChange(ctx, tx, authent.AdminRevokeInvitation, tenant, inv.Organization, id, authent.AdminAuditDetails{OldRole: inv.Role})
	})
}

func (s *Store) InvitationByToken(ctx context.Context, tenant, hash string, now time.Time) (core.Invitation, error) {
	q := s.rebind("SELECT " + invitationCols + " FROM " + s.table("invitations") + " WHERE tenant_id = ? AND token_hash = ? AND expires_at > ?")
	inv, err := scanInvitation(s.conn(ctx).QueryRowContext(ctx, q, tenant, hash, now.UnixNano()))
	if err == nil && inv.TokenHash != hash {
		return core.Invitation{}, core.ErrNotFound
	}
	return inv, err
}

func (s *Store) AcceptInvitation(ctx context.Context, tenant string, inv core.Invitation, user string, now time.Time, roles []string) (string, rebac.Revision, error) {
	var role string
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
		if id.ID != user || id.Email != inv.Email || id.Disabled {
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
			if err := s.removeLinks(ctx, tx, tenant, id.ID, arg); err != nil {
				return err
			}
		}
		role, rev, err = s.join(ctx, tx, r, inv.Organization, id.ID, inv.Role, roles)
		if err != nil {
			return err
		}
		return s.auditChange(ctx, tx, authent.AdminAcceptInvitation, tenant, inv.Organization, inv.ID, authent.AdminAuditDetails{RelatedID: id.ID, NewRole: role, Revision: rev})
	})
	return role, rev, err
}

func (s *Store) JoinOrganization(ctx context.Context, tenant, org, user, role string, roles []string) (string, rebac.Revision, error) {
	var have string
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
		id, err := s.lockIdentity(ctx, tx, tenant, user)
		if err != nil {
			return err
		}
		if id.ID != user {
			return core.ErrNotFound
		}
		have, rev, err = s.join(ctx, tx, r, org, user, role, roles)
		return err
	})
	return have, rev, err
}

// join makes user a member of org with role unless they have one of
// roles, in tx, after the organization and the user are locked.
func (s *Store) join(ctx context.Context, tx Connection, r relationships, org, user, role string, roles []string) (string, rebac.Revision, error) {
	// Hold the revision lock while reading, so that no other write of
	// the tenant's relationships comes between the read and the write.
	if err := r.lockRevision(ctx, tx); err != nil {
		return "", 0, err
	}
	tuples, err := r.memberTuples(ctx, tx, org, user)
	if err != nil {
		return "", 0, err
	}
	if have := core.BestRole(tuples, roles); have != "" {
		rev, err := r.Revision(ctx)
		return have, rev, err
	}
	rev, err := r.advance(ctx, tx)
	if err != nil {
		return "", 0, err
	}
	t := rebac.Tuple{Object: rebac.Obj(core.OrganizationType, org), Relation: role, Subject: rebac.Sub(core.UserType, user)}
	if err := r.write(ctx, tx, rev, []rebac.Tuple{t}, nil); err != nil {
		return "", 0, err
	}
	return role, rev, s.auditMembership(ctx, tx, r.tenant, org, user, tuples, append(slices.Clone(tuples), t), rev)
}

func (s *Store) RemoveMembership(ctx context.Context, tenant, org, user string) (int, rebac.Revision, error) {
	var n int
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
		if err := r.lockRevision(ctx, tx); err != nil {
			return err
		}
		tuples, err := r.memberTuples(ctx, tx, org, user)
		if err != nil {
			return err
		}
		n = len(tuples)
		if n == 0 {
			rev, err = r.Revision(ctx)
			return err
		}
		if rev, err = r.advance(ctx, tx); err != nil {
			return err
		}
		if err := r.write(ctx, tx, rev, nil, tuples); err != nil {
			return err
		}
		switch id, err := s.Identity(ctx, tenant, user); {
		case err == nil:
			q := s.rebind("DELETE FROM " + s.table("invitations") + " WHERE tenant_id = ? AND org_id = ? AND email = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, org, id.Email); err != nil {
				return fmt.Errorf("sqlstore: deleting invitations of removed member: %w", err)
			}
		case !errors.Is(err, core.ErrNotFound):
			return err
		}
		return s.auditMembership(ctx, tx, tenant, org, user, tuples, nil, rev)
	})
	return n, rev, err
}
