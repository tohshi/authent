package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
)

// errBadID is an ID that cannot be in the ID column. Lookups report it as
// core.ErrNotFound.
var errBadID = errors.New("sqlstore: malformed user ID")

// idArg returns id as an argument for the ID column.
func (s *Store) idArg(id string) (any, error) {
	switch s.users.idType {
	case BigInt:
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != id {
			return nil, errBadID
		}
		return n, nil
	case Text:
		if id == "" || len(id) > 255 {
			return nil, errBadID
		}
		return id, nil
	}
	if !isUUID(id) {
		return nil, errBadID
	}
	return id, nil
}

// placeholderID is an ID argument that no user has.
func (s *Store) placeholderID() any {
	switch s.users.idType {
	case BigInt:
		return int64(-1 << 63)
	case Text:
		return "" // idArg rejects empty IDs, so no user has it
	}
	return "00000000-0000-0000-0000-000000000000"
}

// hasID returns a match for the user with the given ID. UUIDs compare
// without regard to case, as the database compares them.
func (s *Store) hasID(id string) func(core.Identity) bool {
	if s.users.idType == UUID {
		return func(i core.Identity) bool { return strings.EqualFold(i.ID, id) }
	}
	return func(i core.Identity) bool { return i.ID == id }
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// flagArg returns the value to write to a flag column.
func (s *Store) flagArg(f Flag, set bool) any {
	if !f.Time {
		return set
	}
	if set {
		return s.now().UTC()
	}
	return nil
}

// scanUser reads a row of selectUser. Rows whose tenant differs from the
// lookup or that match fails, as a case-insensitive collation could
// return, are reported as core.ErrNotFound.
func scanUser(row Row, tenant string, match func(core.Identity) bool) (core.Identity, error) {
	var (
		id     core.Identity
		gotTen string
	)
	err := row.Scan(&gotTen, &id.ID, &id.Email, &id.EmailVerified, &id.Disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Identity{}, core.ErrNotFound
	case err != nil:
		return core.Identity{}, fmt.Errorf("sqlstore: reading user: %w", err)
	}
	if gotTen != tenant || !match(id) {
		return core.Identity{}, core.ErrNotFound
	}
	return id, nil
}

func (s *Store) CreateIdentity(ctx context.Context, tenant string, n core.NewIdentity, hash string, h core.Hooks) (core.Identity, error) {
	out, err := s.createIdentity(ctx, tenant, n, hash, h)
	if err != nil && !errors.Is(err, core.ErrExists) {
		// A racing creation can make an insert by a hook fail with a
		// unique violation, which drivers report differently. Once the
		// failed work is rolled back, a fresh read tells.
		if taken, lookErr := s.lookUpEmail(ctx, s.conn(ctx), s.stmt.emailTakenLatest, tenant, n.Email); lookErr == nil && taken {
			return core.Identity{}, core.ErrExists
		}
		if n.Passkey != nil {
			if _, lookErr := s.Passkey(ctx, tenant, n.Passkey.ID); lookErr == nil {
				return core.Identity{}, core.ErrExists
			}
		}
		if n.Link != nil {
			return core.Identity{}, s.linkTaken(ctx, tenant, *n.Link, err)
		}
	}
	return out, err
}

func (s *Store) createIdentity(ctx context.Context, tenant string, n core.NewIdentity, hash string, h core.Hooks) (core.Identity, error) {
	var out core.Identity
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		// Look first, so that a taken email is reported cleanly even when
		// an Insert hook writes the row, and before PostgreSQL would abort
		// the transaction on a unique violation.
		taken, err := s.emailTaken(ctx, tx, tenant, n.Email)
		if err != nil {
			return err
		}
		if taken {
			return core.ErrExists
		}
		id := core.Identity{Email: n.Email, EmailVerified: n.EmailVerified}
		if h.Insert != nil {
			id.ID, err = s.insertUserWithHook(core.WithAdminOperation(ctx, core.AdminOperation{}), tx, tenant, n, h.Insert)
		} else {
			id.ID, err = s.insertUser(ctx, tx, tenant, n)
		}
		if err != nil {
			return err
		}
		if hash != "" || n.Link != nil || n.Passkey != nil {
			arg, err := s.idArg(id.ID)
			if err != nil {
				return fmt.Errorf("sqlstore: new user has ID %q: %w", id.ID, err)
			}
			if hash != "" {
				// An upsert, so that a row left by a deleted user with
				// the same ID cannot block the new one.
				if _, err := tx.ExecContext(ctx, s.stmt.setPassword, tenant, arg, hash, s.now().UnixNano()); err != nil {
					return fmt.Errorf("sqlstore: inserting password: %w", err)
				}
			}
			if n.Passkey != nil {
				c := *n.Passkey
				c.Subject = id.ID
				if err := s.insertPasskey(ctx, tx, tenant, arg, c); err != nil {
					return err
				}
			}
			if n.Link != nil {
				if err := s.insertLink(ctx, tx, tenant, arg, *n.Link); err != nil {
					return err
				}
			}
		}
		if h.Created != nil {
			if err := h.Created(core.WithAdminOperation(ctx, core.AdminOperation{}), hookTransaction(tx), tenant, id); err != nil {
				return err
			}
		}
		if err := s.writeAccountEvent(ctx, tx, tenant, id.ID, core.AccountSignedUp, ""); err != nil {
			return err
		}
		if n.Link != nil || n.Passkey != nil {
			if err := s.writeAccountEvent(ctx, tx, tenant, id.ID, core.AccountFactorsChanged, ""); err != nil {
				return err
			}
		}
		out = id
		if core.AdminOperationFrom(ctx).Action == string(authent.AdminProvisionUser) {
			return s.auditChange(ctx, tx, authent.AdminProvisionUser, tenant, "", id.ID, authent.AdminAuditDetails{})
		}
		return nil
	})
	return out, err
}

// insertUserWithHook creates the user row with insert and returns its ID
// as the database stores it. The hook may return an ID in another form,
// such as an uppercase UUID, that the database compares as equal; using
// it as given would key passwords, links and sessions by a string that
// other lookups never produce.
func (s *Store) insertUserWithHook(ctx context.Context, tx Connection, tenant string, n core.NewIdentity,
	insert func(context.Context, any, string, core.NewIdentity) (string, error)) (string, error) {
	got, err := insert(ctx, hookTransaction(tx), tenant, n)
	if err != nil {
		return "", err
	}
	arg, err := s.idArg(got)
	if err != nil {
		return "", fmt.Errorf("sqlstore: InsertUser returned %q: %w", got, err)
	}
	u, err := scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(got))
	if errors.Is(err, core.ErrNotFound) || err == nil && u.Email != n.Email {
		return "", fmt.Errorf("sqlstore: InsertUser returned %q, which is not the ID of the user it was asked to insert", got)
	}
	if err != nil {
		return "", err
	}
	return u.ID, nil
}

// emailTaken reports whether a user of tenant has exactly email. A
// case-insensitive collation may return other rows, which do not count.
func (s *Store) emailTaken(ctx context.Context, tx Connection, tenant, email string) (bool, error) {
	return s.lookUpEmail(ctx, tx, s.stmt.emailTaken, tenant, email)
}

func (s *Store) lookUpEmail(ctx context.Context, tx Connection, query, tenant, email string) (bool, error) {
	rows, err := tx.QueryContext(ctx, query, tenant, email)
	if err != nil {
		return false, fmt.Errorf("sqlstore: looking up email: %w", err)
	}
	defer rows.Close()
	taken := false
	for rows.Next() {
		var gotTenant, got string
		if err := rows.Scan(&gotTenant, &got); err != nil {
			return false, fmt.Errorf("sqlstore: looking up email: %w", err)
		}
		taken = taken || gotTenant == tenant && got == email
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("sqlstore: looking up email: %w", err)
	}
	return taken, nil
}

func (s *Store) insertUser(ctx context.Context, tx Connection, tenant string, n core.NewIdentity) (string, error) {
	u := s.users
	args := []any{tenant}
	var id string
	if !u.databaseID {
		var err error
		if id, err = s.newID(); err != nil {
			return "", fmt.Errorf("sqlstore: generating user ID: %w", err)
		}
		arg, err := s.idArg(id)
		if err != nil {
			return "", fmt.Errorf("sqlstore: Users.NewID returned %q: %w", id, err)
		}
		args = append(args, arg)
	}
	args = append(args, n.Email, s.flagArg(u.verified, n.EmailVerified))
	if u.disabled.Column != "" {
		args = append(args, s.flagArg(u.disabled, false))
	}

	if s.stmt.insertUserReturns {
		err := tx.QueryRowContext(ctx, s.stmt.insertUser, args...).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// ON CONFLICT DO NOTHING: another transaction took the email.
			return "", core.ErrExists
		case err != nil:
			return "", fmt.Errorf("sqlstore: inserting user: %w", err)
		}
		return id, nil
	}

	// MySQL rolls back only the failed statement, so the transaction can
	// still look for the row that caused a failure.
	res, err := tx.ExecContext(ctx, s.stmt.insertUser, args...)
	if err != nil {
		if taken, lookErr := s.lookUpEmail(ctx, tx, s.stmt.emailTakenLatest, tenant, n.Email); lookErr == nil && taken {
			return "", core.ErrExists
		}
		return "", fmt.Errorf("sqlstore: inserting user: %w", err)
	}
	if u.databaseID {
		n, err := res.LastInsertId()
		if err == nil && n <= 0 {
			err = errors.New("the ID column is not AUTO_INCREMENT")
		}
		if err != nil {
			return "", fmt.Errorf("sqlstore: reading new user ID: %w", err)
		}
		id = strconv.FormatInt(n, 10)
	}
	return id, nil
}

func (s *Store) Identity(ctx context.Context, tenant, id string) (core.Identity, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return core.Identity{}, core.ErrNotFound
	}
	return scanUser(s.conn(ctx).QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id))
}

func (s *Store) SetIdentityDisabled(ctx context.Context, tenant, id string, disabled bool) error {
	u := s.users
	if u.disabled.Column == "" {
		return core.ErrNoDisabledFlag
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		user, err := s.lockIdentity(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		arg, err := s.idArg(user.ID)
		if err != nil {
			return err
		}
		if disabled {
			q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND user_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, arg); err != nil {
				return fmt.Errorf("sqlstore: deleting flow tokens of disabled user: %w", err)
			}
		}
		if user.Disabled == disabled {
			return nil
		}
		q := s.rebind("UPDATE " + s.usersTable() + " SET " + s.quote(u.disabled.Column) + " = ? WHERE " +
			s.quote(u.tenant) + " = ? AND " + s.quote(u.id) + " = ?")
		if _, err := tx.ExecContext(ctx, q, s.flagArg(u.disabled, disabled), tenant, arg); err != nil {
			return fmt.Errorf("sqlstore: setting user disabled flag: %w", err)
		}
		kind := core.AccountUserEnabled
		if disabled {
			kind = core.AccountUserDisabled
		}
		if err := s.writeAccountEvent(ctx, tx, tenant, user.ID, kind, ""); err != nil {
			return err
		}
		action := authent.AdminEnableUser
		if disabled {
			action = authent.AdminSuspendUser
		}
		return s.auditChange(ctx, tx, action, tenant, "", user.ID, authent.AdminAuditDetails{})
	})
}

// lockIdentity waits for concurrent writes to the user and sees the
// current row on databases with row locks. SQLite callers must start
// writing before taking this read's snapshot.
func (s *Store) lockIdentity(ctx context.Context, tx Connection, tenant, id string) (core.Identity, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return core.Identity{}, core.ErrNotFound
	}
	query := s.stmt.userByID
	if s.dialect != SQLite {
		query += " FOR UPDATE"
	}
	return scanUser(tx.QueryRowContext(ctx, query, tenant, arg), tenant, s.hasID(id))
}

func (s *Store) DeleteIdentity(ctx context.Context, tenant, id string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		r := relationships{s, tenant}
		if s.dialect == SQLite {
			if err := r.seed(ctx, tx); err != nil {
				return err
			}
		}
		u, err := s.lockIdentity(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		arg, err := s.idArg(u.ID)
		if err != nil {
			return err
		}
		if err := r.deleteReference(ctx, tx, core.UserType, u.ID); err != nil {
			return err
		}
		for _, table := range []string{"passwords", "password_history", "totp", "recovery_codes", "passkeys", "flow_tokens", "links"} {
			q := s.rebind("DELETE FROM " + s.table(table) + " WHERE tenant_id = ? AND user_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, arg); err != nil {
				return fmt.Errorf("sqlstore: deleting user's %s: %w", table, err)
			}
		}
		if err := s.deleteSubjectSessions(ctx, tx, tenant, u.ID, false); err != nil {
			return err
		}
		for _, table := range []string{"pending", "oauth"} {
			q := s.rebind("DELETE FROM " + s.table(table) + " WHERE tenant_id = ? AND subject = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, u.ID); err != nil {
				return fmt.Errorf("sqlstore: deleting user's %s: %w", table, err)
			}
		}
		if err := s.deleteAPIKeys(ctx, tx, tenant, core.UserType, u.ID); err != nil {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("scim_resources") + " WHERE tenant_id = ? AND resource_type = ? AND resource_id = ?")
		if _, err := tx.ExecContext(ctx, q, tenant, core.SCIMUser, u.ID); err != nil {
			return fmt.Errorf("sqlstore: deleting user's SCIM resources: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.stmt.deleteUser, tenant, arg); err != nil {
			return fmt.Errorf("sqlstore: deleting user: %w", err)
		}
		op := core.AdminOperationFrom(ctx)
		if row, ok := core.OAuthOnDelete(ctx); ok {
			if err := s.writeOAuth(ctx, tx, tenant, row); err != nil {
				return fmt.Errorf("sqlstore: queuing logout: %w", err)
			}
			if op.Action == string(authent.AdminDeleteUser) {
				if err := s.auditChange(ctx, tx, authent.AdminQueueLogout, tenant, "", u.ID, authent.AdminAuditDetails{LogoutJobID: row.Key}); err != nil {
					return err
				}
			}
		}
		if err := s.writeAccountEvent(ctx, tx, tenant, u.ID, core.AccountUserDeleted, ""); err != nil {
			return err
		}
		if op.Action == string(authent.AdminDeleteUser) {
			return s.auditChange(ctx, tx, authent.AdminDeleteUser, tenant, "", u.ID, authent.AdminAuditDetails{})
		}
		return nil
	})
}

func (s *Store) PasswordByEmail(ctx context.Context, tenant, email string) (core.Identity, string, error) {
	db := s.conn(ctx)
	id, err := scanUser(db.QueryRowContext(ctx, s.stmt.userByEmail, tenant, email), tenant,
		func(i core.Identity) bool { return i.Email == email })
	if errors.Is(err, core.ErrNotFound) {
		// Look up a password anyway, so that an unknown email costs the
		// same queries as a known one.
		var hash string
		_ = db.QueryRowContext(ctx, s.stmt.passwordOf, tenant, s.placeholderID()).Scan(&hash)
		return core.Identity{}, "", err
	}
	if err != nil {
		return core.Identity{}, "", err
	}
	arg, err := s.idArg(id.ID)
	if err != nil {
		return core.Identity{}, "", fmt.Errorf("sqlstore: user has ID %q: %w", id.ID, err)
	}
	var hash string
	err = db.QueryRowContext(ctx, s.stmt.passwordOf, tenant, arg).Scan(&hash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return core.Identity{}, "", core.ErrNotFound
	case err != nil:
		return core.Identity{}, "", fmt.Errorf("sqlstore: reading password: %w", err)
	}
	return id, hash, nil
}

func (s *Store) SetPassword(ctx context.Context, tenant, id, hash string) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		user, err := scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id))
		if err != nil {
			return err
		}
		if _, err := s.updatePasswordHistory(ctx, tx, tenant, id, arg, nil); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.stmt.setPassword, tenant, arg, hash, s.now().UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: setting password: %w", err)
		}
		return s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountPasswordChanged, "")
	})
}

func (s *Store) ReplacePassword(ctx context.Context, tenant, id, old, hash string) (bool, error) {
	if old == "" {
		return s.addPassword(ctx, tenant, id, hash)
	}
	arg, err := s.idArg(id)
	if err != nil {
		return false, nil
	}
	if core.PasswordRehash(ctx) {
		return s.replacePassword(ctx, s.conn(ctx), tenant, arg, old, hash)
	}
	var changed bool
	err = s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		ok, err := s.updatePasswordHistory(ctx, tx, tenant, id, arg, &old)
		if err != nil || !ok {
			return err
		}
		changed, err = s.replacePassword(ctx, tx, tenant, arg, old, hash)
		if err != nil || !changed {
			return err
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountPasswordChanged, "")
	})
	return changed && err == nil, err
}

func (s *Store) replacePassword(ctx context.Context, db Connection, tenant string, arg any, old, hash string) (bool, error) {
	res, err := db.ExecContext(ctx, s.stmt.replacePassword, hash, s.now().UnixNano(), tenant, arg, old)
	if err != nil {
		return false, fmt.Errorf("sqlstore: replacing password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlstore: replacing password: %w", err)
	}
	return n > 0, nil
}
