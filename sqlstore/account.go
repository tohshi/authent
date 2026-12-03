package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthn"
)

func (s *Store) Password(ctx context.Context, tenant, id string) (string, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return "", core.ErrNotFound
	}
	var hash string
	err = s.conn(ctx).QueryRowContext(ctx, s.stmt.passwordOf, tenant, arg).Scan(&hash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", core.ErrNotFound
	case err != nil:
		return "", fmt.Errorf("sqlstore: reading password: %w", err)
	}
	return hash, nil
}

func (s *Store) RemovePassword(ctx context.Context, tenant, id string) error {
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
		q := s.rebind("DELETE FROM " + s.table("passwords") + " WHERE tenant_id = ? AND user_id = ?")
		res, err := tx.ExecContext(ctx, q, tenant, arg)
		if err != nil {
			return fmt.Errorf("sqlstore: removing password: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 0 {
			if err := s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountPasswordChanged, ""); err != nil {
				return err
			}
		}
		if core.AdminOperationFrom(ctx).Action == string(authent.AdminRequirePasswordReset) {
			return s.auditChange(ctx, tx, authent.AdminRequirePasswordReset, tenant, "", user.ID, authent.AdminAuditDetails{Affected: &n})
		}
		return nil
	})
}

func (s *Store) RemovePasswordIf(ctx context.Context, tenant, id, old string) (bool, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return false, nil
	}
	var removed bool
	err = s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		ok, err := s.updatePasswordHistory(ctx, tx, tenant, id, arg, &old)
		if err != nil || !ok {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("passwords") + " WHERE tenant_id = ? AND user_id = ? AND hash = ?")
		res, err := tx.ExecContext(ctx, q, tenant, arg, old)
		if err != nil {
			return fmt.Errorf("sqlstore: removing matched password: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		removed = true
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountPasswordChanged, "")
	})
	return removed && err == nil, err
}

// errPasswordSet stops addPassword when the identity has a password.
var errPasswordSet = errors.New("sqlstore: password already set")

// addPassword sets the password of an identity that has none, and
// reports whether it did.
func (s *Store) addPassword(ctx context.Context, tenant, id, hash string) (bool, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return false, nil
	}
	q := s.stmt.insertPassword
	if s.dialect != MySQL {
		q += s.rebind(" ON CONFLICT (tenant_id, user_id) DO NOTHING")
	}
	err = s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		user, err := scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id))
		if err != nil {
			return err
		}
		empty := ""
		ok, err := s.updatePasswordHistory(ctx, tx, tenant, id, arg, &empty)
		if err != nil {
			return err
		}
		if !ok {
			return errPasswordSet
		}
		res, err := tx.ExecContext(ctx, q, tenant, arg, hash, s.now().UnixNano())
		if err != nil {
			return fmt.Errorf("sqlstore: inserting password: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("sqlstore: inserting password: %w", err)
		}
		if n == 0 {
			return errPasswordSet
		}
		return s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountPasswordChanged, "")
	})
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, errPasswordSet), errors.Is(err, core.ErrNotFound):
		return false, nil
	}
	// In MySQL, a password inserted meanwhile fails the insert with a
	// duplicate key, which drivers report differently.
	if _, lookErr := s.Password(ctx, tenant, id); lookErr == nil {
		return false, nil
	}
	return false, err
}

func (s *Store) ChangeEmail(ctx context.Context, tenant, id, old, email string) error {
	err := s.changeEmail(ctx, tenant, id, old, email)
	if err != nil && !errors.Is(err, core.ErrExists) && !errors.Is(err, core.ErrNotFound) {
		// A racing creation or change makes the update fail with a
		// unique violation, which drivers report differently.
		if taken, lookErr := s.lookUpEmail(ctx, s.conn(ctx), s.stmt.emailTakenLatest, tenant, email); lookErr == nil && taken {
			return core.ErrExists
		}
	}
	return err
}

func (s *Store) changeEmail(ctx context.Context, tenant, id, old, email string) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		// In SQLite, write first, so that the transaction holds the write
		// lock before it reads.
		deleteTokens := func() error {
			q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND user_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, arg); err != nil {
				return fmt.Errorf("sqlstore: deleting flow tokens: %w", err)
			}
			return nil
		}
		if s.dialect == SQLite {
			if err := deleteTokens(); err != nil {
				return err
			}
		}
		user, err := s.lockIdentity(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		if user.Email != old {
			return core.ErrNotFound
		}
		if email != old {
			taken, err := s.emailTaken(ctx, tx, tenant, email)
			if err != nil {
				return err
			}
			if taken {
				return core.ErrExists
			}
		}
		u := s.users
		set := s.quote(u.email) + " = ?"
		args := []any{email}
		if !user.EmailVerified {
			set += ", " + s.quote(u.verified.Column) + " = ?"
			args = append(args, s.flagArg(u.verified, true))
		} else if u.verified.Time && email != old {
			// The time of verification is that of the new address.
			set += ", " + s.quote(u.verified.Column) + " = ?"
			args = append(args, s.flagArg(u.verified, true))
		}
		q := s.rebind("UPDATE " + s.usersTable() + " SET " + set + " WHERE " + s.quote(u.tenant) + " = ? AND " + s.quote(u.id) + " = ?")
		if _, err := tx.ExecContext(ctx, q, append(args, tenant, arg)...); err != nil {
			return fmt.Errorf("sqlstore: changing email: %w", err)
		}
		if s.dialect != SQLite {
			if err := deleteTokens(); err != nil {
				return err
			}
		}
		if email != old {
			if err := s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountEmailChanged, ""); err != nil {
				return err
			}
			if core.AdminOperationFrom(ctx).Action == string(authent.AdminUpdateUserEmail) {
				return s.auditChange(ctx, tx, authent.AdminUpdateUserEmail, tenant, "", user.ID, authent.AdminAuditDetails{})
			}
			return nil
		}
		if !user.EmailVerified {
			return s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountEmailVerified, "")
		}
		return nil
	})
}

// likeEscape escapes the wildcards of a LIKE pattern with '!', which
// every dialect accepts as an ESCAPE character without quoting rules.
var likeEscape = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

func (s *Store) ListIdentities(ctx context.Context, tenant, prefix, after string, limit int) ([]core.Identity, error) {
	if limit <= 0 {
		return nil, nil
	}
	q := s.stmt.listUsers + " LIMIT " + strconv.Itoa(limit)
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, likeEscape.Replace(prefix)+"%", after)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing users: %w", err)
	}
	defer rows.Close()
	var out []core.Identity
	for rows.Next() {
		id, err := scanUser(rows, tenant, func(core.Identity) bool { return true })
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing users: %w", err)
	}
	return out, nil
}

func (s *Store) RecoveryCodes(ctx context.Context, tenant, id string) (int, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return 0, nil
	}
	var n int
	q := s.rebind("SELECT COUNT(*) FROM " + s.table("recovery_codes") + " WHERE tenant_id = ? AND user_id = ?")
	if err := s.conn(ctx).QueryRowContext(ctx, q, tenant, arg).Scan(&n); err != nil {
		return 0, fmt.Errorf("sqlstore: counting recovery codes: %w", err)
	}
	return n, nil
}

func (s *Store) RemoveTOTP(ctx context.Context, tenant, id string) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := s.rebind("DELETE FROM " + s.table("totp") + " WHERE tenant_id = ? AND user_id = ?")
		res, err := tx.ExecContext(ctx, q, tenant, arg)
		if err != nil {
			return fmt.Errorf("sqlstore: removing TOTP: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("sqlstore: removing TOTP: %w", err)
		} else if n == 0 {
			return core.ErrNotFound
		}
		if _, err := s.deleteUserRows(ctx, tx, tenant, arg, "recovery_codes"); err != nil {
			return err
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountFactorsChanged, "")
	})
}

func (s *Store) RemoveFactors(ctx context.Context, tenant, id string) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		changed, err := s.deleteUserRows(ctx, tx, tenant, arg, "totp", "recovery_codes", "passkeys")
		if err != nil {
			return err
		}
		user, err := scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id))
		if err != nil {
			return err
		}
		if changed {
			if err := s.writeAccountEvent(ctx, tx, tenant, user.ID, core.AccountFactorsChanged, ""); err != nil {
				return err
			}
		}
		return s.auditChange(ctx, tx, authent.AdminRemoveUserFactors, tenant, "", user.ID, authent.AdminAuditDetails{FactorsRemoved: &changed})
	})
}

// deleteUserRows deletes the rows of the user with the ID argument arg
// from the named tables of authent.
func (s *Store) deleteUserRows(ctx context.Context, tx Connection, tenant string, arg any, tables ...string) (bool, error) {
	changed := false
	for _, table := range tables {
		q := s.rebind("DELETE FROM " + s.table(table) + " WHERE tenant_id = ? AND user_id = ?")
		res, err := tx.ExecContext(ctx, q, tenant, arg)
		if err != nil {
			return false, fmt.Errorf("sqlstore: deleting user's %s: %w", table, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		changed = changed || n > 0
	}
	return changed, nil
}

// lockPasskey reads the passkey with credentialID of the user id in tx,
// locking its row.
func (s *Store) lockPasskey(ctx context.Context, tx Connection, tenant, id string, credentialID []byte) (webauthn.Credential, error) {
	q := "SELECT data FROM " + s.table("passkeys") + " WHERE tenant_id = ? AND credential_id = ?"
	if s.dialect != SQLite {
		q += " FOR UPDATE"
	}
	var raw []byte
	err := tx.QueryRowContext(ctx, s.rebind(q), tenant, hex.EncodeToString(credentialID)).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return webauthn.Credential{}, core.ErrNotFound
	case err != nil:
		return webauthn.Credential{}, fmt.Errorf("sqlstore: reading passkey: %w", err)
	}
	var c webauthn.Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return webauthn.Credential{}, err
	}
	if c.Subject != id || !bytes.Equal(c.ID, credentialID) {
		return webauthn.Credential{}, core.ErrNotFound
	}
	return c, nil
}

func (s *Store) RenamePasskey(ctx context.Context, tenant, id string, credentialID []byte, name string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if s.dialect == SQLite {
			// Take the write lock before reading.
			q := s.rebind("UPDATE " + s.table("passkeys") + " SET sign_count = sign_count WHERE tenant_id = ? AND credential_id = ?")
			if _, err := tx.ExecContext(ctx, q, tenant, hex.EncodeToString(credentialID)); err != nil {
				return fmt.Errorf("sqlstore: renaming passkey: %w", err)
			}
		}
		c, err := s.lockPasskey(ctx, tx, tenant, id, credentialID)
		if err != nil {
			return err
		}
		if c.Name == name {
			return nil
		}
		c.Name = name
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		q := s.rebind("UPDATE " + s.table("passkeys") + " SET data = ? WHERE tenant_id = ? AND credential_id = ?")
		if _, err := tx.ExecContext(ctx, q, raw, tenant, hex.EncodeToString(credentialID)); err != nil {
			return fmt.Errorf("sqlstore: renaming passkey: %w", err)
		}
		return s.writeAccountEvent(ctx, tx, tenant, c.Subject, core.AccountFactorsChanged, "")
	})
}

func (s *Store) RemovePasskey(ctx context.Context, tenant, id string, credentialID []byte) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		// Concurrent removals of the user's passkeys queue on the user's
		// row, so that each counts what the others left. In SQLite, the
		// delete takes the database's write lock instead.
		if s.dialect != SQLite {
			if _, err := s.lockIdentity(ctx, tx, tenant, id); err != nil {
				return err
			}
		}
		q := s.rebind("DELETE FROM " + s.table("passkeys") + " WHERE tenant_id = ? AND credential_id = ? AND user_id = ?")
		res, err := tx.ExecContext(ctx, q, tenant, hex.EncodeToString(credentialID), arg)
		if err != nil {
			return fmt.Errorf("sqlstore: removing passkey: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("sqlstore: removing passkey: %w", err)
		} else if n != 1 {
			return core.ErrNotFound
		}
		// Locking reads see the latest rows, even in a transaction of
		// the application whose snapshot predates the lock.
		for _, table := range []string{"passwords", "passkeys", "links"} {
			q := "SELECT 1 FROM " + s.table(table) + " WHERE tenant_id = ? AND user_id = ? LIMIT 1"
			if s.dialect != SQLite {
				q += " FOR SHARE"
			}
			var one int
			switch err := tx.QueryRowContext(ctx, s.rebind(q), tenant, arg).Scan(&one); {
			case err == nil:
				return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountFactorsChanged, "")
			case !errors.Is(err, sql.ErrNoRows):
				return fmt.Errorf("sqlstore: reading user's %s: %w", table, err)
			}
		}
		return core.ErrLastSignIn
	})
}

func (s *Store) OAuthBySubject(ctx context.Context, tenant, kind, subject string) ([]core.OAuthRecord, error) {
	q := s.rebind("SELECT tenant_id, kind, record_key, subject, version, expires_at, data FROM " + s.table("oauth") +
		" WHERE tenant_id = ? AND kind = ? AND subject = ? ORDER BY record_key")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, kind, subject)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing OAuth records: %w", err)
	}
	defer rows.Close()
	var out []core.OAuthRecord
	for rows.Next() {
		var r core.OAuthRecord
		var gotTenant string
		var expires int64
		if err := rows.Scan(&gotTenant, &r.Kind, &r.Key, &r.Subject, &r.Version, &expires, &r.Data); err != nil {
			return nil, fmt.Errorf("sqlstore: listing OAuth records: %w", err)
		}
		if gotTenant != tenant || r.Kind != kind || r.Subject != subject {
			continue
		}
		if expires != 0 {
			r.ExpiresAt = unixNano(expires)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing OAuth records: %w", err)
	}
	return out, nil
}
