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

func (s *Store) IdentityByEmail(ctx context.Context, tenant, email string) (core.Identity, error) {
	return scanUser(s.conn(ctx).QueryRowContext(ctx, s.stmt.userByEmail, tenant, email), tenant, func(i core.Identity) bool { return i.Email == email })
}
func (s *Store) IssueToken(ctx context.Context, tenant, id, kind, hash string, expires time.Time) error {
	return s.issueToken(ctx, tenant, id, kind, hash, "", expires)
}

func (s *Store) IssueSignUpToken(ctx context.Context, tenant, id, hash, passwordHash string, expires time.Time) error {
	if passwordHash == "" {
		return errors.New("sqlstore: sign-up token without a password hash")
	}
	return s.issueToken(ctx, tenant, id, "verify", hash, passwordHash, expires)
}

func (s *Store) issueToken(ctx context.Context, tenant, id, kind, hash, passwordHash string, expires time.Time) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	if _, err = s.Identity(ctx, tenant, id); err != nil {
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("flow_tokens") + " (tenant_id, token_hash, user_id, kind, password_hash, expires_at) VALUES (?,?,?,?,?,?)")
	write := func(ctx context.Context, conn Connection) error {
		_, err := conn.ExecContext(ctx, q, tenant, hash, arg, kind, passwordHash, expires.UnixNano())
		if err != nil {
			return fmt.Errorf("sqlstore: issuing flow token: %w", err)
		}
		return nil
	}
	if core.AdminOperationFrom(ctx).Action != string(authent.AdminIssueMFAEnrollmentProof) {
		return write(ctx, s.conn(ctx))
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if _, err := s.lockIdentity(ctx, tx, tenant, id); err != nil {
			return err
		}
		if err := write(ctx, tx); err != nil {
			return err
		}
		return s.auditChange(ctx, tx, authent.AdminIssueMFAEnrollmentProof, tenant, "", id, authent.AdminAuditDetails{})
	})
}

// FlowToken returns the user ID of an unexpired token of kind without
// consuming it.
func (s *Store) FlowToken(ctx context.Context, tenant, hash, kind string, now time.Time) (string, error) {
	id, _, err := s.lookUpFlowToken(ctx, s.conn(ctx), tenant, hash, kind, now, false)
	return id, err
}

// lookUpFlowToken returns the user ID and the password hash of a token.
func (s *Store) lookUpFlowToken(ctx context.Context, db Connection, tenant, hash, kind string, now time.Time, lock bool) (string, string, error) {
	q := "SELECT tenant_id, token_hash, user_id, kind, password_hash, expires_at FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND token_hash = ?"
	if lock && s.dialect != SQLite {
		q += " FOR UPDATE"
	}
	var id, gotTenant, gotHash, gotKind, passwordHash string
	var expires int64
	err := db.QueryRowContext(ctx, s.rebind(q), tenant, hash).Scan(&gotTenant, &gotHash, &id, &gotKind, &passwordHash, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", core.ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("sqlstore: reading flow token: %w", err)
	}
	if gotTenant != tenant || gotHash != hash || gotKind != kind || expires <= now.UnixNano() {
		return "", "", core.ErrNotFound
	}
	return id, passwordHash, nil
}

// consumeFlowToken deletes an unexpired token of kind and runs fn with its
// user ID and password hash in the same transaction.
func (s *Store) consumeFlowToken(ctx context.Context, tenant, hash, kind string, now time.Time, fn func(context.Context, Connection, string, string) error) (string, error) {
	var id string
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		var err error
		var passwordHash string
		id, passwordHash, err = s.lookUpFlowToken(ctx, tx, tenant, hash, kind, now, true)
		if err != nil {
			return err
		}
		q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND token_hash = ?")
		res, err := tx.ExecContext(ctx, q, tenant, hash)
		if err != nil {
			return fmt.Errorf("sqlstore: consuming flow token: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			// A concurrent use consumed it first.
			return core.ErrNotFound
		}
		return fn(ctx, tx, id, passwordHash)
	})
	return id, err
}

func (s *Store) ResetWithToken(ctx context.Context, tenant, hash, newHash string, now time.Time) (string, error) {
	return s.consumeFlowToken(ctx, tenant, hash, "reset", now, func(ctx context.Context, tx Connection, id, _ string) error {
		arg, err := s.idArg(id)
		if err != nil {
			return core.ErrNotFound
		}
		// The other reset tokens of the user must not undo this reset.
		q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND user_id = ? AND kind = ?")
		if _, err := tx.ExecContext(ctx, q, tenant, arg, "reset"); err != nil {
			return fmt.Errorf("sqlstore: deleting reset tokens: %w", err)
		}
		if err := s.SetPassword(ctx, tenant, id, newHash); err != nil {
			return err
		}
		// The token was delivered to the address, which proves it.
		changed, err := s.markVerified(ctx, tx, tenant, id)
		if err != nil {
			return err
		}
		if changed {
			if err := s.writeAccountEvent(ctx, tx, tenant, id, core.AccountEmailVerified, ""); err != nil {
				return err
			}
			// Whoever registered the unverified address may have
			// linked an account of their own.
			if err := s.removeLinks(ctx, tx, tenant, id, arg); err != nil {
				return err
			}
		}
		return s.DeleteSessions(core.WithSessionEvent(ctx, core.AccountSessionRevoked), tenant, id)
	})
}

func (s *Store) VerifyWithToken(ctx context.Context, tenant, hash string, now time.Time) error {
	_, err := s.consumeFlowToken(ctx, tenant, hash, "verify", now, func(ctx context.Context, tx Connection, id, passwordHash string) error {
		changed, err := s.markVerified(ctx, tx, tenant, id)
		if err != nil || !changed {
			return err
		}
		arg, err := s.idArg(id)
		if err != nil {
			return core.ErrNotFound
		}
		// The other verification tokens may come from sign-ups by
		// someone else and must not set their password later.
		q := s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND user_id = ? AND kind = ?")
		if _, err := tx.ExecContext(ctx, q, tenant, arg, "verify"); err != nil {
			return fmt.Errorf("sqlstore: deleting verification tokens: %w", err)
		}
		if passwordHash != "" {
			if err := s.SetPassword(ctx, tenant, id, passwordHash); err != nil {
				return err
			}
		}
		// As for a reset: links made before the address was proven may
		// be anyone's.
		if err := s.removeLinks(ctx, tx, tenant, id, arg); err != nil {
			return err
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountEmailVerified, "")
	})
	return err
}

// markVerified sets the email verified flag of a user unless it is set,
// so that a time column keeps the first verification. It reports whether
// it set the flag.
func (s *Store) markVerified(ctx context.Context, tx Connection, tenant, id string) (bool, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return false, core.ErrNotFound
	}
	q := s.stmt.userByID
	if s.dialect != SQLite {
		q += " FOR UPDATE"
	}
	user, err := scanUser(tx.QueryRowContext(ctx, q, tenant, arg), tenant, s.hasID(id))
	if err != nil {
		return false, err
	}
	if user.EmailVerified {
		return false, nil
	}
	u := s.users
	q = s.rebind("UPDATE " + s.usersTable() + " SET " + s.quote(u.verified.Column) + " = ? WHERE " + s.quote(u.tenant) + " = ? AND " + s.quote(u.id) + " = ?")
	if _, err := tx.ExecContext(ctx, q, s.flagArg(u.verified, true), tenant, arg); err != nil {
		return false, fmt.Errorf("sqlstore: marking email verified: %w", err)
	}
	return true, nil
}

func (s *Store) ConsumeToken(ctx context.Context, tenant, hash, kind string, now time.Time) (core.Identity, error) {
	var user core.Identity
	_, err := s.consumeFlowToken(ctx, tenant, hash, kind, now, func(ctx context.Context, _ Connection, id, _ string) error {
		var err error
		user, err = s.Identity(ctx, tenant, id)
		if err == nil && (user.Disabled || !user.EmailVerified) {
			return core.ErrNotFound
		}
		return err
	})
	return user, err
}
