package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func (s *Store) IdentityByEmail(ctx context.Context, tenant, email string) (core.Identity, error) {
	return scanUser(s.conn(ctx).QueryRowContext(ctx, s.stmt.userByEmail, tenant, email), tenant, func(i core.Identity) bool { return i.Email == email })
}
func (s *Store) IssueToken(ctx context.Context, tenant, id, kind, hash string, expires time.Time) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	if _, err = s.Identity(ctx, tenant, id); err != nil {
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("flow_tokens") + " (tenant_id, token_hash, user_id, kind, expires_at) VALUES (?,?,?,?,?)")
	_, err = s.conn(ctx).ExecContext(ctx, q, tenant, hash, arg, kind, expires.UnixNano())
	if err != nil {
		return fmt.Errorf("sqlstore: issuing flow token: %w", err)
	}
	return nil
}
func (s *Store) consumeFlowToken(ctx context.Context, tenant, hash, kind string, now time.Time, fn func(context.Context, DBTX, string) error) (string, error) {
	var id string
	err := s.inTx(ctx, func(ctx context.Context, tx DBTX) error {
		q := "SELECT tenant_id, token_hash, user_id, kind, expires_at FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND token_hash = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		var gotTenant, gotHash, gotKind string
		var expires int64
		err := tx.QueryRowContext(ctx, s.rebind(q), tenant, hash).Scan(&gotTenant, &gotHash, &id, &gotKind, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return core.ErrNotFound
		}
		if err != nil {
			return err
		}
		if gotTenant != tenant || gotHash != hash || gotKind != kind || expires <= now.UnixNano() {
			return core.ErrNotFound
		}
		if err = fn(ctx, tx, id); err != nil {
			return err
		}
		q = s.rebind("DELETE FROM " + s.table("flow_tokens") + " WHERE tenant_id = ? AND token_hash = ?")
		res, err := tx.ExecContext(ctx, q, tenant, hash)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return core.ErrNotFound
		}
		return nil
	})
	return id, err
}
func (s *Store) ResetWithToken(ctx context.Context, tenant, hash, newHash string, now time.Time) (string, error) {
	return s.consumeFlowToken(ctx, tenant, hash, "reset", now, func(ctx context.Context, tx DBTX, id string) error {
		if err := s.SetPassword(WithTx(ctx, tx), tenant, id, newHash); err != nil {
			return err
		}
		return s.DeleteSessions(WithTx(ctx, tx), tenant, id)
	})
}
func (s *Store) VerifyWithToken(ctx context.Context, tenant, hash string, now time.Time) error {
	_, err := s.consumeFlowToken(ctx, tenant, hash, "verify", now, func(ctx context.Context, tx DBTX, id string) error {
		arg, err := s.idArg(id)
		if err != nil {
			return core.ErrNotFound
		}
		u := s.users
		q := s.rebind("UPDATE " + s.usersTable() + " SET " + s.quote(u.verified.Column) + " = ? WHERE " + s.quote(u.tenant) + " = ? AND " + s.quote(u.id) + " = ?")
		res, err := tx.ExecContext(ctx, q, s.flagArg(u.verified, true), tenant, arg)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return core.ErrNotFound
		}
		return nil
	})
	return err
}
