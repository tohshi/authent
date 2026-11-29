package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/store"
)

func (s *Store) PutPending(ctx context.Context, tenant, key string, p store.Pending) error {
	table := s.table("pending")
	db := s.conn(ctx)
	q := "INSERT INTO " + table + " (tenant_id, token_hash, kind, subject, data, expires_at) VALUES (?,?,?,?,?,?)"
	args := []any{tenant, key, p.Kind, p.Subject, nonNil(p.Data), p.ExpiresAt.UnixNano()}
	now := s.now().UnixNano()
	if s.dialect == MySQL {
		return s.putMySQLPending(ctx, db, q, args, tenant, key, p, now)
	}
	q += " ON CONFLICT (tenant_id, token_hash) DO UPDATE SET kind = excluded.kind, subject = excluded.subject, data = excluded.data, expires_at = excluded.expires_at WHERE " + table + ".expires_at <= ?"
	result, err := db.ExecContext(ctx, s.rebind(q), append(args, now)...)
	if err != nil {
		return fmt.Errorf("sqlstore: storing pending flow: %w", err)
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return store.ErrConflict
	}
	return err
}

// MySQL can report a no-op upsert as one affected row when CLIENT_FOUND_ROWS
// is set. Insert new rows and update expired rows in separate statements.
func (s *Store) putMySQLPending(ctx context.Context, db Connection, insert string, args []any, tenant, key string, p store.Pending, now int64) error {
	table := s.table("pending")
	where := " WHERE tenant_id = ? AND token_hash = ?"
	query := s.rebind("SELECT expires_at FROM " + table + where + " FOR SHARE")
	update := s.rebind("UPDATE " + table + " SET kind = ?, subject = ?, data = ?, expires_at = ?" + where + " AND expires_at <= ?")
	var insertErr error
	for range 3 {
		_, insertErr = db.ExecContext(ctx, insert, args...)
		if insertErr == nil {
			return nil
		}
		var expires int64
		if err := db.QueryRowContext(ctx, query, tenant, key).Scan(&expires); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// A concurrent take or cleanup removed the conflicting row.
				continue
			}
			return fmt.Errorf("sqlstore: storing pending flow: %w", insertErr)
		}
		if expires > now {
			return store.ErrConflict
		}
		if p.ExpiresAt.UnixNano() <= now {
			return nil // The existing and requested rows are already expired.
		}
		result, err := db.ExecContext(ctx, update, p.Kind, p.Subject, nonNil(p.Data), p.ExpiresAt.UnixNano(), tenant, key, now)
		if err != nil {
			return fmt.Errorf("sqlstore: replacing expired pending flow: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 1 {
			return nil
		}
	}
	return fmt.Errorf("sqlstore: storing pending flow: %w", insertErr)
}

func (s *Store) TakePending(ctx context.Context, tenant, key string) (store.Pending, error) {
	var p store.Pending
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := "SELECT tenant_id, token_hash, kind, subject, data, expires_at FROM " + s.table("pending") + " WHERE tenant_id = ? AND token_hash = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		var gotTenant, gotKey string
		var expires int64
		err := tx.QueryRowContext(ctx, s.rebind(q), tenant, key).Scan(&gotTenant, &gotKey, &p.Kind, &p.Subject, &p.Data, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if gotTenant != tenant || gotKey != key {
			return store.ErrNotFound
		}
		q = s.rebind("DELETE FROM " + s.table("pending") + " WHERE tenant_id = ? AND token_hash = ?")
		res, err := tx.ExecContext(ctx, q, tenant, key)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return store.ErrNotFound
		}
		p.ExpiresAt = time.Unix(0, expires)
		if !p.ExpiresAt.After(s.now()) {
			return store.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return store.Pending{}, err
	}
	return p, nil
}

func (s *Store) PeekPending(ctx context.Context, tenant, key string) (store.Pending, error) {
	q := s.rebind("SELECT tenant_id, token_hash, kind, subject, data, expires_at FROM " + s.table("pending") + " WHERE tenant_id = ? AND token_hash = ?")
	var gotTenant, gotKey string
	var expires int64
	var p store.Pending
	err := s.conn(ctx).QueryRowContext(ctx, q, tenant, key).Scan(&gotTenant, &gotKey, &p.Kind, &p.Subject, &p.Data, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Pending{}, store.ErrNotFound
	}
	if err != nil {
		return p, err
	}
	p.ExpiresAt = time.Unix(0, expires)
	if gotTenant != tenant || gotKey != key || !p.ExpiresAt.After(s.now()) {
		return store.Pending{}, store.ErrNotFound
	}
	return p, nil
}
