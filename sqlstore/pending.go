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
		q = s.rebind(q)
		if _, err := db.ExecContext(ctx, q, args...); err == nil {
			return nil
		} else {
			// The failed insert can be a duplicate key. An expired row is
			// already absent to readers and can be removed before retrying.
			var expires int64
			query := s.rebind("SELECT expires_at FROM " + table + " WHERE tenant_id = ? AND token_hash = ? FOR SHARE")
			if readErr := db.QueryRowContext(ctx, query, tenant, key).Scan(&expires); readErr != nil {
				return fmt.Errorf("sqlstore: storing pending flow: %w", err)
			}
			if expires > now {
				return store.ErrConflict
			}
			del := s.rebind("DELETE FROM " + table + " WHERE tenant_id = ? AND token_hash = ? AND expires_at <= ?")
			if _, delErr := db.ExecContext(ctx, del, tenant, key, now); delErr != nil {
				return fmt.Errorf("sqlstore: removing expired pending flow: %w", delErr)
			}
			if _, retryErr := db.ExecContext(ctx, q, args...); retryErr != nil {
				if readErr := db.QueryRowContext(ctx, query, tenant, key).Scan(&expires); readErr == nil && expires > now {
					return store.ErrConflict
				}
				return fmt.Errorf("sqlstore: storing pending flow: %w", retryErr)
			}
			return nil
		}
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
