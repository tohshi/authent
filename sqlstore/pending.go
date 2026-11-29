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
	if p.Data == nil {
		p.Data = []byte{}
	}
	q := s.rebind("INSERT INTO " + s.table("pending") + " (tenant_id, token_hash, kind, subject, data, expires_at) VALUES (?,?,?,?,?,?)")
	_, err := s.conn(ctx).ExecContext(ctx, q, tenant, key, p.Kind, p.Subject, p.Data, p.ExpiresAt.UnixNano())
	if err != nil {
		return fmt.Errorf("sqlstore: storing pending flow: %w", err)
	}
	return nil
}
func (s *Store) TakePending(ctx context.Context, tenant, key string) (store.Pending, error) {
	var p store.Pending
	err := s.inTx(ctx, func(ctx context.Context, tx DBTX) error {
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
