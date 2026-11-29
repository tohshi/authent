package sqlstore

import (
	"context"
	"crypto/rand"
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
	if p.Kind == "enroll_totp" {
		sealed, err := s.sealPendingTOTP(tenant, key, p.Data)
		if err != nil {
			return err
		}
		p.Data = sealed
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
	if p.Kind == "enroll_totp" {
		p.Data, err = s.openPendingTOTP(tenant, key, p.Data)
		if err != nil {
			return store.Pending{}, err
		}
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
	if p.Kind == "enroll_totp" {
		p.Data, err = s.openPendingTOTP(tenant, key, p.Data)
		if err != nil {
			return store.Pending{}, err
		}
	}
	return p, nil
}

func pendingAAD(tenant, key string) []byte { return []byte("pending_totp\x00" + tenant + "\x00" + key) }
func (s *Store) sealPendingTOTP(tenant, key string, data []byte) ([]byte, error) {
	aead, err := s.factorCipher()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, data, pendingAAD(tenant, key))...), nil
}
func (s *Store) openPendingTOTP(tenant, key string, data []byte) ([]byte, error) {
	aead, err := s.factorCipher()
	if err != nil {
		return nil, err
	}
	if len(data) < aead.NonceSize() {
		return nil, errors.New("sqlstore: malformed pending TOTP ciphertext")
	}
	return aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], pendingAAD(tenant, key))
}
