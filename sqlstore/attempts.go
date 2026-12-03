package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func (s *Store) ReadAttempt(ctx context.Context, tenant, key string, now time.Time) (core.AttemptWindow, error) {
	q := "SELECT window_id, attempts, expires_at FROM " + s.table("attempts") + " WHERE tenant_id = ? AND counter_key = ? AND expires_at > ?"
	w, err := scanAttempt(s.conn(ctx).QueryRowContext(ctx, s.rebind(q), tenant, key, now.UnixNano()))
	if errors.Is(err, sql.ErrNoRows) {
		return core.AttemptWindow{}, nil
	}
	return w, err
}

func (s *Store) IncrementAttempt(ctx context.Context, tenant, key string, now time.Time, fresh core.AttemptWindow) (core.AttemptWindow, error) {
	table := s.table("attempts")
	insert := "INSERT INTO " + table + " (tenant_id, counter_key, window_id, attempts, expires_at) VALUES (?,?,?,1,?)"
	args := []any{tenant, key, fresh.ID, fresh.ExpiresAt.UnixNano(), now.UnixNano(), now.UnixNano(), now.UnixNano()}
	if s.dialect == MySQL {
		// MySQL evaluates assignments left to right. Read the old expiry
		// for both the window ID and count before changing it.
		q := insert + " ON DUPLICATE KEY UPDATE" +
			" window_id = IF(expires_at <= ?, ?, window_id)," +
			" attempts = IF(expires_at <= ?, 1, attempts + 1)," +
			" expires_at = IF(expires_at <= ?, ?, expires_at)"
		mysqlArgs := []any{tenant, key, fresh.ID, fresh.ExpiresAt.UnixNano(),
			now.UnixNano(), fresh.ID, now.UnixNano(), now.UnixNano(), fresh.ExpiresAt.UnixNano()}
		var w core.AttemptWindow
		err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
			if _, err := tx.ExecContext(ctx, q, mysqlArgs...); err != nil {
				return err
			}
			read := "SELECT window_id, attempts, expires_at FROM " + table + " WHERE tenant_id = ? AND counter_key = ? FOR UPDATE"
			var err error
			w, err = scanAttempt(tx.QueryRowContext(ctx, read, tenant, key))
			return err
		})
		return w, err
	}
	q := insert + " ON CONFLICT (tenant_id, counter_key) DO UPDATE SET" +
		" window_id = CASE WHEN " + table + ".expires_at <= ? THEN excluded.window_id ELSE " + table + ".window_id END," +
		" attempts = CASE WHEN " + table + ".expires_at <= ? THEN 1 ELSE " + table + ".attempts + 1 END," +
		" expires_at = CASE WHEN " + table + ".expires_at <= ? THEN excluded.expires_at ELSE " + table + ".expires_at END" +
		" RETURNING window_id, attempts, expires_at"
	return scanAttempt(s.conn(ctx).QueryRowContext(ctx, s.rebind(q), args...))
}

func scanAttempt(row Row) (core.AttemptWindow, error) {
	var w core.AttemptWindow
	var expires int64
	if err := row.Scan(&w.ID, &w.Count, &expires); err != nil {
		return core.AttemptWindow{}, err
	}
	w.ExpiresAt = time.Unix(0, expires)
	return w, nil
}

func (s *Store) ClearAttempt(ctx context.Context, tenant, key, id string, now time.Time) (bool, error) {
	q := "DELETE FROM " + s.table("attempts") + " WHERE tenant_id = ? AND counter_key = ? AND window_id = ? AND expires_at > ?"
	r, err := s.conn(ctx).ExecContext(ctx, s.rebind(q), tenant, key, id, now.UnixNano())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

func (s *Store) ReleaseAttempt(ctx context.Context, tenant, key, id string, now time.Time) error {
	q := "UPDATE " + s.table("attempts") + " SET expires_at = CASE WHEN attempts = 1 THEN ? ELSE expires_at END, attempts = attempts - 1" +
		" WHERE tenant_id = ? AND counter_key = ? AND window_id = ? AND expires_at > ? AND attempts > 0"
	_, err := s.conn(ctx).ExecContext(ctx, s.rebind(q), now.UnixNano(), tenant, key, id, now.UnixNano())
	return err
}
