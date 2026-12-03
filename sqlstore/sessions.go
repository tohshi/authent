package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"

	"github.com/tohshi/authent/store"
)

// maxSubject is the longest session subject, in bytes. It sizes the MySQL
// column.
const maxSubject = 255

// Each session is one row keyed by tenant and token hash, with the
// subject, the version, the expiry in Unix nanoseconds and the encoded
// session. Every operation is a single statement that compares versions in
// its WHERE clause, except DeleteSessions in PostgreSQL. Rows whose tenant,
// key or subject does not exactly match the lookup are ignored, as a
// defense against non-binary collations.

func (s *Store) LoadSession(ctx context.Context, tenant, key string) (store.Session, error) {
	row := s.conn(ctx).QueryRowContext(ctx, s.stmt.loadSession, tenant, key, s.now().UnixNano())
	r, err := s.scanOneSession(row, tenant, key)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Session{}, store.ErrNotFound
	}
	return r, err
}

// scanOneSession scans the row for tenant and key, reporting a row for
// another tenant or key as sql.ErrNoRows.
func (s *Store) scanOneSession(row Row, tenant, key string) (store.Session, error) {
	gotTenant, gotKey, r, err := scanSession(row)
	if err == nil && (gotTenant != tenant || gotKey != key) {
		err = sql.ErrNoRows
	}
	return r, err
}

func scanSession(row interface{ Scan(...any) error }) (string, string, store.Session, error) {
	var (
		tenant, key      string
		r                store.Session
		version, expires int64
	)
	if err := row.Scan(&tenant, &key, &r.Subject, &version, &expires, &r.Data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", store.Session{}, err
		}
		return "", "", store.Session{}, fmt.Errorf("sqlstore: reading session: %w", err)
	}
	if version < 1 {
		return "", "", store.Session{}, fmt.Errorf("sqlstore: invalid session version %d", version)
	}
	r.Version = uint64(version)
	r.ExpiresAt = unixNano(expires)
	return tenant, key, r, nil
}

func (s *Store) SaveSession(ctx context.Context, tenant, key string, r store.Session) error {
	switch {
	case len(r.Subject) > maxSubject:
		return fmt.Errorf("sqlstore: session subject longer than %d bytes", maxSubject)
	case r.Version == 0:
		return store.ErrConflict
	case r.Version > math.MaxInt64:
		return fmt.Errorf("sqlstore: session version %d out of range", r.Version)
	case r.Version == 1:
		if core.SessionEvent(ctx) != core.AccountSignInSucceeded {
			return s.insertSession(ctx, s.conn(ctx), tenant, key, r)
		}
		return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
			if err := s.insertSession(ctx, tx, tenant, key, r); err != nil {
				return err
			}
			return s.writeAccountEvent(ctx, tx, tenant, r.Subject, core.AccountSignInSucceeded, "")
		})
	}
	res, err := s.conn(ctx).ExecContext(ctx, s.stmt.updateSession,
		int64(r.Version), r.ExpiresAt.UnixNano(), r.Data, tenant, key, int64(r.Version-1), s.now().UnixNano())
	return changed(res, err, "saving")
}

func (s *Store) insertSession(ctx context.Context, db Connection, tenant, key string, r store.Session) error {
	// An expired row counts as deleted, so it must not block the insert.
	// Removing it first is safe without a transaction: only another insert
	// could take the key in between, and then this one fails as it should.
	if _, err := db.ExecContext(ctx, s.stmt.deleteExpiredKey, tenant, key, s.now().UnixNano()); err != nil {
		return fmt.Errorf("sqlstore: deleting expired session: %w", err)
	}
	res, err := db.ExecContext(ctx, s.stmt.insertSession, tenant, key, r.Subject, int64(1), r.ExpiresAt.UnixNano(), r.Data)
	if s.dialect != MySQL {
		// ON CONFLICT DO NOTHING inserts no row for a taken key.
		return changed(res, err, "inserting")
	}
	if err == nil {
		return nil
	}
	// MySQL drivers report duplicate keys differently, so look for the
	// row.
	if _, lookErr := s.scanOneSession(db.QueryRowContext(ctx, s.stmt.loadAnySession, tenant, key), tenant, key); lookErr == nil {
		return store.ErrConflict
	}
	return fmt.Errorf("sqlstore: inserting session: %w", err)
}

// changed returns store.ErrConflict unless the statement affected a row.
func changed(res sql.Result, err error, op string) error {
	if err != nil {
		return fmt.Errorf("sqlstore: %s session: %w", op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlstore: %s session: %w", op, err)
	}
	if n == 0 {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) DeleteSession(ctx context.Context, tenant, key string, version uint64) error {
	if version == 0 && core.SessionEvent(ctx) == core.AccountSessionRevoked {
		return s.revokeSession(ctx, tenant, key)
	}
	db := s.conn(ctx)
	if version == 0 {
		if _, err := db.ExecContext(ctx, s.stmt.deleteSession, tenant, key); err != nil {
			return fmt.Errorf("sqlstore: deleting session: %w", err)
		}
		return nil
	}
	if version > math.MaxInt64 {
		return store.ErrConflict
	}
	res, err := db.ExecContext(ctx, s.stmt.deleteVersion, tenant, key, int64(version), s.now().UnixNano())
	return changed(res, err, "deleting")
}

func (s *Store) revokeSession(ctx context.Context, tenant, key string) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := s.stmt.loadAnySession
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		r, err := s.scanOneSession(tx.QueryRowContext(ctx, q, tenant, key), tenant, key)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.stmt.deleteSession, tenant, key); err != nil {
			return fmt.Errorf("sqlstore: deleting session: %w", err)
		}
		if r.ExpiresAt.After(s.now()) {
			if err := s.writeAccountEvent(ctx, tx, tenant, r.Subject, core.AccountSessionRevoked, ""); err != nil {
				return err
			}
		}
		op := core.AdminOperationFrom(ctx)
		if op.Action == string(authent.AdminRevokeUserSession) {
			return s.auditChange(ctx, tx, authent.AdminRevokeUserSession, tenant, "", r.Subject, authent.AdminAuditDetails{RelatedID: op.ResourceID})
		}
		return nil
	})
}

func (s *Store) ListSessions(ctx context.Context, tenant, subject string) (map[string]store.Session, error) {
	rows, err := s.conn(ctx).QueryContext(ctx, s.stmt.listSessions, tenant, subject, s.now().UnixNano())
	if err != nil {
		return nil, fmt.Errorf("sqlstore: listing sessions: %w", err)
	}
	defer rows.Close()
	out := map[string]store.Session{}
	for rows.Next() {
		gotTenant, key, r, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		if gotTenant == tenant && r.Subject == subject {
			out[key] = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: listing sessions: %w", err)
	}
	return out, nil
}

func (s *Store) DeleteSessions(ctx context.Context, tenant, subject string) error {
	audit := core.SessionEvent(ctx) == core.AccountSessionRevoked
	if s.dialect != Postgres {
		if !audit {
			return s.deleteSubjectSessions(ctx, s.conn(ctx), tenant, subject, false)
		}
		return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
			return s.deleteSubjectSessions(ctx, tx, tenant, subject, true)
		})
	}
	del := func(ctx context.Context, tx Connection) error {
		// Wait for in-flight writers before taking the DELETE's snapshot,
		// then prevent new writes until the subject's rows are gone.
		// Without this, a concurrent rotation can replace the only row
		// after DELETE starts.
		if _, err := tx.ExecContext(ctx, "LOCK TABLE "+s.table("sessions")+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return fmt.Errorf("sqlstore: locking sessions: %w", err)
		}
		return s.deleteSubjectSessions(ctx, tx, tenant, subject, audit)
	}
	if tx := txFrom(ctx); tx != nil {
		// The lock lasts until the caller's transaction ends, and in a
		// REPEATABLE READ transaction the snapshot may predate it.
		if audit {
			return s.inTx(ctx, del)
		}
		return del(ctx, tx)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("sqlstore: beginning session deletion: %w", err)
	}
	defer rollback(ctx, tx)
	if err := del(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("sqlstore: committing session deletion: %w", err)
	}
	return nil
}

func (s *Store) deleteSubjectSessions(ctx context.Context, tx Connection, tenant, subject string, audit bool) error {
	res, err := tx.ExecContext(ctx, s.stmt.deleteSubject, tenant, subject)
	if err != nil {
		return fmt.Errorf("sqlstore: deleting sessions of subject: %w", err)
	}
	op := core.AdminOperationFrom(ctx)
	admin := op.Origin == "support" && (audit || op.Action == string(authent.AdminDeleteUser))
	if !audit && !admin {
		return nil
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	if audit {
		if err := s.writeAccountEvent(ctx, tx, tenant, subject, core.AccountSessionRevoked, ""); err != nil {
			return err
		}
	}
	if admin {
		return s.auditChange(ctx, tx, authent.AdminRevokeUserSessions, tenant, "", subject, authent.AdminAuditDetails{Affected: &n})
	}
	return nil
}

// DeleteExpired removes expired sessions, pending challenges, flow tokens,
// OAuth records and attempt windows. Call it periodically to clean up storage.
func (s *Store) DeleteExpired(ctx context.Context) error {
	if _, err := s.conn(ctx).ExecContext(ctx, s.stmt.deleteExpired, s.now().UnixNano()); err != nil {
		return fmt.Errorf("sqlstore: deleting expired sessions: %w", err)
	}
	for _, name := range []string{"pending", "flow_tokens", "oauth", "attempts"} {
		q := s.rebind("DELETE FROM " + s.table(name) + " WHERE expires_at <> 0 AND expires_at <= ?")
		if _, err := s.conn(ctx).ExecContext(ctx, q, s.now().UnixNano()); err != nil {
			return fmt.Errorf("sqlstore: deleting expired %s: %w", name, err)
		}
	}
	return nil
}

// Ephemeral returns s, which keeps sessions in the same database.
func (s *Store) Ephemeral() store.Store { return s }
