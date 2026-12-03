package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
)

// updatePasswordHistory locks the account and password through the credential
// write. expected, when set, lets callers avoid updating history on a stale CAS.
func (s *Store) updatePasswordHistory(ctx context.Context, tx Connection, tenant, id string, arg any, expected *string) (bool, error) {
	rules := core.PasswordHistoryFrom(ctx)
	if rules.Keep == 0 {
		return true, nil
	}
	userQuery := s.stmt.userByID
	passwordQuery := s.stmt.passwordOf
	if s.dialect != SQLite {
		userQuery += " FOR UPDATE"
		passwordQuery += " FOR UPDATE"
	}
	if _, err := scanUser(tx.QueryRowContext(ctx, userQuery, tenant, arg), tenant, s.hasID(id)); err != nil {
		return false, err
	}
	current, history, err := s.readPasswordHistory(ctx, tx, tenant, arg, passwordQuery, s.dialect != SQLite)
	if err != nil {
		return false, err
	}
	if expected != nil && current != *expected {
		return false, nil
	}
	history, err = rules.Update(current, history)
	if err != nil || len(history) == 0 {
		return err == nil, err
	}
	encoded, err := json.Marshal(history)
	if err != nil {
		return false, fmt.Errorf("sqlstore: encoding password history: %w", err)
	}
	query := "INSERT INTO " + s.table("password_history") + " (tenant_id, user_id, hashes) VALUES (?, ?, ?)"
	if s.dialect == MySQL {
		query += " ON DUPLICATE KEY UPDATE hashes = VALUES(hashes)"
	} else {
		query += " ON CONFLICT (tenant_id, user_id) DO UPDATE SET hashes = excluded.hashes"
	}
	if _, err := tx.ExecContext(ctx, s.rebind(query), tenant, arg, encoded); err != nil {
		return false, fmt.Errorf("sqlstore: writing password history: %w", err)
	}
	return true, nil
}

func (s *Store) PasswordHistory(ctx context.Context, tenant, id string) (string, []string, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return "", nil, core.ErrNotFound
	}
	if _, err := s.Identity(ctx, tenant, id); err != nil {
		return "", nil, err
	}
	return s.readPasswordHistory(ctx, s.conn(ctx), tenant, arg, s.stmt.passwordOf, false)
}

func (s *Store) readPasswordHistory(ctx context.Context, db Connection, tenant string, arg any, passwordQuery string, lock bool) (string, []string, error) {
	var current string
	if err := db.QueryRowContext(ctx, passwordQuery, tenant, arg).Scan(&current); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", nil, fmt.Errorf("sqlstore: reading current password: %w", err)
	}
	query := s.rebind("SELECT hashes FROM " + s.table("password_history") + " WHERE tenant_id = ? AND user_id = ?")
	if lock {
		query += " FOR UPDATE"
	}
	var history []string
	var encoded []byte
	err := db.QueryRowContext(ctx, query, tenant, arg).Scan(&encoded)
	switch {
	case err == nil:
		if err := json.Unmarshal(encoded, &history); err != nil {
			return "", nil, fmt.Errorf("sqlstore: decoding password history: %w", err)
		}
	case !errors.Is(err, sql.ErrNoRows):
		return "", nil, fmt.Errorf("sqlstore: reading password history: %w", err)
	}
	return current, history, nil
}
