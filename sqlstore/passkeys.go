package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthn"
)

func (s *Store) ListPasskeys(ctx context.Context, tenant, id string) ([]webauthn.Credential, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return nil, core.ErrNotFound
	}
	q := s.rebind("SELECT data FROM " + s.table("passkeys") + " WHERE tenant_id = ? AND user_id = ?")
	rows, err := s.conn(ctx).QueryContext(ctx, q, tenant, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var raw []byte
		var c webauthn.Credential
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		if c.Subject != id {
			return nil, errors.New("sqlstore: passkey subject mismatch")
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) Passkey(ctx context.Context, tenant string, id []byte) (webauthn.Credential, error) {
	var raw []byte
	q := s.rebind("SELECT data FROM " + s.table("passkeys") + " WHERE tenant_id = ? AND credential_id = ?")
	err := s.conn(ctx).QueryRowContext(ctx, q, tenant, hex.EncodeToString(id)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return webauthn.Credential{}, core.ErrNotFound
	}
	if err != nil {
		return webauthn.Credential{}, err
	}
	var c webauthn.Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if !bytes.Equal(c.ID, id) {
		return webauthn.Credential{}, core.ErrNotFound
	}
	return c, nil
}
func (s *Store) SavePasskey(ctx context.Context, tenant string, c webauthn.Credential) error {
	err := s.savePasskey(ctx, tenant, c)
	if err != nil && !errors.Is(err, core.ErrExists) && !errors.Is(err, core.ErrNotFound) {
		// A credential ID that is already registered, possibly by a
		// racing registration, makes the insert fail with a unique
		// violation, which drivers report differently. Once the failed
		// work is rolled back, a fresh read tells.
		if _, lookErr := s.Passkey(ctx, tenant, c.ID); lookErr == nil {
			return core.ErrExists
		}
	}
	return err
}

func (s *Store) savePasskey(ctx context.Context, tenant string, c webauthn.Credential) error {
	arg, err := s.idArg(c.Subject)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := s.stmt.userByID
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		if _, err := scanUser(tx.QueryRowContext(ctx, q, tenant, arg), tenant, s.hasID(c.Subject)); err != nil {
			return err
		}
		existing, err := s.ListPasskeys(WithConnection(ctx, tx), tenant, c.Subject)
		if err != nil {
			return err
		}
		for _, other := range existing {
			if !bytes.Equal(other.UserHandle, c.UserHandle) {
				return core.ErrExists
			}
		}
		if err := s.insertPasskey(ctx, tx, tenant, arg, c); err != nil {
			return err
		}
		return s.writeAccountEvent(ctx, tx, tenant, c.Subject, core.AccountFactorsChanged, "")
	})
}

func (s *Store) insertPasskey(ctx context.Context, tx Connection, tenant string, userID any, c webauthn.Credential) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("passkeys") + " (tenant_id, credential_id, user_id, sign_count, data) VALUES (?,?,?,?,?)")
	if _, err := tx.ExecContext(ctx, q, tenant, hex.EncodeToString(c.ID), userID, c.SignCount, raw); err != nil {
		return fmt.Errorf("sqlstore: saving passkey: %w", err)
	}
	return nil
}

func (s *Store) UpdatePasskey(ctx context.Context, tenant string, c webauthn.Credential) error {
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		q := "SELECT data, sign_count FROM " + s.table("passkeys") + " WHERE tenant_id = ? AND credential_id = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		var previous []byte
		var count int64
		err := tx.QueryRowContext(ctx, s.rebind(q), tenant, hex.EncodeToString(c.ID)).Scan(&previous, &count)
		if errors.Is(err, sql.ErrNoRows) {
			return webauthn.ErrCredentialNotFound
		}
		if err != nil {
			return err
		}
		var old webauthn.Credential
		if err := json.Unmarshal(previous, &old); err != nil {
			return err
		}
		if old.Subject != c.Subject || !bytes.Equal(old.ID, c.ID) {
			return webauthn.ErrCredentialNotFound
		}
		if count < 0 || (c.SignCount != 0 && int64(c.SignCount) <= count) || (c.SignCount == 0 && count != 0) {
			return webauthn.ErrSignCount
		}
		// A rename since c was read is kept.
		c.Name, c.CreatedAt = old.Name, old.CreatedAt
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		q = s.rebind("UPDATE " + s.table("passkeys") + " SET sign_count = ?, data = ? WHERE tenant_id = ? AND credential_id = ?")
		_, err = tx.ExecContext(ctx, q, c.SignCount, raw, tenant, hex.EncodeToString(c.ID))
		if err != nil {
			return fmt.Errorf("sqlstore: updating passkey: %w", err)
		}
		return nil
	})
}
