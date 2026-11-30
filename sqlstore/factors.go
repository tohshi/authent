package sqlstore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

func (s *Store) TOTP(ctx context.Context, tenant, id string) (core.TOTP, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return core.TOTP{}, core.ErrNotFound
	}
	var secret []byte
	var counter int64
	q := s.rebind("SELECT secret, last_counter FROM " + s.table("totp") + " WHERE tenant_id = ? AND user_id = ?")
	err = s.conn(ctx).QueryRowContext(ctx, q, tenant, arg).Scan(&secret, &counter)
	if errors.Is(err, sql.ErrNoRows) {
		return core.TOTP{}, core.ErrNotFound
	}
	if err != nil {
		return core.TOTP{}, fmt.Errorf("sqlstore: loading TOTP: %w", err)
	}
	if counter < 0 {
		return core.TOTP{}, errors.New("sqlstore: negative TOTP counter")
	}
	return core.TOTP{Secret: secret, LastCounter: uint64(counter)}, nil
}

func (s *Store) saveTOTP(ctx context.Context, tx Connection, tenant, id string, k core.TOTP) error {
	if k.LastCounter > 1<<63-1 {
		return errors.New("sqlstore: TOTP counter overflow")
	}
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	if _, err = scanUser(tx.QueryRowContext(ctx, s.stmt.userByID, tenant, arg), tenant, s.hasID(id)); err != nil {
		return err
	}
	q := s.rebind("INSERT INTO " + s.table("totp") + " (tenant_id,user_id,secret,last_counter) VALUES (?,?,?,?)")
	if _, err = tx.ExecContext(ctx, q, tenant, arg, k.Secret, int64(k.LastCounter)); err != nil {
		return fmt.Errorf("sqlstore: enrolling TOTP: %w", err)
	}
	return nil
}

func (s *Store) AdvanceTOTP(ctx context.Context, tenant, id string, counter uint64) error {
	if counter > 1<<63-1 {
		return totp.ErrReplay
	}
	arg, err := s.idArg(id)
	if err != nil {
		return totp.ErrNotEnrolled
	}
	q := s.rebind("UPDATE " + s.table("totp") + " SET last_counter = ? WHERE tenant_id = ? AND user_id = ? AND last_counter < ?")
	res, err := s.conn(ctx).ExecContext(ctx, q, int64(counter), tenant, arg, int64(counter))
	if err != nil {
		return fmt.Errorf("sqlstore: advancing TOTP: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return totp.ErrReplay
	}
	return nil
}
func (s *Store) ReplaceRecovery(ctx context.Context, tenant, id string, hashes []totp.RecoveryCodeHash) error {
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	return s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		deleteCodes := func() error {
			q := s.rebind("DELETE FROM " + s.table("recovery_codes") + " WHERE tenant_id = ? AND user_id = ?")
			_, err := tx.ExecContext(ctx, q, tenant, arg)
			return err
		}
		// In SQLite, write first, so that the transaction holds the write
		// lock before it reads.
		if s.dialect == SQLite {
			if err := deleteCodes(); err != nil {
				return err
			}
		}
		// Lock the key before the codes, in the order of RemoveTOTP, so
		// that a concurrent RemoveTOTP either waits for the new codes,
		// which it then deletes, or ends the key first.
		q := "SELECT last_counter FROM " + s.table("totp") + " WHERE tenant_id = ? AND user_id = ?"
		if s.dialect != SQLite {
			q += " FOR UPDATE"
		}
		var counter int64
		switch err := tx.QueryRowContext(ctx, s.rebind(q), tenant, arg).Scan(&counter); {
		case errors.Is(err, sql.ErrNoRows):
			return core.ErrNotFound
		case err != nil:
			return fmt.Errorf("sqlstore: reading TOTP: %w", err)
		}
		if s.dialect != SQLite {
			if err := deleteCodes(); err != nil {
				return err
			}
		}
		q = s.rebind("INSERT INTO " + s.table("recovery_codes") + " (tenant_id,user_id,hash) VALUES (?,?,?)")
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx, q, tenant, arg, hex.EncodeToString(h[:])); err != nil {
				return err
			}
		}
		return s.writeAccountEvent(ctx, tx, tenant, id, core.AccountFactorsChanged, "")
	})
}
func (s *Store) ConsumeRecovery(ctx context.Context, tenant, id string, hash totp.RecoveryCodeHash) error {
	arg, err := s.idArg(id)
	if err != nil {
		return totp.ErrInvalidRecoveryCode
	}
	q := s.rebind("DELETE FROM " + s.table("recovery_codes") + " WHERE tenant_id = ? AND user_id = ? AND hash = ?")
	res, err := s.conn(ctx).ExecContext(ctx, q, tenant, arg, hex.EncodeToString(hash[:]))
	if err != nil {
		return fmt.Errorf("sqlstore: consuming recovery code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return totp.ErrInvalidRecoveryCode
	}
	return nil
}

func (s *Store) EnrollTOTP(ctx context.Context, tenant, id string, k core.TOTP, hashes []totp.RecoveryCodeHash) error {
	err := s.inTx(ctx, func(ctx context.Context, tx Connection) error {
		if err := s.saveTOTP(ctx, tx, tenant, id, k); err != nil {
			return err
		}
		return s.ReplaceRecovery(ctx, tenant, id, hashes)
	})
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		// A key that is already enrolled makes the insert fail with a
		// unique violation, which drivers report differently.
		if _, lookupErr := s.TOTP(ctx, tenant, id); lookupErr == nil {
			return core.ErrExists
		}
	}
	return err
}
