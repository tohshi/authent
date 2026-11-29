package sqlstore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

func (s *Store) factorCipher() (cipher.AEAD, error) {
	if len(s.credentialKey) != 32 {
		return nil, errors.New("sqlstore: CredentialKey is required for TOTP")
	}
	block, err := aes.NewCipher(s.credentialKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func factorAAD(tenant, id string) []byte { return []byte("totp\x00" + tenant + "\x00" + id) }

func (s *Store) TOTP(ctx context.Context, tenant, id string) (totp.Credential, error) {
	arg, err := s.idArg(id)
	if err != nil {
		return totp.Credential{}, core.ErrNotFound
	}
	var ciphertext []byte
	var counter int64
	q := s.rebind("SELECT secret, last_counter FROM " + s.table("totp") + " WHERE tenant_id = ? AND user_id = ?")
	err = s.conn(ctx).QueryRowContext(ctx, q, tenant, arg).Scan(&ciphertext, &counter)
	if errors.Is(err, sql.ErrNoRows) {
		return totp.Credential{}, core.ErrNotFound
	}
	if err != nil {
		return totp.Credential{}, fmt.Errorf("sqlstore: loading TOTP: %w", err)
	}
	aead, err := s.factorCipher()
	if err != nil {
		return totp.Credential{}, err
	}
	if len(ciphertext) < aead.NonceSize() {
		return totp.Credential{}, errors.New("sqlstore: malformed TOTP ciphertext")
	}
	raw, err := aead.Open(nil, ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():], factorAAD(tenant, id))
	if err != nil {
		return totp.Credential{}, fmt.Errorf("sqlstore: decrypting TOTP: %w", err)
	}
	var key totp.Key
	if err = json.Unmarshal(raw, &key); err != nil {
		return totp.Credential{}, fmt.Errorf("sqlstore: decoding TOTP: %w", err)
	}
	if err = key.Validate(); err != nil {
		return totp.Credential{}, fmt.Errorf("sqlstore: stored TOTP key: %w", err)
	}
	if counter < 0 {
		return totp.Credential{}, errors.New("sqlstore: negative TOTP counter")
	}
	return totp.Credential{Subject: id, Key: key, LastCounter: uint64(counter)}, nil
}
func (s *Store) SaveTOTP(ctx context.Context, tenant, id string, key totp.Key, counter uint64) error {
	if err := key.Validate(); err != nil {
		return err
	}
	if counter > 1<<63-1 {
		return errors.New("sqlstore: TOTP counter overflow")
	}
	arg, err := s.idArg(id)
	if err != nil {
		return core.ErrNotFound
	}
	if _, err = s.Identity(ctx, tenant, id); err != nil {
		return err
	}
	aead, err := s.factorCipher()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	secret := append(nonce, aead.Seal(nil, nonce, raw, factorAAD(tenant, id))...)
	q := s.rebind("INSERT INTO " + s.table("totp") + " (tenant_id,user_id,secret,last_counter) VALUES (?,?,?,?)")
	_, err = s.conn(ctx).ExecContext(ctx, q, tenant, arg, secret, int64(counter))
	if err != nil {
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
	if _, err = s.Identity(ctx, tenant, id); err != nil {
		return err
	}
	return s.inTx(ctx, func(ctx context.Context, tx DBTX) error {
		q := s.rebind("DELETE FROM " + s.table("recovery_codes") + " WHERE tenant_id = ? AND user_id = ?")
		if _, err := tx.ExecContext(ctx, q, tenant, arg); err != nil {
			return err
		}
		q = s.rebind("INSERT INTO " + s.table("recovery_codes") + " (tenant_id,user_id,hash) VALUES (?,?,?)")
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx, q, tenant, arg, hex.EncodeToString(h[:])); err != nil {
				return err
			}
		}
		return nil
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

func (s *Store) EnrollTOTP(ctx context.Context, tenant, id string, key totp.Key, counter uint64, hashes []totp.RecoveryCodeHash) error {
	err := s.inTx(ctx, func(ctx context.Context, tx DBTX) error {
		ctx = WithTx(ctx, tx)
		if err := s.SaveTOTP(ctx, tenant, id, key, counter); err != nil {
			return err
		}
		return s.ReplaceRecovery(ctx, tenant, id, hashes)
	})
	if err != nil {
		if _, lookupErr := s.TOTP(ctx, tenant, id); lookupErr == nil {
			return core.ErrExists
		}
	}
	return err
}
