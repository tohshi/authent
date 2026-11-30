package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

// Device grants share the subject index and revocation of sessions.
const deviceRecord = `{"kind":"remembered_device"}`

func deviceKey(id string) string {
	sum := sha256.Sum256([]byte("remembered-device:" + id))
	return b64.EncodeToString(sum[:])
}

func (m *Manager) Remember(ctx context.Context, s *Session, expires time.Time) (time.Time, error) {
	key := deviceKey(s.ID())
	err := m.store.Save(ctx, key, Record{Subject: s.Subject(), Version: 1, ExpiresAt: expires, Data: []byte(deviceRecord)})
	if errors.Is(err, ErrConflict) {
		record, err := m.store.Load(ctx, key)
		if err != nil {
			return time.Time{}, err
		}
		if record.Subject != s.Subject() || !bytes.Equal(record.Data, []byte(deviceRecord)) {
			return time.Time{}, ErrInvalidSession
		}
		expires = record.ExpiresAt
	} else if err != nil {
		return time.Time{}, err
	}

	// If the session was revoked while the grant was being written, make
	// sure the grant is removed as well.
	active, err := m.Active(ctx, s.Subject(), s.Handle())
	if err != nil || !active {
		if cleanupErr := m.store.Delete(ctx, key, 0); cleanupErr != nil {
			return time.Time{}, errors.Join(err, cleanupErr)
		}
		if err != nil {
			return time.Time{}, err
		}
		return time.Time{}, ErrInvalidSession
	}
	return expires, nil
}

func (m *Manager) DeviceTrusted(ctx context.Context, subject, id string) (bool, error) {
	r, err := m.store.Load(ctx, deviceKey(id))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && r.Subject == subject && bytes.Equal(r.Data, []byte(deviceRecord)) && m.now().Before(r.ExpiresAt), err
}

func (m *Manager) RevokeDevice(ctx context.Context, subject, id string) error {
	if _, ok := decodeToken(id); !ok {
		return nil
	}
	ok, err := m.DeviceTrusted(ctx, subject, id)
	if err != nil || !ok {
		return err
	}
	return m.store.Delete(ctx, deviceKey(id), 0)
}

func (m *Manager) RevokeOtherDevices(ctx context.Context, subject, keepID string) error {
	records, err := m.store.List(ctx, subject)
	if err != nil {
		return err
	}
	keepKey := deviceKey(keepID)
	for key, r := range records {
		if r.Subject == subject && key != keepKey && bytes.Equal(r.Data, []byte(deviceRecord)) {
			if err := m.store.Delete(ctx, key, 0); err != nil {
				return err
			}
		}
	}
	return nil
}
