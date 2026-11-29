package authent

import (
	"context"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

func (m *MemoryStore) TOTP(_ context.Context, tenant, id string) (totp.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.totp[tenantKey{tenant, id}]
	if !ok {
		return totp.Credential{}, core.ErrNotFound
	}
	c.Key.Secret = append([]byte(nil), c.Key.Secret...)
	return c, nil
}
func (m *MemoryStore) SaveTOTP(_ context.Context, tenant, id string, key totp.Key, counter uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return core.ErrNotFound
	}
	key.Secret = append([]byte(nil), key.Secret...)
	m.totp[k] = totp.Credential{Subject: id, Key: key, LastCounter: counter}
	return nil
}
func (m *MemoryStore) AdvanceTOTP(_ context.Context, tenant, id string, counter uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	c, ok := m.totp[k]
	if !ok {
		return totp.ErrNotEnrolled
	}
	if counter <= c.LastCounter {
		return totp.ErrReplay
	}
	c.LastCounter = counter
	m.totp[k] = c
	return nil
}
func (m *MemoryStore) ReplaceRecovery(_ context.Context, tenant, id string, hashes []totp.RecoveryCodeHash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return core.ErrNotFound
	}
	m.recovery[k] = make(map[totp.RecoveryCodeHash]struct{}, len(hashes))
	for _, h := range hashes {
		m.recovery[k][h] = struct{}{}
	}
	return nil
}
func (m *MemoryStore) ConsumeRecovery(_ context.Context, tenant, id string, hash totp.RecoveryCodeHash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	codes := m.recovery[tenantKey{tenant, id}]
	if _, ok := codes[hash]; !ok {
		return totp.ErrInvalidRecoveryCode
	}
	delete(codes, hash)
	return nil
}

func (m *MemoryStore) EnrollTOTP(_ context.Context, tenant, id string, key totp.Key, counter uint64, hashes []totp.RecoveryCodeHash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return core.ErrNotFound
	}
	if _, ok := m.totp[k]; ok {
		return core.ErrExists
	}
	key.Secret = append([]byte(nil), key.Secret...)
	m.totp[k] = totp.Credential{Subject: id, Key: key, LastCounter: counter}
	m.recovery[k] = make(map[totp.RecoveryCodeHash]struct{}, len(hashes))
	for _, h := range hashes {
		m.recovery[k][h] = struct{}{}
	}
	return nil
}
