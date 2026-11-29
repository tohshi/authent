package authent

import (
	"context"
	"slices"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

func (m *MemoryStore) TOTP(_ context.Context, tenant, id string) (core.TOTP, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.totp[tenantKey{tenant, id}]
	if !ok {
		return core.TOTP{}, core.ErrNotFound
	}
	c.Secret = slices.Clone(c.Secret)
	return c, nil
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

func (m *MemoryStore) EnrollTOTP(_ context.Context, tenant, id string, k core.TOTP, hashes []totp.RecoveryCodeHash) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantKey{tenant, id}
	if _, ok := m.identities[key]; !ok {
		return core.ErrNotFound
	}
	if _, ok := m.totp[key]; ok {
		return core.ErrExists
	}
	k.Secret = slices.Clone(k.Secret)
	m.totp[key] = k
	m.recovery[key] = make(map[totp.RecoveryCodeHash]struct{}, len(hashes))
	for _, h := range hashes {
		m.recovery[key][h] = struct{}{}
	}
	return nil
}
