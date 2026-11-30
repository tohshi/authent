package authent

import (
	"bytes"
	"context"
	"encoding/hex"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthn"
)

func clonePasskey(c webauthn.Credential) webauthn.Credential {
	c.ID = bytes.Clone(c.ID)
	c.UserHandle = bytes.Clone(c.UserHandle)
	c.PublicKey = bytes.Clone(c.PublicKey)
	c.Transports = append([]string(nil), c.Transports...)
	return c
}
func (m *MemoryStore) ListPasskeys(_ context.Context, tenant, id string) ([]webauthn.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []webauthn.Credential
	for k, c := range m.passkeys {
		if k.tenant == tenant && c.Subject == id {
			out = append(out, clonePasskey(c))
		}
	}
	return out, nil
}
func (m *MemoryStore) Passkey(_ context.Context, tenant string, id []byte) (webauthn.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.passkeys[tenantKey{tenant, hex.EncodeToString(id)}]
	if !ok {
		return webauthn.Credential{}, core.ErrNotFound
	}
	return clonePasskey(c), nil
}
func (m *MemoryStore) SavePasskey(_ context.Context, tenant string, c webauthn.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[tenantKey{tenant, c.Subject}]; !ok {
		return core.ErrNotFound
	}
	k := tenantKey{tenant, hex.EncodeToString(c.ID)}
	if _, ok := m.passkeys[k]; ok {
		return core.ErrExists
	}
	for tk, existing := range m.passkeys {
		if tk.tenant == tenant && existing.Subject == c.Subject && !bytes.Equal(existing.UserHandle, c.UserHandle) {
			return core.ErrExists
		}
	}
	m.passkeys[k] = clonePasskey(c)
	return nil
}
func (m *MemoryStore) UpdatePasskey(_ context.Context, tenant string, c webauthn.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, hex.EncodeToString(c.ID)}
	old, ok := m.passkeys[k]
	if !ok || old.Subject != c.Subject {
		return webauthn.ErrCredentialNotFound
	}
	// As sqlstore: a counter must grow, and one that was in use cannot
	// drop back to 0, which authenticators without a counter report.
	if c.SignCount != 0 && c.SignCount <= old.SignCount || c.SignCount == 0 && old.SignCount != 0 {
		return webauthn.ErrSignCount
	}
	old.SignCount = c.SignCount
	old.BackupState = c.BackupState
	m.passkeys[k] = old
	return nil
}
