package authent

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/tohshi/authent/internal/core"
)

func (m *MemoryStore) Password(_ context.Context, tenant, id string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	hash, ok := m.passwords[tenantKey{tenant, id}]
	if !ok {
		return "", core.ErrNotFound
	}
	return hash, nil
}

func (m *MemoryStore) RemovePassword(ctx context.Context, tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return core.ErrNotFound
	}
	if err := m.updatePasswordHistory(ctx, k); err != nil {
		return err
	}
	delete(m.passwords, k)
	return nil
}

func (m *MemoryStore) RemovePasswordIf(ctx context.Context, tenant, id, old string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantKey{tenant, id}
	if hash, ok := m.passwords[key]; !ok || hash != old {
		return false, nil
	}
	if err := m.updatePasswordHistory(ctx, key); err != nil {
		return false, err
	}
	delete(m.passwords, key)
	return true, nil
}

func (m *MemoryStore) ChangeEmail(_ context.Context, tenant, id, old, email string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	i, ok := m.identities[k]
	if !ok || i.Email != old {
		return core.ErrNotFound
	}
	if _, taken := m.emails[tenantKey{tenant, email}]; taken && email != old {
		return core.ErrExists
	}
	delete(m.emails, tenantKey{tenant, old})
	m.emails[tenantKey{tenant, email}] = id
	i.Email, i.EmailVerified = email, true
	m.identities[k] = i
	for h, tok := range m.flowTokens {
		if h.tenant == tenant && tok.id == id {
			delete(m.flowTokens, h)
		}
	}
	return nil
}

func (m *MemoryStore) ListIdentities(_ context.Context, tenant, prefix, after string, limit int) ([]core.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Identity
	for k, id := range m.emails {
		if k.tenant == tenant && id != "" && strings.HasPrefix(k.key, prefix) && k.key > after {
			out = append(out, m.identities[tenantKey{tenant, id}])
		}
	}
	slices.SortFunc(out, func(a, b core.Identity) int { return strings.Compare(a.Email, b.Email) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) RecoveryCodes(_ context.Context, tenant, id string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.recovery[tenantKey{tenant, id}]), nil
}

func (m *MemoryStore) RemoveTOTP(_ context.Context, tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.totp[k]; !ok {
		return core.ErrNotFound
	}
	delete(m.totp, k)
	delete(m.recovery, k)
	return nil
}

func (m *MemoryStore) RemoveFactors(_ context.Context, tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return core.ErrNotFound
	}
	delete(m.totp, k)
	delete(m.recovery, k)
	for pk, c := range m.passkeys {
		if pk.tenant == tenant && c.Subject == id {
			delete(m.passkeys, pk)
		}
	}
	return nil
}

func (m *MemoryStore) RenamePasskey(_ context.Context, tenant, id string, credentialID []byte, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, hex.EncodeToString(credentialID)}
	c, ok := m.passkeys[k]
	if !ok || c.Subject != id || !bytes.Equal(c.ID, credentialID) {
		return core.ErrNotFound
	}
	c.Name = name
	m.passkeys[k] = c
	return nil
}

func (m *MemoryStore) RemovePasskey(_ context.Context, tenant, id string, credentialID []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, hex.EncodeToString(credentialID)}
	c, ok := m.passkeys[k]
	if !ok || c.Subject != id || !bytes.Equal(c.ID, credentialID) {
		return core.ErrNotFound
	}
	if !m.signInLeft(tenant, id, k) {
		return core.ErrLastSignIn
	}
	delete(m.passkeys, k)
	return nil
}

// signInLeft reports whether identity id has a password, a link or a
// passkey other than the one under except. m.mu must be held.
func (m *MemoryStore) signInLeft(tenant, id string, except tenantKey) bool {
	if _, ok := m.passwords[tenantKey{tenant, id}]; ok {
		return true
	}
	for k, r := range m.links {
		if k.tenant == tenant && r.id == id {
			return true
		}
	}
	for k, c := range m.passkeys {
		if k.tenant == tenant && c.Subject == id && k != except {
			return true
		}
	}
	return false
}

func (m *MemoryStore) OAuthBySubject(_ context.Context, tenant, kind, subject string) ([]core.OAuthRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.OAuthRecord
	for k, r := range m.oauth {
		if k.tenant == tenant && k.kind == kind && r.Subject == subject {
			r.Data = slices.Clone(r.Data)
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b core.OAuthRecord) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}
