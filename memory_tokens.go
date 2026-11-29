package authent

import (
	"context"
	"time"

	"github.com/tohshi/authent/internal/core"
)

type flowToken struct {
	tenant, id, kind string
	expires          time.Time
}

func (m *MemoryStore) IdentityByEmail(_ context.Context, tenant, email string) (core.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.emails[tenantKey{tenant, email}]
	if id == "" {
		return core.Identity{}, core.ErrNotFound
	}
	return m.identities[tenantKey{tenant, id}], nil
}
func (m *MemoryStore) IssueToken(_ context.Context, tenant, id, kind, hash string, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[tenantKey{tenant, id}]; !ok {
		return core.ErrNotFound
	}
	m.flowTokens[hash] = flowToken{tenant, id, kind, expires}
	return nil
}
func (m *MemoryStore) FlowToken(_ context.Context, tenant, hash, kind string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[hash]
	if !ok || tok.tenant != tenant || tok.kind != kind || !tok.expires.After(now) {
		return "", core.ErrNotFound
	}
	return tok.id, nil
}
func (m *MemoryStore) ResetWithToken(ctx context.Context, tenant, hash, newHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[hash]
	if !ok || tok.tenant != tenant || tok.kind != "reset" || !tok.expires.After(now) {
		return "", core.ErrNotFound
	}
	delete(m.flowTokens, hash)
	k := tenantKey{tenant, tok.id}
	id, ok := m.identities[k]
	if !ok {
		return "", core.ErrNotFound
	}
	for h, other := range m.flowTokens {
		if other.tenant == tenant && other.id == tok.id && other.kind == "reset" {
			delete(m.flowTokens, h)
		}
	}
	m.passwords[k] = newHash
	if !id.EmailVerified {
		m.removeLinks(tenant, tok.id)
	}
	id.EmailVerified = true
	m.identities[k] = id
	if sessions := m.sessions[tenant]; sessions != nil {
		if err := sessions.DeleteSubject(ctx, tok.id); err != nil {
			return "", err
		}
	}
	return tok.id, nil
}
func (m *MemoryStore) VerifyWithToken(_ context.Context, tenant, hash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[hash]
	if !ok || tok.tenant != tenant || tok.kind != "verify" || !tok.expires.After(now) {
		return core.ErrNotFound
	}
	delete(m.flowTokens, hash)
	k := tenantKey{tenant, tok.id}
	id, ok := m.identities[k]
	if !ok {
		return core.ErrNotFound
	}
	if !id.EmailVerified {
		m.removeLinks(tenant, tok.id)
	}
	id.EmailVerified = true
	m.identities[k] = id
	return nil
}
