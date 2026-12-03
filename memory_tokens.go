package authent

import (
	"context"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// flowToken is a flow token, by tenant and hash.
type flowToken struct {
	id, kind string
	// passwordHash is set by a sign-up token.
	passwordHash string
	expires      time.Time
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
	m.flowTokens[tenantKey{tenant, hash}] = flowToken{id: id, kind: kind, expires: expires}
	return nil
}
func (m *MemoryStore) IssueSignUpToken(_ context.Context, tenant, id, hash, passwordHash string, expires time.Time) error {
	if passwordHash == "" {
		return errors.New("authent: sign-up token without a password hash")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[tenantKey{tenant, id}]; !ok {
		return core.ErrNotFound
	}
	m.flowTokens[tenantKey{tenant, hash}] = flowToken{id: id, kind: "verify", passwordHash: passwordHash, expires: expires}
	return nil
}
func (m *MemoryStore) FlowToken(_ context.Context, tenant, hash, kind string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[tenantKey{tenant, hash}]
	if !ok || tok.kind != kind || !tok.expires.After(now) {
		return "", core.ErrNotFound
	}
	return tok.id, nil
}
func (m *MemoryStore) ResetWithToken(ctx context.Context, tenant, hash, newHash string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[tenantKey{tenant, hash}]
	if !ok || tok.kind != "reset" || !tok.expires.After(now) {
		return "", core.ErrNotFound
	}
	k := tenantKey{tenant, tok.id}
	id, ok := m.identities[k]
	if !ok {
		return "", core.ErrNotFound
	}
	if err := m.updatePasswordHistory(ctx, k); err != nil {
		return "", err
	}
	for h, other := range m.flowTokens {
		if h.tenant == tenant && other.id == tok.id && other.kind == "reset" {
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
func (m *MemoryStore) VerifyWithToken(ctx context.Context, tenant, hash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.flowTokens[tenantKey{tenant, hash}]
	if !ok || tok.kind != "verify" || !tok.expires.After(now) {
		return core.ErrNotFound
	}
	k := tenantKey{tenant, tok.id}
	id, ok := m.identities[k]
	if !ok {
		return core.ErrNotFound
	}
	if id.EmailVerified {
		delete(m.flowTokens, tenantKey{tenant, hash})
		return nil
	}
	if tok.passwordHash != "" {
		if err := m.updatePasswordHistory(ctx, k); err != nil {
			return err
		}
	}
	for h, other := range m.flowTokens {
		if h.tenant == tenant && other.id == tok.id && other.kind == "verify" {
			delete(m.flowTokens, h)
		}
	}
	if tok.passwordHash != "" {
		m.passwords[k] = tok.passwordHash
	}
	m.removeLinks(tenant, tok.id)
	id.EmailVerified = true
	m.identities[k] = id
	return nil
}

func (m *MemoryStore) ConsumeToken(_ context.Context, tenant, hash, kind string, now time.Time) (core.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantKey{tenant, hash}
	tok, ok := m.flowTokens[key]
	if !ok || tok.kind != kind || !tok.expires.After(now) {
		return core.Identity{}, core.ErrNotFound
	}
	user, found := m.identities[tenantKey{tenant, tok.id}]
	if !found || user.Disabled || !user.EmailVerified {
		return core.Identity{}, core.ErrNotFound
	}
	delete(m.flowTokens, key)
	return user, nil
}
