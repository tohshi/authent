package authent

import (
	"context"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
)

type oauthRowKey struct{ tenant, kind, key string }

func (m *MemoryStore) OAuth(_ context.Context, tenant, kind, key string) (core.OAuthRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.oauth[oauthRowKey{tenant, kind, key}]
	if !ok {
		return core.OAuthRecord{}, core.ErrNotFound
	}
	r.Data = slices.Clone(r.Data)
	return r, nil
}

func (m *MemoryStore) WriteOAuth(_ context.Context, tenant string, r core.OAuthRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := oauthRowKey{tenant, r.Kind, r.Key}
	old, ok := m.oauth[key]
	if old.Version != r.Version || ok && old.Subject != r.Subject {
		return core.ErrOAuthChanged
	}
	if r.Data == nil {
		delete(m.oauth, key)
		return nil
	}
	if r.Subject != "" {
		id, ok := m.identities[tenantKey{tenant, r.Subject}]
		if !ok || id.Disabled {
			return core.ErrNotFound
		}
	}
	// Amortize maintenance so expired grants do not accumulate in dev.
	if m.oauthWrites++; m.oauthWrites%128 == 0 {
		now := time.Now()
		for k, v := range m.oauth {
			if k != key && !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
				delete(m.oauth, k)
			}
		}
	}
	r.Version++
	r.Data = slices.Clone(r.Data)
	m.oauth[key] = r
	return nil
}
