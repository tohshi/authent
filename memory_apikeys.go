package authent

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func (m *MemoryStore) CreateAPIKey(_ context.Context, tenant string, k core.APIKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch k.OwnerType {
	case core.UserType:
		if _, ok := m.identities[tenantKey{tenant, k.OwnerID}]; !ok {
			return core.ErrNotFound
		}
	case core.OrganizationType:
		if _, ok := m.orgs[tenantKey{tenant, k.OwnerID}]; !ok {
			return core.ErrNotFound
		}
	default:
		return core.ErrNotFound
	}
	if _, ok := m.apiKeys[tenantKey{tenant, k.ID}]; ok {
		return core.ErrExists
	}
	k.Data = slices.Clone(k.Data)
	m.apiKeys[tenantKey{tenant, k.ID}] = k
	return nil
}

func (m *MemoryStore) APIKey(_ context.Context, tenant, id string) (core.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[tenantKey{tenant, id}]
	if !ok {
		return core.APIKey{}, core.ErrNotFound
	}
	k.Data = slices.Clone(k.Data)
	return k, nil
}

func (m *MemoryStore) APIKeys(_ context.Context, tenant, ownerType, ownerID string) ([]core.APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.APIKey
	for k, key := range m.apiKeys {
		if k.tenant == tenant && key.OwnerType == ownerType && key.OwnerID == ownerID {
			key.Data = slices.Clone(key.Data)
			out = append(out, key)
		}
	}
	slices.SortFunc(out, func(a, b core.APIKey) int { return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

func (m *MemoryStore) RevokeAPIKey(_ context.Context, tenant, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[tenantKey{tenant, id}]
	if !ok {
		return core.ErrNotFound
	}
	if k.RevokedAt.IsZero() {
		k.RevokedAt = at
		m.apiKeys[tenantKey{tenant, id}] = k
	}
	return nil
}

// deleteAPIKeysLocked deletes the keys of an owner with m.mu held.
func (m *MemoryStore) deleteAPIKeysLocked(tenant, ownerType, ownerID string) {
	for k, key := range m.apiKeys {
		if k.tenant == tenant && key.OwnerType == ownerType && key.OwnerID == ownerID {
			delete(m.apiKeys, k)
		}
	}
}
