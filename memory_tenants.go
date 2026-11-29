package authent

import (
	"context"
	"slices"

	"github.com/tohshi/authent/internal/core"
)

func (m *MemoryStore) CreateTenant(_ context.Context, t core.Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[t.ID]; ok {
		return core.ErrExists
	}
	if _, ok := m.domains[t.Domain]; ok && t.Domain != "" {
		return core.ErrExists
	}
	m.putTenant(t)
	return nil
}

func (m *MemoryStore) Tenant(_ context.Context, id string) (core.Tenant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tenants[id]
	if !ok {
		return core.Tenant{}, core.ErrNotFound
	}
	t.Settings = slices.Clone(t.Settings)
	return t, nil
}

func (m *MemoryStore) TenantByDomain(ctx context.Context, domain string) (core.Tenant, error) {
	m.mu.Lock()
	id, ok := m.domains[domain]
	m.mu.Unlock()
	if !ok || domain == "" {
		return core.Tenant{}, core.ErrNotFound
	}
	return m.Tenant(ctx, id)
}

func (m *MemoryStore) UpdateTenant(_ context.Context, t core.Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.tenants[t.ID]
	if !ok {
		return core.ErrNotFound
	}
	if id, ok := m.domains[t.Domain]; ok && t.Domain != "" && id != t.ID {
		return core.ErrExists
	}
	delete(m.domains, old.Domain)
	m.putTenant(t)
	return nil
}

func (m *MemoryStore) putTenant(t core.Tenant) {
	t.Settings = slices.Clone(t.Settings)
	m.tenants[t.ID] = t
	if t.Domain != "" {
		m.domains[t.Domain] = t.ID
	}
}
