package authent

import (
	"cmp"
	"context"
	"slices"

	"github.com/tohshi/authent/internal/core"
)

type scimKey struct{ tenant, conn, typ, id string }

func (m *MemoryStore) CreateSCIMConnection(_ context.Context, tenant string, c core.SCIMConnection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[tenantKey{tenant, c.Organization}]; !ok {
		return core.ErrNotFound
	}
	for k, other := range m.scimConns {
		if k.tenant == tenant && (other.ID == c.ID || other.TokenHash == c.TokenHash) {
			return core.ErrExists
		}
	}
	c.Settings = slices.Clone(c.Settings)
	m.scimConns[tenantKey{tenant, c.ID}] = c
	return nil
}

func (m *MemoryStore) SCIMConnection(_ context.Context, tenant, id string) (core.SCIMConnection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.scimConns[tenantKey{tenant, id}]
	if !ok {
		return core.SCIMConnection{}, core.ErrNotFound
	}
	c.Settings = slices.Clone(c.Settings)
	return c, nil
}

func (m *MemoryStore) SCIMConnectionByToken(_ context.Context, tenant, hash string) (core.SCIMConnection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, c := range m.scimConns {
		if k.tenant == tenant && c.TokenHash == hash {
			c.Settings = slices.Clone(c.Settings)
			return c, nil
		}
	}
	return core.SCIMConnection{}, core.ErrNotFound
}

func (m *MemoryStore) SCIMConnections(_ context.Context, tenant, org string) ([]core.SCIMConnection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.SCIMConnection
	for k, c := range m.scimConns {
		if k.tenant == tenant && c.Organization == org {
			c.Settings = slices.Clone(c.Settings)
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b core.SCIMConnection) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (m *MemoryStore) UpdateSCIMConnection(_ context.Context, tenant string, c core.SCIMConnection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, c.ID}
	old, ok := m.scimConns[k]
	if !ok {
		return core.ErrNotFound
	}
	for ok, other := range m.scimConns {
		if ok.tenant == tenant && other.ID != c.ID && other.TokenHash == c.TokenHash {
			return core.ErrExists
		}
	}
	old.TokenHash, old.Settings = c.TokenHash, slices.Clone(c.Settings)
	m.scimConns[k] = old
	return nil
}

func (m *MemoryStore) DeleteSCIMConnection(_ context.Context, tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.scimConns[k]; !ok {
		return core.ErrNotFound
	}
	m.deleteSCIMConnectionLocked(tenant, id)
	return nil
}

func (m *MemoryStore) deleteSCIMConnectionLocked(tenant, id string) {
	delete(m.scimConns, tenantKey{tenant, id})
	for k := range m.scim {
		if k.tenant == tenant && k.conn == id {
			delete(m.scim, k)
		}
	}
}

func (m *MemoryStore) PutSCIMResource(_ context.Context, tenant string, r core.SCIMResource) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.scimConns[tenantKey{tenant, r.Connection}]; !ok {
		return 0, core.ErrNotFound
	}
	if r.Type == core.SCIMUser {
		if _, ok := m.identities[tenantKey{tenant, r.ID}]; !ok {
			return 0, core.ErrNotFound
		}
	}
	k := scimKey{tenant, r.Connection, r.Type, r.ID}
	old, ok := m.scim[k]
	switch {
	case ok && r.Version == 0:
		return 0, core.ErrExists
	case ok && old.Version != r.Version, !ok && r.Version != 0:
		return 0, core.ErrChanged
	case ok:
		r.CreatedAt = old.CreatedAt
	}
	r.Version++
	r.Data = slices.Clone(r.Data)
	m.scim[k] = r
	return r.Version, nil
}

func (m *MemoryStore) SCIMResource(_ context.Context, tenant, conn, typ, id string) (core.SCIMResource, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.scim[scimKey{tenant, conn, typ, id}]
	if !ok {
		return core.SCIMResource{}, core.ErrNotFound
	}
	r.Data = slices.Clone(r.Data)
	return r, nil
}

func (m *MemoryStore) SCIMResources(_ context.Context, tenant, conn, typ string, f core.SCIMFilter, offset, limit int) ([]core.SCIMResource, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []core.SCIMResource
	for k, r := range m.scim {
		if k.tenant == tenant && k.conn == conn && k.typ == typ &&
			(f.Name == "" || r.Name == f.Name) && (f.ExternalID == "" || r.ExternalID == f.ExternalID) {
			r.Data = slices.Clone(r.Data)
			all = append(all, r)
		}
	}
	slices.SortFunc(all, func(a, b core.SCIMResource) int { return cmp.Compare(a.ID, b.ID) })
	total := len(all)
	all = all[min(offset, total):]
	return all[:min(limit, len(all))], total, nil
}

func (m *MemoryStore) DeleteSCIMResource(_ context.Context, tenant, conn, typ, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := scimKey{tenant, conn, typ, id}
	if _, ok := m.scim[k]; !ok {
		return core.ErrNotFound
	}
	delete(m.scim, k)
	return nil
}
