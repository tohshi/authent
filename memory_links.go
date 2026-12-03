package authent

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/tohshi/authent/internal/core"
)

// linkKey identifies an external account in a tenant.
type linkKey struct{ tenant, issuer, subject string }

type linkRecord struct {
	id   string
	link core.Link
}

func (m *MemoryStore) IdentityByLink(_ context.Context, tenant, issuer, subject string) (core.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.links[linkKey{tenant, issuer, subject}]
	if !ok {
		return core.Identity{}, core.ErrNotFound
	}
	id, ok := m.identities[tenantKey{tenant, r.id}]
	if !ok {
		return core.Identity{}, core.ErrNotFound
	}
	return id, nil
}

func (m *MemoryStore) AddLink(_ context.Context, tenant, id string, l core.Link) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[tenantKey{tenant, id}]; !ok {
		return core.ErrNotFound
	}
	return m.putLink(tenant, id, l)
}

// putLink stores a link; m.mu must be held.
func (m *MemoryStore) putLink(tenant, id string, l core.Link) error {
	k := linkKey{tenant, l.Issuer, l.Subject}
	if r, ok := m.links[k]; ok {
		if _, live := m.identities[tenantKey{tenant, r.id}]; live {
			return core.ErrExists
		}
	}
	m.links[k] = linkRecord{id: id, link: l}
	return nil
}

func (m *MemoryStore) Links(_ context.Context, tenant, id string) ([]core.Link, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Link
	for k, r := range m.links {
		if k.tenant == tenant && r.id == id {
			out = append(out, r.link)
		}
	}
	slices.SortFunc(out, func(a, b core.Link) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.Issuer, b.Issuer), cmp.Compare(a.Subject, b.Subject))
	})
	return out, nil
}

func (m *MemoryStore) RemoveLink(_ context.Context, tenant, id, issuer, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := linkKey{tenant, issuer, subject}
	if r, ok := m.links[k]; !ok || r.id != id {
		return core.ErrNotFound
	}
	delete(m.links, k)
	prefix := core.ProviderTokenLinkKey(id, issuer, subject)
	for key, row := range m.oauth {
		if key.tenant == tenant && key.kind == core.ProviderTokenKind && row.Subject == id &&
			(key.key == prefix || strings.HasPrefix(key.key, prefix+".")) {
			delete(m.oauth, key)
		}
	}
	return nil
}

// removeLinks deletes every link of an identity; m.mu must be held.
func (m *MemoryStore) removeLinks(tenant, id string) {
	for k, row := range m.oauth {
		if k.tenant == tenant && k.kind == core.ProviderTokenKind && row.Subject == id {
			delete(m.oauth, k)
		}
	}
	for k, r := range m.links {
		if k.tenant == tenant && r.id == id {
			delete(m.links, k)
		}
	}
}
