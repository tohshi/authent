package authent

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
)

type domainKey struct{ tenant, org, domain string }

func (m *MemoryStore) AddDomain(_ context.Context, tenant string, d core.Domain) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[tenantKey{tenant, d.Organization}]; !ok {
		return core.ErrNotFound
	}
	k := domainKey{tenant, d.Organization, d.Domain}
	if _, ok := m.domainClaims[k]; ok {
		return core.ErrExists
	}
	d.VerifiedAt = time.Time{}
	m.domainClaims[k] = d
	return nil
}

func (m *MemoryStore) Domains(_ context.Context, tenant, org string) ([]core.Domain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Domain
	for k, d := range m.domainClaims {
		if k.tenant == tenant && k.org == org {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b core.Domain) int { return cmp.Compare(a.Domain, b.Domain) })
	return out, nil
}

func (m *MemoryStore) VerifyDomain(_ context.Context, tenant, org, domain string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := domainKey{tenant, org, domain}
	d, ok := m.domainClaims[k]
	if !ok {
		return core.ErrNotFound
	}
	if !d.VerifiedAt.IsZero() {
		return nil
	}
	for other, od := range m.domainClaims {
		if other.tenant == tenant && other.domain == domain && other.org != org && !od.VerifiedAt.IsZero() {
			return core.ErrExists
		}
	}
	d.VerifiedAt = at
	m.domainClaims[k] = d
	return nil
}

func (m *MemoryStore) RemoveDomain(_ context.Context, tenant, org, domain string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := domainKey{tenant, org, domain}
	if _, ok := m.domainClaims[k]; !ok {
		return core.ErrNotFound
	}
	delete(m.domainClaims, k)
	return nil
}

func (m *MemoryStore) OrganizationByDomain(_ context.Context, tenant, domain string) (core.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, d := range m.domainClaims {
		if k.tenant == tenant && k.domain == domain && !d.VerifiedAt.IsZero() {
			if o, ok := m.orgs[tenantKey{tenant, k.org}]; ok {
				o.Settings = slices.Clone(o.Settings)
				return o, nil
			}
		}
	}
	return core.Organization{}, core.ErrNotFound
}
