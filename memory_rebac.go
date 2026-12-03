package authent

import (
	"context"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

type memoryRelationships struct {
	*rebac.MemoryStore
	m      *MemoryStore
	tenant string
}

func (m *MemoryStore) Relationships(tenant string) core.RelationshipStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.tuples[tenant]
	if s == nil {
		s = rebac.NewMemoryStore()
		m.tuples[tenant] = s
	}
	return memoryRelationships{s, m, tenant}
}

func (s memoryRelationships) Write(ctx context.Context, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, id := range core.RelationshipUsers(writes) {
		if _, ok := s.m.identities[tenantKey{s.tenant, id}]; !ok {
			return 0, core.ErrNotFound
		}
	}
	return s.MemoryStore.Write(ctx, writes, deletes)
}

func (m *MemoryStore) DeleteIdentity(ctx context.Context, tenant, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantKey{tenant, id}
	u, ok := m.identities[key]
	if !ok {
		return core.ErrNotFound
	}
	if sessions := m.sessions[tenant]; sessions != nil {
		if err := sessions.DeleteSubject(ctx, id); err != nil {
			return err
		}
	}
	if tuples := m.tuples[tenant]; tuples != nil {
		tuples.DeleteReference(rebac.Obj(core.UserType, id))
	}
	for k, r := range m.oauth {
		if k.tenant == tenant && r.Subject == id {
			delete(m.oauth, k)
		}
	}
	m.deleteAPIKeysLocked(tenant, core.UserType, id)
	for k := range m.scim {
		if k.tenant == tenant && k.typ == core.SCIMUser && k.id == id {
			delete(m.scim, k)
		}
	}
	delete(m.identities, key)
	delete(m.emails, tenantKey{tenant, u.Email})
	delete(m.passwords, key)
	delete(m.passwordHistory, key)
	delete(m.totp, key)
	delete(m.recovery, key)
	m.removeLinks(tenant, id)
	for k, credential := range m.passkeys {
		if k.tenant == tenant && credential.Subject == id {
			delete(m.passkeys, k)
		}
	}
	for token, flow := range m.flowTokens {
		if token.tenant == tenant && flow.id == id {
			delete(m.flowTokens, token)
		}
	}
	for k, p := range m.pending {
		if k.tenant == tenant && p.Subject == id {
			delete(m.pending, k)
		}
	}
	return nil
}
