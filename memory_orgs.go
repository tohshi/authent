package authent

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

func (m *MemoryStore) CreateOrganization(_ context.Context, tenant string, o core.Organization) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, o.ID}
	if _, ok := m.orgs[k]; ok {
		return core.ErrExists
	}
	o.Settings = slices.Clone(o.Settings)
	m.orgs[k] = o
	return nil
}

func (m *MemoryStore) Organization(_ context.Context, tenant, id string) (core.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.orgs[tenantKey{tenant, id}]
	if !ok {
		return core.Organization{}, core.ErrNotFound
	}
	o.Settings = slices.Clone(o.Settings)
	return o, nil
}

func (m *MemoryStore) ListOrganizations(_ context.Context, tenant, after string, limit int) ([]core.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Organization
	for k, o := range m.orgs {
		if k.tenant == tenant && o.ID > after {
			o.Settings = slices.Clone(o.Settings)
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b core.Organization) int { return cmp.Compare(a.ID, b.ID) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) UpdateOrganization(_ context.Context, tenant string, o core.Organization) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, o.ID}
	old, ok := m.orgs[k]
	if !ok {
		return core.ErrNotFound
	}
	old.Name, old.Settings = o.Name, slices.Clone(o.Settings)
	m.orgs[k] = old
	return nil
}

func (m *MemoryStore) DeleteOrganization(ctx context.Context, tenant, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.orgs[k]; !ok {
		return core.ErrNotFound
	}
	for ik, inv := range m.invitations {
		if ik.tenant == tenant && inv.Organization == id {
			delete(m.invitations, ik)
		}
	}
	for ck, c := range m.scimConns {
		if ck.tenant == tenant && c.Organization == id {
			m.deleteSCIMConnectionLocked(tenant, c.ID)
		}
	}
	m.deleteAPIKeysLocked(tenant, core.OrganizationType, id)
	for dk := range m.domainClaims {
		if dk.tenant == tenant && dk.org == id {
			delete(m.domainClaims, dk)
		}
	}
	if tuples := m.tuples[tenant]; tuples != nil {
		tuples.DeleteReference(rebac.Obj(core.OrganizationType, id))
	}
	delete(m.orgs, k)
	return nil
}

func (m *MemoryStore) WriteMembership(ctx context.Context, tenant, org string, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[tenantKey{tenant, org}]; !ok {
		return 0, core.ErrNotFound
	}
	return m.writeTuplesLocked(ctx, tenant, writes, deletes)
}

// writeTuplesLocked writes tuples of tenant with m.mu held.
func (m *MemoryStore) writeTuplesLocked(ctx context.Context, tenant string, writes, deletes []rebac.Tuple) (rebac.Revision, error) {
	for _, id := range core.RelationshipUsers(writes) {
		if _, ok := m.identities[tenantKey{tenant, id}]; !ok {
			return 0, core.ErrNotFound
		}
	}
	s := m.tuples[tenant]
	if s == nil {
		s = rebac.NewMemoryStore()
		m.tuples[tenant] = s
	}
	return s.Write(ctx, writes, deletes)
}

func (m *MemoryStore) CreateInvitation(_ context.Context, tenant string, inv core.Invitation, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[tenantKey{tenant, inv.Organization}]; !ok {
		return core.ErrNotFound
	}
	if _, ok := m.invitations[tenantKey{tenant, inv.ID}]; ok {
		return core.ErrExists
	}
	for k, other := range m.invitations {
		if k.tenant != tenant || other.Organization != inv.Organization || other.Email != inv.Email {
			continue
		}
		if other.ExpiresAt.After(now) {
			return core.ErrExists
		}
		delete(m.invitations, k)
	}
	m.invitations[tenantKey{tenant, inv.ID}] = inv
	return nil
}

func (m *MemoryStore) Invitation(_ context.Context, tenant, id string) (core.Invitation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invitations[tenantKey{tenant, id}]
	if !ok {
		return core.Invitation{}, core.ErrNotFound
	}
	return inv, nil
}

func (m *MemoryStore) Invitations(_ context.Context, tenant, org string) ([]core.Invitation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Invitation
	for k, inv := range m.invitations {
		if k.tenant == tenant && inv.Organization == org {
			out = append(out, inv)
		}
	}
	slices.SortFunc(out, func(a, b core.Invitation) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (m *MemoryStore) RenewInvitation(_ context.Context, tenant, id, hash string, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	inv, ok := m.invitations[k]
	if !ok {
		return core.ErrNotFound
	}
	inv.TokenHash, inv.ExpiresAt = hash, expires
	m.invitations[k] = inv
	return nil
}

func (m *MemoryStore) DeleteInvitation(_ context.Context, tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.invitations[k]; !ok {
		return core.ErrNotFound
	}
	delete(m.invitations, k)
	return nil
}

func (m *MemoryStore) InvitationByToken(_ context.Context, tenant, hash string, now time.Time) (core.Invitation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, inv := range m.invitations {
		if k.tenant == tenant && inv.TokenHash == hash && inv.ExpiresAt.After(now) {
			return inv, nil
		}
	}
	return core.Invitation{}, core.ErrNotFound
}

func (m *MemoryStore) AcceptInvitation(ctx context.Context, tenant string, inv core.Invitation, user string, now time.Time, roles []string) (string, rebac.Revision, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ik := tenantKey{tenant, inv.ID}
	stored, ok := m.invitations[ik]
	if !ok || stored.TokenHash != inv.TokenHash || stored.Organization != inv.Organization || stored.Email != inv.Email || !stored.ExpiresAt.After(now) {
		return "", 0, core.ErrNotFound
	}
	uk := tenantKey{tenant, user}
	id, ok := m.identities[uk]
	if !ok || id.Email != stored.Email || id.Disabled {
		return "", 0, core.ErrNotFound
	}
	role, rev, err := m.joinLocked(ctx, tenant, stored.Organization, user, stored.Role, roles)
	if err != nil {
		return "", 0, err
	}
	delete(m.invitations, ik)
	if !id.EmailVerified {
		for h, tok := range m.flowTokens {
			if h.tenant == tenant && tok.id == user && tok.kind == "verify" {
				delete(m.flowTokens, h)
			}
		}
		m.removeLinks(tenant, user)
		id.EmailVerified = true
		m.identities[uk] = id
	}
	return role, rev, nil
}

func (m *MemoryStore) JoinOrganization(ctx context.Context, tenant, org, user, role string, roles []string) (string, rebac.Revision, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.joinLocked(ctx, tenant, org, user, role, roles)
}

// memberTuples returns the live tuples that relate user directly to org,
// with m.mu held.
func (m *MemoryStore) memberTuplesLocked(ctx context.Context, tenant, org, user string) ([]rebac.Tuple, error) {
	s := m.tuples[tenant]
	if s == nil {
		return nil, nil
	}
	rev, err := s.Revision(ctx)
	if err != nil {
		return nil, err
	}
	subject := rebac.Sub(core.UserType, user)
	var out []rebac.Tuple
	for t, err := range s.Read(ctx, rev, rebac.Filter{ObjectType: core.OrganizationType, ObjectID: org, Subject: &subject}) {
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (m *MemoryStore) joinLocked(ctx context.Context, tenant, org, user, role string, roles []string) (string, rebac.Revision, error) {
	if _, ok := m.orgs[tenantKey{tenant, org}]; !ok {
		return "", 0, core.ErrNotFound
	}
	if _, ok := m.identities[tenantKey{tenant, user}]; !ok {
		return "", 0, core.ErrNotFound
	}
	tuples, err := m.memberTuplesLocked(ctx, tenant, org, user)
	if err != nil {
		return "", 0, err
	}
	if have := core.BestRole(tuples, roles); have != "" {
		rev, err := m.writeTuplesLocked(ctx, tenant, nil, nil)
		return have, rev, err
	}
	t := rebac.Tuple{Object: rebac.Obj(core.OrganizationType, org), Relation: role, Subject: rebac.Sub(core.UserType, user)}
	rev, err := m.writeTuplesLocked(ctx, tenant, []rebac.Tuple{t}, nil)
	return role, rev, err
}

func (m *MemoryStore) RemoveMembership(ctx context.Context, tenant, org, user string) (int, rebac.Revision, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[tenantKey{tenant, org}]; !ok {
		return 0, 0, core.ErrNotFound
	}
	tuples, err := m.memberTuplesLocked(ctx, tenant, org, user)
	if err != nil {
		return 0, 0, err
	}
	rev, err := m.writeTuplesLocked(ctx, tenant, nil, tuples)
	if err != nil || len(tuples) == 0 {
		return 0, rev, err
	}
	if id, ok := m.identities[tenantKey{tenant, user}]; ok {
		for k, inv := range m.invitations {
			if k.tenant == tenant && inv.Organization == org && inv.Email == id.Email {
				delete(m.invitations, k)
			}
		}
	}
	return len(tuples), rev, nil
}
