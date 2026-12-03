package authent

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/store"
)

// MemoryStore is a Store that keeps everything in memory, for tests and
// development. Its data is lost when the process exits. Hooks receive a
// nil DBTX from it.
type MemoryStore struct {
	mu              sync.Mutex
	identities      map[tenantKey]core.Identity // by ID
	emails          map[tenantKey]string        // ID by email; "" while being created
	passwords       map[tenantKey]string
	passwordHistory map[tenantKey][]string // by ID
	totp            map[tenantKey]core.TOTP
	recovery        map[tenantKey]map[totp.RecoveryCodeHash]struct{}
	sessions        map[string]*session.MemoryStore
	pendingSweep    time.Time
	pending         map[tenantKey]store.Pending
	attempts        map[tenantKey]core.AttemptWindow
	attemptSweep    time.Time
	flowTokens      map[tenantKey]flowToken
	passkeys        map[tenantKey]webauthn.Credential
	tenants         map[string]core.Tenant
	domains         map[string]string // tenant ID by domain
	links           map[linkKey]linkRecord
	tuples          map[string]*rebac.MemoryStore
	oauth           map[oauthRowKey]core.OAuthRecord
	oauthWrites     uint64
	orgs            map[tenantKey]core.Organization
	invitations     map[tenantKey]core.Invitation // by ID
	domainClaims    map[domainKey]core.Domain
	scimConns       map[tenantKey]core.SCIMConnection
	scim            map[scimKey]core.SCIMResource
	apiKeys         map[tenantKey]core.APIKey
}

type tenantKey struct{ tenant, key string }

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		identities:      map[tenantKey]core.Identity{},
		emails:          map[tenantKey]string{},
		passwords:       map[tenantKey]string{},
		passwordHistory: map[tenantKey][]string{},
		totp:            map[tenantKey]core.TOTP{},
		recovery:        map[tenantKey]map[totp.RecoveryCodeHash]struct{}{},
		sessions:        map[string]*session.MemoryStore{},
		pending:         map[tenantKey]store.Pending{},
		attempts:        map[tenantKey]core.AttemptWindow{},
		flowTokens:      map[tenantKey]flowToken{},
		passkeys:        map[tenantKey]webauthn.Credential{},
		tenants:         map[string]core.Tenant{},
		domains:         map[string]string{},
		links:           map[linkKey]linkRecord{},
		tuples:          map[string]*rebac.MemoryStore{},
		oauth:           map[oauthRowKey]core.OAuthRecord{},
		orgs:            map[tenantKey]core.Organization{},
		invitations:     map[tenantKey]core.Invitation{},
		domainClaims:    map[domainKey]core.Domain{},
		scimConns:       map[tenantKey]core.SCIMConnection{},
		scim:            map[scimKey]core.SCIMResource{},
		apiKeys:         map[tenantKey]core.APIKey{},
	}
}

func (m *MemoryStore) CreateIdentity(ctx context.Context, tenant string, n core.NewIdentity, hash string, h core.Hooks) (core.Identity, error) {
	email := tenantKey{tenant, n.Email}
	// Reserve the email, so that hooks run without the lock and may call
	// back into the store.
	m.mu.Lock()
	if _, ok := m.emails[email]; ok {
		m.mu.Unlock()
		return core.Identity{}, core.ErrExists
	}
	if l := n.Link; l != nil {
		if r, ok := m.links[linkKey{tenant, l.Issuer, l.Subject}]; ok {
			if _, live := m.identities[tenantKey{tenant, r.id}]; live {
				m.mu.Unlock()
				return core.Identity{}, core.ErrExists
			}
		}
	}
	m.emails[email] = ""
	m.mu.Unlock()
	reserved := true
	defer func() {
		if reserved {
			m.mu.Lock()
			delete(m.emails, email)
			m.mu.Unlock()
		}
	}()

	id, err := m.runHooks(ctx, tenant, n, h)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		if _, taken := m.identities[tenantKey{tenant, id.ID}]; taken {
			err = fmt.Errorf("authent: Hooks.InsertUser returned the ID %q of an existing user", id.ID)
		}
	}
	if err == nil && n.Passkey != nil {
		if _, taken := m.passkeys[tenantKey{tenant, hex.EncodeToString(n.Passkey.ID)}]; taken {
			err = core.ErrExists
		}
	}
	if err == nil && n.Link != nil {
		err = m.putLink(tenant, id.ID, *n.Link)
	}
	if err != nil {
		return core.Identity{}, err
	}
	m.emails[email] = id.ID
	reserved = false
	m.identities[tenantKey{tenant, id.ID}] = id
	if n.Passkey != nil {
		c := *n.Passkey
		c.Subject = id.ID
		m.passkeys[tenantKey{tenant, hex.EncodeToString(c.ID)}] = clonePasskey(c)
	}
	if hash != "" {
		m.passwords[tenantKey{tenant, id.ID}] = hash
	}
	return id, nil
}

func (m *MemoryStore) runHooks(ctx context.Context, tenant string, n core.NewIdentity, h core.Hooks) (core.Identity, error) {
	id := core.Identity{Email: n.Email, EmailVerified: n.EmailVerified}
	if h.Insert != nil {
		var err error
		if id.ID, err = h.Insert(ctx, nil, tenant, n); err != nil {
			return core.Identity{}, err
		}
	} else {
		id.ID = core.NewUUIDv7()
	}
	if h.Created != nil {
		if err := h.Created(ctx, nil, tenant, id); err != nil {
			return core.Identity{}, err
		}
	}
	return id, nil
}

func (m *MemoryStore) Identity(_ context.Context, tenant, id string) (core.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, ok := m.identities[tenantKey{tenant, id}]
	if !ok {
		return core.Identity{}, core.ErrNotFound
	}
	return i, nil
}

func (m *MemoryStore) PasswordByEmail(_ context.Context, tenant, email string) (core.Identity, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.emails[tenantKey{tenant, email}]
	hash, ok := m.passwords[tenantKey{tenant, id}]
	if id == "" || !ok {
		return core.Identity{}, "", core.ErrNotFound
	}
	return m.identities[tenantKey{tenant, id}], hash, nil
}

func (m *MemoryStore) SetPassword(ctx context.Context, tenant, id, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.identities[tenantKey{tenant, id}]; !ok {
		return core.ErrNotFound
	}
	key := tenantKey{tenant, id}
	if err := m.updatePasswordHistory(ctx, key); err != nil {
		return err
	}
	m.passwords[key] = hash
	return nil
}

func (m *MemoryStore) PasswordHistory(_ context.Context, tenant, id string) (string, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantKey{tenant, id}
	if _, ok := m.identities[key]; !ok {
		return "", nil, core.ErrNotFound
	}
	return m.passwords[key], slices.Clone(m.passwordHistory[key]), nil
}

// updatePasswordHistory runs with m.mu held.
func (m *MemoryStore) updatePasswordHistory(ctx context.Context, key tenantKey) error {
	rules := core.PasswordHistoryFrom(ctx)
	if rules.Keep == 0 {
		return nil
	}
	history, err := rules.Update(m.passwords[key], m.passwordHistory[key])
	if err != nil {
		return err
	}
	if len(history) != 0 {
		m.passwordHistory[key] = history
	}
	return nil
}

func (m *MemoryStore) ReplacePassword(ctx context.Context, tenant, id, old, hash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	if _, ok := m.identities[k]; !ok {
		return false, nil
	}
	if cur, ok := m.passwords[k]; ok != (old != "") || cur != old {
		return false, nil
	}
	if err := m.updatePasswordHistory(ctx, k); err != nil {
		return false, err
	}
	m.passwords[k] = hash
	return true, nil
}

func (m *MemoryStore) SetIdentityDisabled(_ context.Context, tenant, id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, id}
	i, ok := m.identities[k]
	if !ok {
		return core.ErrNotFound
	}
	i.Disabled = disabled
	m.identities[k] = i
	if disabled {
		for key, tok := range m.flowTokens {
			if key.tenant == tenant && tok.id == id {
				delete(m.flowTokens, key)
			}
		}
	}
	return nil
}

// Ephemeral returns the sessions kept in m.
func (m *MemoryStore) Ephemeral() store.Store { return memoryEphemeral{m} }

// memoryEphemeral keeps a session store per tenant.
type memoryEphemeral struct{ m *MemoryStore }

func (e memoryEphemeral) tenant(tenant string) *session.MemoryStore {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	s, ok := e.m.sessions[tenant]
	if !ok {
		s = session.NewMemoryStore()
		e.m.sessions[tenant] = s
	}
	return s
}

func (e memoryEphemeral) LoadSession(ctx context.Context, tenant, key string) (store.Session, error) {
	return e.tenant(tenant).Load(ctx, key)
}

func (e memoryEphemeral) SaveSession(ctx context.Context, tenant, key string, s store.Session) error {
	return e.tenant(tenant).Save(ctx, key, s)
}

func (e memoryEphemeral) DeleteSession(ctx context.Context, tenant, key string, version uint64) error {
	return e.tenant(tenant).Delete(ctx, key, version)
}

func (e memoryEphemeral) ListSessions(ctx context.Context, tenant, subject string) (map[string]store.Session, error) {
	return e.tenant(tenant).List(ctx, subject)
}

func (e memoryEphemeral) DeleteSessions(ctx context.Context, tenant, subject string) error {
	return e.tenant(tenant).DeleteSubject(ctx, subject)
}
