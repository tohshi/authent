package password

import (
	"context"
	"fmt"
	"sync"
)

// tenantSlots shares live reservations across all snapshots of each tenant.
// Entries are removed as the last reservation is released.
type tenantSlots struct {
	mu     sync.Mutex
	active map[string]*tenantUsage
}

type tenantUsage struct {
	count   int
	changed chan struct{}
}

func (s *tenantSlots) acquire(ctx context.Context, tenant string, limit int) error {
	for {
		s.mu.Lock()
		u := s.active[tenant]
		if u == nil {
			u = &tenantUsage{changed: make(chan struct{})}
			s.active[tenant] = u
		}
		if u.count < limit {
			u.count++
			s.mu.Unlock()
			return nil
		}
		changed := u.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *tenantSlots) release(tenant string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.active[tenant]
	close(u.changed)
	u.count--
	if u.count == 0 {
		delete(s.active, tenant)
	} else {
		u.changed = make(chan struct{})
	}
}

// ForTenant sets new hash parameters and a tenant concurrency limit,
// sharing the parent hasher's pepper keys and deployment-wide limit.
func (h *Hasher) ForTenant(params Params, tenant string, concurrency int) (*Hasher, error) {
	if err := params.validate(); err != nil {
		return nil, fmt.Errorf("password: invalid params: %w", err)
	}
	if concurrency < 1 || h.slots == nil || concurrency > cap(h.slots) {
		return nil, fmt.Errorf("password: invalid tenant concurrency")
	}
	out := *h
	out.params, out.tenant, out.concurrency = params, tenant, concurrency
	return &out, nil
}

// DummyHash encodes the current parameters for dummy checks when no
// credential exists. Its salt and key are used only to exercise verification.
func (h *Hasher) DummyHash() string {
	return (&argon2idHash{
		params: h.params, keyID: h.pepperID, normalize: true,
		salt: make([]byte, h.params.SaltLength), key: make([]byte, h.params.KeyLength),
	}).encode()
}
