package authent

import (
	"context"
	"maps"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func (m *MemoryStore) ReadAttempt(_ context.Context, tenant, key string, now time.Time) (core.AttemptWindow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.attempts[tenantKey{tenant, key}]
	if !w.ExpiresAt.After(now) {
		return core.AttemptWindow{}, nil
	}
	return w, nil
}

func (m *MemoryStore) IncrementAttempt(_ context.Context, tenant, key string, now time.Time, fresh core.AttemptWindow) (core.AttemptWindow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !now.Before(m.attemptSweep) {
		maps.DeleteFunc(m.attempts, func(_ tenantKey, w core.AttemptWindow) bool { return !w.ExpiresAt.After(now) })
		m.attemptSweep = now.Add(time.Minute)
	}
	k := tenantKey{tenant, key}
	w := m.attempts[k]
	if !w.ExpiresAt.After(now) {
		w = fresh
	}
	w.Count++
	m.attempts[k] = w
	return w, nil
}

func (m *MemoryStore) ClearAttempt(_ context.Context, tenant, key, id string, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, key}
	if w := m.attempts[k]; w.ID != id || !w.ExpiresAt.After(now) {
		return false, nil
	}
	delete(m.attempts, k)
	return true, nil
}

func (m *MemoryStore) ReleaseAttempt(_ context.Context, tenant, key, id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantKey{tenant, key}
	w := m.attempts[k]
	if w.ID != id || !w.ExpiresAt.After(now) {
		return nil
	}
	if w.Count <= 1 {
		delete(m.attempts, k)
	} else {
		w.Count--
		m.attempts[k] = w
	}
	return nil
}
