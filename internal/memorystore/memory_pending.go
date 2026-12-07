package memorystore

import (
	"context"
	"maps"
	"time"

	"github.com/tohshi/authent/store"
)

func (e memoryEphemeral) PutPending(_ context.Context, tenant, key string, p store.Pending) error {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	now := time.Now()
	if !now.Before(e.m.pendingSweep) {
		maps.DeleteFunc(e.m.pending, func(_ tenantKey, p store.Pending) bool { return !p.ExpiresAt.After(now) })
		e.m.pendingSweep = now.Add(time.Minute)
	}
	k := tenantKey{tenant, key}
	if old, ok := e.m.pending[k]; ok && old.ExpiresAt.After(now) {
		return store.ErrConflict
	}
	p.Data = append([]byte(nil), p.Data...)
	e.m.pending[k] = p
	return nil
}
func (e memoryEphemeral) TakePending(_ context.Context, tenant, key string) (store.Pending, error) {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	k := tenantKey{tenant, key}
	p, ok := e.m.pending[k]
	delete(e.m.pending, k)
	if !ok || !p.ExpiresAt.After(time.Now()) {
		return store.Pending{}, store.ErrNotFound
	}
	p.Data = append([]byte(nil), p.Data...)
	return p, nil
}

func (e memoryEphemeral) PeekPending(_ context.Context, tenant, key string) (store.Pending, error) {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	p, ok := e.m.pending[tenantKey{tenant, key}]
	if !ok || !p.ExpiresAt.After(time.Now()) {
		return store.Pending{}, store.ErrNotFound
	}
	p.Data = append([]byte(nil), p.Data...)
	return p, nil
}
