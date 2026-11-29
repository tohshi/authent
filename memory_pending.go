package authent

import (
	"context"
	"time"

	"github.com/tohshi/authent/store"
)

func (e memoryEphemeral) PutPending(_ context.Context, tenant, key string, p store.Pending) error {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	k := tenantKey{tenant, key}
	if old, ok := e.m.pending[k]; ok && old.ExpiresAt.After(time.Now()) {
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
