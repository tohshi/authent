package authent

import (
	"github.com/tohshi/authent/internal/memorystore"
	"github.com/tohshi/authent/store"
)

type memoryStore = memorystore.Store

// MemoryStore is a Store that keeps everything in memory, for tests and
// development. Its data is lost when the process exits. Hooks receive a
// nil DBTX from it. Use NewMemoryStore to construct it.
type MemoryStore struct {
	memoryStore
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{memoryStore: memorystore.New()}
}

// Ephemeral returns the session and pending state store backed by m.
func (m *MemoryStore) Ephemeral() store.Store {
	return m.memoryStore.Ephemeral()
}
