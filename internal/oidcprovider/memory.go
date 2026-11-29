package oidcprovider

import (
	"context"
	"sync"
)

// MemoryStore is for a single process in development or tests.
type MemoryStore struct {
	mu     sync.Mutex
	codes  map[[32]byte]Code
	tokens map[[32]byte]AccessToken
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{codes: make(map[[32]byte]Code), tokens: make(map[[32]byte]AccessToken)}
}

func (s *MemoryStore) SaveCode(_ context.Context, hash [32]byte, code Code) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[hash] = code
	return nil
}

func (s *MemoryStore) ConsumeCode(_ context.Context, hash [32]byte) (Code, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, ok := s.codes[hash]
	delete(s.codes, hash)
	if !ok {
		return Code{}, ErrInvalidGrant
	}
	return code, nil
}

func (s *MemoryStore) SaveAccessToken(_ context.Context, hash [32]byte, token AccessToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[hash] = token
	return nil
}

func (s *MemoryStore) LookupAccessToken(_ context.Context, hash [32]byte) (AccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[hash]
	if !ok {
		return AccessToken{}, ErrInvalidGrant
	}
	return token, nil
}
