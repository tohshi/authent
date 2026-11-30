package core

import (
	"context"
	"time"
)

// APIKey is a stored API key. The key itself is never stored; SecretHash
// is the hex SHA-256 of its secret. The owner is a user or an
// organization of the tenant.
type APIKey struct {
	ID         string
	OwnerType  string
	OwnerID    string
	SecretHash string
	// Data holds the name and scopes, encoded by authent.
	Data      []byte
	CreatedAt time.Time
	ExpiresAt time.Time
	// RevokedAt is zero unless the key was revoked.
	RevokedAt time.Time
}

// APIKeyStore keeps API keys. Deleting an identity or an organization
// deletes the keys it owns.
type APIKeyStore interface {
	// CreateAPIKey stores k. It returns ErrNotFound if its owner, an
	// identity or organization of the tenant, does not exist, and
	// ErrExists if the tenant has a key with its ID.
	CreateAPIKey(ctx context.Context, tenant string, k APIKey) error
	// APIKey returns key id or ErrNotFound.
	APIKey(ctx context.Context, tenant, id string) (APIKey, error)
	// APIKeys returns the keys of an owner, revoked and expired ones
	// included, oldest first.
	APIKeys(ctx context.Context, tenant, ownerType, ownerID string) ([]APIKey, error)
	// RevokeAPIKey sets the RevokedAt of key id to at unless it is set.
	// It returns ErrNotFound if there is no such key.
	RevokeAPIKey(ctx context.Context, tenant, id string, at time.Time) error
}
