// Package store defines the ephemeral store of authent: data with a time
// to live that can be lost without losing an account, such as sessions.
// Losing it signs users out; they recover by signing in again.
//
// Applications do not use this package directly. authent keeps ephemeral
// data in the same database as its other data, unless
// authent.Config.Ephemeral names another implementation. Implement Store
// only to keep ephemeral data elsewhere, such as in a cache, and check the
// implementation with the storetest package.
//
// Every operation is scoped to a tenant. Data written for one tenant must
// never be visible to, or changed through, another tenant.
package store

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNotFound must be returned for unknown or expired keys.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict must be returned when a write is based on a version that
	// is no longer current.
	ErrConflict = errors.New("store: conflicting concurrent update")
)

// Session is the stored form of a session. authent encodes Data; a Store
// keeps it opaque.
type Session struct {
	// Subject is the session's subject, which the store indexes. It never
	// changes after a key's first save.
	Subject string
	// Version starts at 1 and grows by one with every save.
	Version uint64
	// ExpiresAt is when the store may discard the record. authent enforces
	// the session timeouts itself, so it remains the source of truth.
	ExpiresAt time.Time
	Data      []byte
}

// Store keeps ephemeral data.
//
// Keys are opaque, already-hashed identifiers: a Store never sees a
// session token. Implementations must be safe for concurrent use, must
// not retain or modify the Data slices they are passed or return, must
// compare tenants, keys and subjects byte by byte, and must treat a record
// as deleted once its ExpiresAt is not after the current time.
type Store interface {
	// LoadSession returns ErrNotFound if key is unknown in tenant or has
	// expired.
	LoadSession(ctx context.Context, tenant, key string) (Session, error)
	// SaveSession stores s under key as one atomic compare-and-swap. If
	// s.Version is 1, key must hold no unexpired record in tenant;
	// otherwise it must hold version s.Version-1. If not, SaveSession
	// returns ErrConflict and changes nothing.
	SaveSession(ctx context.Context, tenant, key string, s Session) error
	// DeleteSession removes key from tenant. If version is not 0, it
	// removes key only if key holds that version, and returns ErrConflict
	// otherwise. Deleting an unknown key with version 0 is not an error.
	DeleteSession(ctx context.Context, tenant, key string, version uint64) error
	// ListSessions returns the unexpired records of subject in tenant, by
	// key.
	ListSessions(ctx context.Context, tenant, subject string) (map[string]Session, error)
	// DeleteSessions atomically removes every record of subject in
	// tenant. A SaveSession that completed before DeleteSessions started
	// does not survive it.
	DeleteSessions(ctx context.Context, tenant, subject string) error
}
