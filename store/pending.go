package store

import (
	"context"
	"time"
)

// Pending is a short-lived, single-use authentication ceremony.
type Pending struct {
	Kind      string
	Subject   string
	Data      []byte
	ExpiresAt time.Time
}

// PendingStore supports short-lived authentication flows and replay protection.
// Keys are opaque hashes. TakePending must atomically consume a record, including
// when multiple requests race, and must reject expired records.
// PutPending creates a record atomically and returns ErrConflict when an
// unexpired record already holds the key. It may replace expired records.
type PendingStore interface {
	PutPending(ctx context.Context, tenant, key string, p Pending) error
	PeekPending(ctx context.Context, tenant, key string) (Pending, error)
	TakePending(ctx context.Context, tenant, key string) (Pending, error)
}
