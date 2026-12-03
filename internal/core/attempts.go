package core

import (
	"context"
	"time"
)

// AttemptWindow is a fixed window. ID distinguishes it from earlier windows
// for the same key, including when a user explicitly unlocked the account.
type AttemptWindow struct {
	ID        string
	Count     int64
	ExpiresAt time.Time
}

type AttemptStore interface {
	ReadAttempt(ctx context.Context, tenant, key string, now time.Time) (AttemptWindow, error)
	IncrementAttempt(ctx context.Context, tenant, key string, now time.Time, window AttemptWindow) (AttemptWindow, error)
	ClearAttempt(ctx context.Context, tenant, key, id string, now time.Time) (bool, error)
	// ReleaseAttempt returns one reservation to the same live window.
	ReleaseAttempt(ctx context.Context, tenant, key, id string, now time.Time) error
}
