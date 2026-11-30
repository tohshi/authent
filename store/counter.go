package store

import (
	"context"
	"time"
)

// CounterStore optionally supplies tenant-scoped fixed-window counters for
// authhttp and application rate limiters. Counters are independent of
// sessions and pending keys and may be lost with the rest of the ephemeral
// store. The empty tenant is reserved for address limits applied before
// a request's tenant is known.
type CounterStore interface {
	// Increment atomically increments a counter. The first increment
	// starts a window of length period. Further increments use the same
	// expiry. The first value in a new window is 1.
	Increment(ctx context.Context, tenant, key string, period time.Duration) (int64, error)
}
