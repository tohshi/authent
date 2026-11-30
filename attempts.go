package authent

import (
	"context"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/store"
)

// CounterStore returns the counters used for ephemeral rate limits. When the
// selected ephemeral store has no counters, the main store supplies them.
func (a *Auth) CounterStore() store.CounterStore { return a.counters }

type durableCounter struct{ a *Auth }

func (c durableCounter) Increment(ctx context.Context, tenant, key string, period time.Duration) (int64, error) {
	if period < time.Millisecond {
		return 0, errors.New("authent: counter window must be at least one millisecond")
	}
	w, err := c.a.incrementAttempt(ctx, tenant, pendingHash("rate:"+key), period)
	return w.Count, err
}

func (a *Auth) incrementAttempt(ctx context.Context, tenant, key string, period time.Duration) (core.AttemptWindow, error) {
	now := a.now()
	return a.core.IncrementAttempt(ctx, tenant, key, now, core.AttemptWindow{
		ID: core.NewUUIDv7(), ExpiresAt: now.Add(period),
	})
}
