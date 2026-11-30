package storetest

import (
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/store"
)

// testCounter checks that increments are atomic, scoped to a tenant and
// a key, and counted in fixed windows that later increments do not
// extend.
func testCounter(t *testing.T, s store.CounterStore) {
	t.Run("Atomic", func(t *testing.T) {
		t.Parallel()
		key := newKey()
		const n = 16
		var wg sync.WaitGroup
		values := make(chan int64, n)
		for range n {
			wg.Go(func() {
				v, err := s.Increment(ctx, "tenant-a", key, time.Minute)
				if err != nil {
					t.Error(err)
				}
				values <- v
			})
		}
		wg.Wait()
		close(values)
		seen := map[int64]bool{}
		for v := range values {
			if seen[v] || v < 1 || v > n {
				t.Fatalf("%d concurrent increments returned %d twice or out of range", n, v)
			}
			seen[v] = true
		}
	})
	t.Run("Scope", func(t *testing.T) {
		t.Parallel()
		key := newKey()
		for want := int64(1); want <= 3; want++ {
			if got, err := s.Increment(ctx, "tenant-a", key, time.Minute); err != nil || got != want {
				t.Fatalf("Increment(a) = %d, %v, want %d", got, err, want)
			}
		}
		if got, err := s.Increment(ctx, "tenant-b", key, time.Minute); err != nil || got != 1 {
			t.Errorf("Increment(b) of a's key = %d, %v, want 1", got, err)
		}
		if got, err := s.Increment(ctx, "tenant-a", newKey(), time.Minute); err != nil || got != 1 {
			t.Errorf("Increment(a) of another key = %d, %v, want 1", got, err)
		}
	})
	t.Run("Window", func(t *testing.T) {
		t.Parallel()
		const period = 800 * time.Millisecond
		key := newKey()
		start := time.Now()
		if got, err := s.Increment(ctx, "tenant-a", key, period); err != nil || got != 1 {
			t.Fatalf("first Increment = %d, %v, want 1", got, err)
		}
		time.Sleep(period / 2)
		got, err := s.Increment(ctx, "tenant-a", key, period)
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(start) < period && got != 2 {
			t.Fatalf("Increment within the window = %d, want 2", got)
		}
		// The second increment kept the expiry of the first, so the
		// window ends one period after the first increment.
		time.Sleep(time.Until(start.Add(period + 200*time.Millisecond)))
		if got, err := s.Increment(ctx, "tenant-a", key, period); err != nil || got != 1 {
			t.Errorf("Increment after the window = %d, %v, want 1", got, err)
		}
	})
}
