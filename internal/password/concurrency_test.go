package password

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTenantHashSlotsShareDeploymentAndTenantLimits(t *testing.T) {
	h, err := NewHasher(DefaultParams, WithConcurrency(2))
	if err != nil {
		t.Fatal(err)
	}
	perTenant := func(id string) *Hasher {
		t.Helper()
		out, err := h.ForTenant(DefaultParams, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hold := func(h *Hasher) {
		t.Helper()
		started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			if err := h.run(t.Context(), func() {
				close(started)
				<-release
			}); err != nil {
				t.Error(err)
			}
		}()
		unblock := func() { close(release); <-done }
		t.Cleanup(unblock)
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("hash did not acquire its slot")
		}
	}
	wantBlocked := func(h *Hasher) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		err := h.run(ctx, func() { t.Error("hash ran without a free slot") })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked hash = %v", err)
		}
	}

	hold(perTenant("a"))
	wantBlocked(perTenant("a"))
	hold(perTenant("b"))
	wantBlocked(perTenant("c"))
}
