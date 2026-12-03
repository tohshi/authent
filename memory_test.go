package authent

import (
	"context"
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/core/coretest"
	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

func TestMemoryStore(t *testing.T) {
	coretest.Run(t, coretest.Config{NewStore: func(*testing.T) core.Store { return NewMemoryStore() }})
}

func TestMemoryStoreEphemeral(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return NewMemoryStore().Ephemeral() })
}

func TestMemoryOAuth(t *testing.T) { coretest.OAuth(t, NewMemoryStore()) }

func TestMemoryEmailReservationReleasedAfterHookPanic(t *testing.T) {
	m := NewMemoryStore()
	n := core.NewIdentity{Email: "alice@example.com"}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("test hook did not panic")
			}
		}()
		_, _ = m.CreateIdentity(ctx, DefaultTenantID, n, "", core.Hooks{
			Created: func(context.Context, any, string, core.Identity) error {
				panic("test hook")
			},
		})
	}()
	if _, err := m.CreateIdentity(ctx, DefaultTenantID, n, "", core.Hooks{}); err != nil {
		t.Fatalf("creating the identity after a panic: %v", err)
	}
}
