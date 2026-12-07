package memorystore

import (
	"context"
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/core/coretest"
	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

func newTestStore() *Store {
	s := New()
	return &s
}

func TestMemoryStore(t *testing.T) {
	coretest.Run(t, coretest.Config{NewStore: func(*testing.T) core.Store { return newTestStore() }})
}

func TestMemoryStoreEphemeral(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return newTestStore().Ephemeral() })
}

func TestMemoryOAuth(t *testing.T) { coretest.OAuth(t, newTestStore()) }

func TestMemoryEmailReservationReleasedAfterHookPanic(t *testing.T) {
	m := newTestStore()
	n := core.NewIdentity{Email: "alice@example.com"}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("test hook did not panic")
			}
		}()
		_, _ = m.CreateIdentity(t.Context(), "default", n, "", core.Hooks{
			Created: func(context.Context, any, string, core.Identity) error {
				panic("test hook")
			},
		})
	}()
	if _, err := m.CreateIdentity(t.Context(), "default", n, "", core.Hooks{}); err != nil {
		t.Fatalf("creating the identity after a panic: %v", err)
	}
}

func TestCreateIdentityReplacesOrphanedLink(t *testing.T) {
	ctx := t.Context()
	m := newTestStore()
	const tenant = "default"
	n := core.NewIdentity{
		Email: "alice@example.com",
		Link:  &core.Link{Issuer: "https://idp.example.com", Subject: "alice"},
	}
	old, err := m.CreateIdentity(ctx, tenant, n, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	// The application removed the identity and email but left its link.
	delete(m.identities, tenantKey{tenant, old.ID})
	delete(m.emails, tenantKey{tenant, n.Email})

	created, err := m.CreateIdentity(ctx, tenant, n, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	linked, err := m.IdentityByLink(ctx, tenant, n.Link.Issuer, n.Link.Subject)
	if err != nil || linked.ID != created.ID || linked.ID == old.ID {
		t.Fatalf("identity linked after recreation = %+v, %v", linked, err)
	}
}
