package sqlstore_test

import (
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/sqlstore"
)

// TestStaleLinks checks that the link of a user deleted from the users
// table, which authent does not see, does not keep its account from
// being linked again.
func TestStaleLinks(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{})
		l := core.Link{Issuer: "https://idp.example.com", Subject: "sub", CreatedAt: time.Unix(1, 0)}
		old, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "old@example.com", Link: &l}, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		e.exec(t, "DELETE FROM @users WHERE id = ?", old.ID)
		if _, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != core.ErrNotFound {
			t.Fatalf("IdentityByLink of a deleted user: %v", err)
		}
		created, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "new@example.com", Link: &l}, "", core.Hooks{})
		if err != nil {
			t.Fatalf("CreateIdentity with a stale link: %v", err)
		}
		if got, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != nil || got.ID != created.ID {
			t.Fatalf("IdentityByLink = %+v, %v, want %s", got, err, created.ID)
		}

		e.exec(t, "DELETE FROM @users WHERE id = ?", created.ID)
		other, err := s.CreateIdentity(ctx, "tenant", core.NewIdentity{Email: "other@example.com"}, "h", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddLink(ctx, "tenant", other.ID, l); err != nil {
			t.Fatalf("AddLink with a stale link: %v", err)
		}
		if got, err := s.IdentityByLink(ctx, "tenant", l.Issuer, l.Subject); err != nil || got.ID != other.ID {
			t.Fatalf("IdentityByLink = %+v, %v, want %s", got, err, other.ID)
		}
	})
}
