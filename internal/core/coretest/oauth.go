package coretest

import (
	"errors"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// OAuth checks tenant isolation, version checks, and user cleanup.
func OAuth(t *testing.T, s core.Store) {
	t.Helper()
	ctx := t.Context()
	const tenant, other = "oauth1", "oauth2"
	user, err := s.CreateIdentity(ctx, tenant, core.NewIdentity{Email: "grant@example.test"}, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	row := core.OAuthRecord{Kind: "grant", Key: "key", Subject: user.ID, Data: []byte("one"), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.WriteOAuth(ctx, tenant, row); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOAuth(ctx, tenant, row); !errors.Is(err, core.ErrOAuthChanged) {
		t.Fatalf("duplicate insert: %v", err)
	}
	if _, err := s.OAuth(ctx, other, row.Kind, row.Key); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("other tenant lookup: %v", err)
	}
	if err := s.WriteOAuth(ctx, other, row); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("other tenant insert: %v", err)
	}
	row.Version, row.Data = 1, []byte("two")
	if err := s.WriteOAuth(ctx, tenant, row); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOAuth(ctx, tenant, row); !errors.Is(err, core.ErrOAuthChanged) {
		t.Fatalf("stale update: %v", err)
	}
	got, err := s.OAuth(ctx, tenant, row.Kind, row.Key)
	if err != nil || got.Version != 2 || string(got.Data) != "two" {
		t.Fatalf("updated row = %+v: %v", got, err)
	}
	if err := s.DeleteIdentity(ctx, tenant, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OAuth(ctx, tenant, row.Kind, row.Key); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("row was kept after deletion: %v", err)
	}
}
