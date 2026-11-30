package coretest

import (
	"errors"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func testAPIKeys(t *testing.T, _ Config, s core.Store) {
	now := time.Unix(1700000000, 0)
	alice := create(t, s, tenantA, "alice@example.com", "")
	org := newOrg(t, s, tenantA, "Acme")
	key := func(ownerType, owner, id string) core.APIKey {
		return core.APIKey{ID: id, OwnerType: ownerType, OwnerID: owner, SecretHash: "hash-" + id, Data: []byte(`{"n":1}`),
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	for _, k := range []core.APIKey{key(core.UserType, alice.ID, "k1"), key(core.UserType, alice.ID, "k2"), key(core.OrganizationType, org.ID, "k3")} {
		if err := s.CreateAPIKey(ctx, tenantA, k); err != nil {
			t.Fatalf("CreateAPIKey(%s): %v", k.ID, err)
		}
	}
	for name, k := range map[string]core.APIKey{
		"unknown user":         key(core.UserType, core.NewUUIDv7(), "k4"),
		"unknown organization": key(core.OrganizationType, core.NewUUIDv7(), "k4"),
		"unknown owner type":   key("team", org.ID, "k4"),
	} {
		if err := s.CreateAPIKey(ctx, tenantA, k); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("CreateAPIKey(%s) = %v, want ErrNotFound", name, err)
		}
	}
	if err := s.CreateAPIKey(ctx, tenantB, key(core.UserType, alice.ID, "k4")); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateAPIKey(user of another tenant) = %v, want ErrNotFound", err)
	}
	if err := s.CreateAPIKey(ctx, tenantA, key(core.UserType, alice.ID, "k1")); !errors.Is(err, core.ErrExists) {
		t.Errorf("CreateAPIKey(duplicate ID) = %v, want ErrExists", err)
	}
	got, err := s.APIKey(ctx, tenantA, "k1")
	if err != nil || got.OwnerID != alice.ID || got.SecretHash != "hash-k1" || string(got.Data) != `{"n":1}` ||
		!got.CreatedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(time.Hour)) || !got.RevokedAt.IsZero() {
		t.Errorf("APIKey = %+v, %v", got, err)
	}
	for _, tc := range []struct{ tenant, id string }{{tenantB, "k1"}, {tenantA, "K1"}, {tenantA, "missing"}} {
		if _, err := s.APIKey(ctx, tc.tenant, tc.id); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("APIKey(%s, %s) = %v, want ErrNotFound", tc.tenant, tc.id, err)
		}
	}
	if list, err := s.APIKeys(ctx, tenantA, core.UserType, alice.ID); err != nil || len(list) != 2 {
		t.Errorf("APIKeys(user) = %+v, %v", list, err)
	}
	if list, err := s.APIKeys(ctx, tenantA, core.OrganizationType, org.ID); err != nil || len(list) != 1 || list[0].ID != "k3" {
		t.Errorf("APIKeys(organization) = %+v, %v", list, err)
	}
	if err := s.RevokeAPIKey(ctx, tenantB, "k1", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RevokeAPIKey(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.RevokeAPIKey(ctx, tenantA, "k1", now); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAPIKey(ctx, tenantA, "k1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.APIKey(ctx, tenantA, "k1"); err != nil || !got.RevokedAt.Equal(now) {
		t.Errorf("revoked key = %+v, %v, want the first revocation time", got, err)
	}
	// Owners take their keys with them.
	if err := s.DeleteIdentity(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOrganization(ctx, tenantA, org.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"k1", "k2", "k3"} {
		if _, err := s.APIKey(ctx, tenantA, id); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("key %s of a deleted owner = %v, want ErrNotFound", id, err)
		}
	}
}
