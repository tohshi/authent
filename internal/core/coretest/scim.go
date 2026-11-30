package coretest

import (
	"errors"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func newSCIMConnection(t *testing.T, s core.Store, tenant, org, hash string) core.SCIMConnection {
	t.Helper()
	c := core.SCIMConnection{ID: core.NewUUIDv7(), Organization: org, TokenHash: hash, Settings: []byte(`{"x":1}`), CreatedAt: time.Unix(1700000000, 0)}
	if err := s.CreateSCIMConnection(ctx, tenant, c); err != nil {
		t.Fatalf("CreateSCIMConnection: %v", err)
	}
	return c
}

func sameSCIMConnection(a, b core.SCIMConnection) bool {
	return a.ID == b.ID && a.Organization == b.Organization && a.TokenHash == b.TokenHash &&
		string(a.Settings) == string(b.Settings) && a.CreatedAt.Equal(b.CreatedAt)
}

func testSCIMConnections(t *testing.T, _ Config, s core.Store) {
	org := newOrg(t, s, tenantA, "Acme")
	c := newSCIMConnection(t, s, tenantA, org.ID, "hash-1")
	for name, other := range map[string]core.SCIMConnection{
		"same ID":    {ID: c.ID, Organization: org.ID, TokenHash: "hash-2"},
		"same token": {ID: core.NewUUIDv7(), Organization: org.ID, TokenHash: "hash-1"},
	} {
		if err := s.CreateSCIMConnection(ctx, tenantA, other); !errors.Is(err, core.ErrExists) {
			t.Errorf("CreateSCIMConnection(%s) = %v, want ErrExists", name, err)
		}
	}
	if err := s.CreateSCIMConnection(ctx, tenantA, core.SCIMConnection{ID: core.NewUUIDv7(), Organization: core.NewUUIDv7(), TokenHash: "hash-3"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateSCIMConnection(unknown organization) = %v, want ErrNotFound", err)
	}
	if err := s.CreateSCIMConnection(ctx, tenantB, core.SCIMConnection{ID: core.NewUUIDv7(), Organization: org.ID, TokenHash: "hash-3"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("CreateSCIMConnection(organization of another tenant) = %v, want ErrNotFound", err)
	}
	if got, err := s.SCIMConnection(ctx, tenantA, c.ID); err != nil || !sameSCIMConnection(got, c) {
		t.Errorf("SCIMConnection = %+v, %v", got, err)
	}
	if got, err := s.SCIMConnectionByToken(ctx, tenantA, "hash-1"); err != nil || got.ID != c.ID {
		t.Errorf("SCIMConnectionByToken = %+v, %v", got, err)
	}
	for _, tc := range []struct{ tenant, hash string }{{tenantB, "hash-1"}, {tenantA, "HASH-1"}} {
		if _, err := s.SCIMConnectionByToken(ctx, tc.tenant, tc.hash); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("SCIMConnectionByToken(%s, %s) = %v, want ErrNotFound", tc.tenant, tc.hash, err)
		}
	}
	second := newSCIMConnection(t, s, tenantA, org.ID, "hash-2")
	if err := s.UpdateSCIMConnection(ctx, tenantA, core.SCIMConnection{ID: second.ID, TokenHash: "hash-1"}); !errors.Is(err, core.ErrExists) {
		t.Errorf("UpdateSCIMConnection(taken token) = %v, want ErrExists", err)
	}
	c.TokenHash, c.Settings = "hash-4", []byte(`{"y":2}`)
	if err := s.UpdateSCIMConnection(ctx, tenantA, c); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SCIMConnectionByToken(ctx, tenantA, "hash-4"); err != nil || !sameSCIMConnection(got, c) {
		t.Errorf("connection after update = %+v, %v", got, err)
	}
	if _, err := s.SCIMConnectionByToken(ctx, tenantA, "hash-1"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("old token after update = %v, want ErrNotFound", err)
	}
	if err := s.UpdateSCIMConnection(ctx, tenantB, c); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("UpdateSCIMConnection(other tenant) = %v, want ErrNotFound", err)
	}
	if list, err := s.SCIMConnections(ctx, tenantA, org.ID); err != nil || len(list) != 2 || list[0].ID == list[1].ID ||
		list[0].ID != c.ID && list[0].ID != second.ID || list[1].ID != c.ID && list[1].ID != second.ID {
		t.Errorf("SCIMConnections = %+v, %v", list, err)
	}
	if err := s.DeleteSCIMConnection(ctx, tenantB, c.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteSCIMConnection(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSCIMConnection(ctx, tenantA, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMConnection(ctx, tenantA, c.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SCIMConnection after delete = %v, want ErrNotFound", err)
	}
	if err := s.DeleteOrganization(ctx, tenantA, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMConnection(ctx, tenantA, second.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SCIMConnection after deleting the organization = %v, want ErrNotFound", err)
	}
}

func testSCIMResources(t *testing.T, _ Config, s core.Store) {
	now := time.Unix(1700000000, 0)
	org := newOrg(t, s, tenantA, "Acme")
	c := newSCIMConnection(t, s, tenantA, org.ID, "hash-1")
	other := newSCIMConnection(t, s, tenantA, org.ID, "hash-2")
	alice := create(t, s, tenantA, "alice@example.com", "")
	bob := create(t, s, tenantA, "bob@example.com", "")
	user := func(conn string, u core.Identity, ext string) core.SCIMResource {
		return core.SCIMResource{Connection: conn, Type: core.SCIMUser, ID: u.ID, ExternalID: ext, Name: u.Email,
			Data: []byte(`{"n":1}`), CreatedAt: now, UpdatedAt: now}
	}
	for _, r := range []core.SCIMResource{user(c.ID, alice, "ext-a"), user(c.ID, bob, "ext-b"), user(other.ID, alice, "ext-a")} {
		if v, err := s.PutSCIMResource(ctx, tenantA, r); err != nil || v != 1 {
			t.Fatalf("PutSCIMResource(%+v) = %d, %v", r, v, err)
		}
	}
	group := core.SCIMResource{Connection: c.ID, Type: core.SCIMGroup, ID: "g1", ExternalID: "ext-g", Name: "Engineering",
		Data: []byte(`{"members":[]}`), CreatedAt: now, UpdatedAt: now}
	if _, err := s.PutSCIMResource(ctx, tenantA, group); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutSCIMResource(ctx, tenantA, group); !errors.Is(err, core.ErrExists) {
		t.Errorf("PutSCIMResource(create twice) = %v, want ErrExists", err)
	}
	ghost := user(c.ID, alice, "")
	ghost.ID = core.NewUUIDv7()
	if _, err := s.PutSCIMResource(ctx, tenantA, ghost); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("PutSCIMResource(unknown user) = %v, want ErrNotFound", err)
	}
	if _, err := s.PutSCIMResource(ctx, tenantB, user(c.ID, alice, "")); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("PutSCIMResource(other tenant) = %v, want ErrNotFound", err)
	}
	got, err := s.SCIMResource(ctx, tenantA, c.ID, core.SCIMUser, alice.ID)
	if err != nil || got.ExternalID != "ext-a" || got.Name != alice.Email || string(got.Data) != `{"n":1}` || !got.CreatedAt.Equal(now) || got.Version != 1 {
		t.Errorf("SCIMResource = %+v, %v", got, err)
	}
	if _, err := s.SCIMResource(ctx, tenantA, c.ID, core.SCIMGroup, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("SCIMResource(wrong type) = %v, want ErrNotFound", err)
	}
	// Replacing keeps the creation time.
	later := now.Add(time.Hour)
	replaced := user(c.ID, alice, "ext-a2")
	replaced.CreatedAt, replaced.UpdatedAt, replaced.Data = later, later, []byte(`{"n":2}`)
	if _, err := s.PutSCIMResource(ctx, tenantA, replaced); !errors.Is(err, core.ErrExists) {
		t.Errorf("PutSCIMResource(version 0 over an existing one) = %v, want ErrExists", err)
	}
	replaced.Version = 2
	if _, err := s.PutSCIMResource(ctx, tenantA, replaced); !errors.Is(err, core.ErrChanged) {
		t.Errorf("PutSCIMResource(stale version) = %v, want ErrChanged", err)
	}
	replaced.Version = 1
	if v, err := s.PutSCIMResource(ctx, tenantA, replaced); err != nil || v != 2 {
		t.Fatalf("PutSCIMResource(replace) = %d, %v", v, err)
	}
	if _, err := s.PutSCIMResource(ctx, tenantA, replaced); !errors.Is(err, core.ErrChanged) {
		t.Errorf("PutSCIMResource(same version twice) = %v, want ErrChanged", err)
	}
	if got, err := s.SCIMResource(ctx, tenantA, c.ID, core.SCIMUser, alice.ID); err != nil || got.ExternalID != "ext-a2" || got.Version != 2 ||
		string(got.Data) != `{"n":2}` || !got.CreatedAt.Equal(now) || !got.UpdatedAt.Equal(later) {
		t.Errorf("replaced SCIMResource = %+v, %v", got, err)
	}

	list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{}, 0, 10)
	if err != nil || total != 2 || len(list) != 2 || list[0].ID > list[1].ID {
		t.Errorf("SCIMResources = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{}, 1, 10); err != nil || total != 2 || len(list) != 1 {
		t.Errorf("SCIMResources(offset 1) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{}, 0, 1); err != nil || total != 2 || len(list) != 1 {
		t.Errorf("SCIMResources(limit 1) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{Name: bob.Email}, 0, 10); err != nil || total != 1 || list[0].ID != bob.ID {
		t.Errorf("SCIMResources(name) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{ExternalID: "ext-a2"}, 0, 10); err != nil || total != 1 || list[0].ID != alice.ID {
		t.Errorf("SCIMResources(external ID) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMUser, core.SCIMFilter{ExternalID: "EXT-A2"}, 0, 10); err != nil || total != 0 || len(list) != 0 {
		t.Errorf("SCIMResources(external ID in another case) = %+v, %d, %v", list, total, err)
	}
	if list, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMGroup, core.SCIMFilter{Name: "Engineering"}, 0, 10); err != nil || total != 1 || list[0].ID != "g1" {
		t.Errorf("SCIMResources(group) = %+v, %d, %v", list, total, err)
	}
	if _, total, err := s.SCIMResources(ctx, tenantB, c.ID, core.SCIMUser, core.SCIMFilter{}, 0, 10); err != nil || total != 0 {
		t.Errorf("SCIMResources(other tenant) = %d, %v", total, err)
	}

	// Deleting a user deletes what provisioned it, in every connection.
	if err := s.DeleteIdentity(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []string{c.ID, other.ID} {
		if _, err := s.SCIMResource(ctx, tenantA, conn, core.SCIMUser, alice.ID); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("SCIM user of a deleted identity = %v, want ErrNotFound", err)
		}
	}
	if err := s.DeleteSCIMResource(ctx, tenantB, c.ID, core.SCIMUser, bob.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteSCIMResource(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.DeleteSCIMResource(ctx, tenantA, c.ID, core.SCIMUser, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSCIMResource(ctx, tenantA, c.ID, core.SCIMUser, bob.ID); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("DeleteSCIMResource(twice) = %v, want ErrNotFound", err)
	}
	// Deleting a connection deletes its resources.
	if err := s.DeleteSCIMConnection(ctx, tenantA, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, total, err := s.SCIMResources(ctx, tenantA, c.ID, core.SCIMGroup, core.SCIMFilter{}, 0, 10); err != nil || total != 0 {
		t.Errorf("groups of a deleted connection = %d, %v", total, err)
	}
	// A deleted connection's resources do not come back with a new one.
	again := core.SCIMConnection{ID: c.ID, Organization: org.ID, TokenHash: "hash-9", CreatedAt: now}
	if err := s.CreateSCIMConnection(ctx, tenantA, again); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMResource(ctx, tenantA, c.ID, core.SCIMGroup, "g1"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("group after recreating the connection = %v, want ErrNotFound", err)
	}
}
