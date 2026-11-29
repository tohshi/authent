package coretest

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/rebac"
)

func testRelationships(t *testing.T, _ Config, s core.Store) {
	alice := create(t, s, tenantA, "alice@example.com", "h1")
	bob := create(t, s, tenantB, "bob@example.com", "h2")
	a, b := s.Relationships(tenantA), s.Relationships(tenantB)
	if rev, err := a.Revision(ctx); err != nil || rev != 0 {
		t.Fatalf("initial revision = %d, %v", rev, err)
	}
	// Concrete user references must use an ID in this tenant.
	wildcard := rebac.MustParseTuple("doc:readme#viewer@user:*")
	asSubject := rebac.MustParseTuple("doc:readme#viewer@user:" + alice.ID + "#friend")
	asObject := rebac.MustParseTuple("user:" + alice.ID + "#friend@group:eng")
	foreign := rebac.MustParseTuple("doc:readme#viewer@user:" + bob.ID)
	if _, err := a.Write(ctx, []rebac.Tuple{wildcard, foreign}, nil); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("write referencing another tenant's user = %v", err)
	}
	revA, err := a.Write(ctx, []rebac.Tuple{wildcard, asSubject, asObject}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rev, err := b.Revision(ctx); err != nil || rev != 0 {
		t.Fatalf("tenant B's revision after A's write = %d, %v", rev, err)
	}
	revB, err := b.Write(ctx, []rebac.Tuple{wildcard, foreign}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteIdentity(ctx, tenantB, alice.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("delete a user of a different tenant = %v", err)
	}
	if err := s.DeleteIdentity(ctx, tenantA, alice.ID); err != nil {
		t.Fatal(err)
	}
	wantNoPassword(t, s, tenantA, alice.Email)
	wantPassword(t, s, tenantB, bob.Email, bob, "h2")
	head, err := a.Revision(ctx)
	if err != nil || head <= revA {
		t.Fatalf("revision after user cleanup = %d, %v, want after %d", head, err, revA)
	}
	checkTuples(t, a, revA, wildcard, asSubject, asObject)
	checkTuples(t, a, head, wildcard)
	checkTuples(t, b, revB, wildcard, foreign)
	var changes []rebac.Tuple
	for change, err := range a.Changes(ctx, revA) {
		if err != nil || change.Op != rebac.ChangeDelete || change.Revision != head {
			t.Fatalf("change after deletion = %+v, %v", change, err)
		}
		changes = append(changes, change.Tuple)
	}
	if !slices.Equal(changes, []rebac.Tuple{asSubject, asObject}) {
		t.Errorf("user cleanup changes = %v", changes)
	}
	for change, err := range b.Changes(ctx, revB) {
		t.Errorf("unexpected change in tenant B = %+v, %v", change, err)
	}
}

func checkTuples(t *testing.T, s core.RelationshipStore, rev rebac.Revision, want ...rebac.Tuple) {
	t.Helper()
	expected := make(map[rebac.Tuple]bool, len(want))
	for _, tuple := range want {
		expected[tuple] = true
	}
	for tuple, err := range s.Read(ctx, rev, rebac.Filter{}) {
		if err != nil || !expected[tuple] {
			t.Fatalf("unexpected tuple at revision %d = %v, %v", rev, tuple, err)
		}
		delete(expected, tuple)
	}
	if len(expected) > 0 {
		t.Errorf("tuples missing at revision %d: %v", rev, expected)
	}
}

func testConcurrentUserDeletionAndGrant(t *testing.T, _ Config, s core.Store) {
	user := create(t, s, tenantA, "alice@example.com", "h1")
	r := s.Relationships(tenantA)
	grant := rebac.MustParseTuple("doc:readme#viewer@user:" + user.ID)
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Go(func() {
		<-start
		if err := s.DeleteIdentity(ctx, tenantA, user.ID); err != nil {
			t.Errorf("DeleteIdentity: %v", err)
		}
	})
	wg.Go(func() {
		<-start
		if _, err := r.Write(ctx, []rebac.Tuple{grant}, nil); err != nil && !errors.Is(err, core.ErrNotFound) {
			t.Errorf("grant racing user deletion: %v", err)
		}
	})
	close(start)
	wg.Wait()
	rev, err := r.Revision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkTuples(t, r, rev)
}
