// Package storetest provides a conformance suite for implementations of
// store.Store, the ephemeral store of authent.
//
//	func TestStore(t *testing.T) {
//		storetest.Run(t, func(t *testing.T) store.Store {
//			return newEmptyStore(t)
//		})
//	}
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/session/sessiontest"
	"github.com/tohshi/authent/store"
)

// Run runs the conformance suite as subtests of t. newStore must return a
// new, empty store on every call; it may use t.Cleanup to release it. The
// suite uses the real clock and takes a few seconds. It also checks
// store.PendingStore and store.CounterStore if the store implements them.
//
// Tenants in the suite are ASCII strings of at most 64 bytes. Subjects are
// valid UTF-8 without NUL bytes and at most 255 bytes long, the limit
// OpenID Connect sets for "sub".
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Run("Sessions", func(t *testing.T) {
		sessiontest.TestStore(t, func(t *testing.T) session.Store {
			return session.Scoped(newStore(t), "tenant-a")
		})
	})
	t.Run("SessionTenants", func(t *testing.T) {
		t.Parallel()
		testSessionTenants(t, newStore(t))
	})
	if p, ok := newStore(t).(store.PendingStore); ok {
		t.Run("Pending", func(t *testing.T) { testPending(t, p) })
		t.Run("PendingAtomic", func(t *testing.T) { testPendingAtomic(t, p) })
	}
	if p, ok := newStore(t).(store.PendingStore); ok {
		t.Run("PendingTenants", func(t *testing.T) { testPendingTenants(t, p) })
	}
	if c, ok := newStore(t).(store.CounterStore); ok {
		t.Run("Counter", func(t *testing.T) { testCounter(t, c) })
	}
}

func testPending(t *testing.T, s store.PendingStore) {
	key := newKey()
	p := store.Pending{Kind: "mfa", Subject: "alice", Data: []byte("secret"), ExpiresAt: time.Now().Add(time.Minute)}
	if err := s.PutPending(ctx, "a", key, p); err != nil {
		t.Fatal(err)
	}
	p.Data[0] = 'X'
	if _, err := s.PeekPending(ctx, "b", key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other tenant peek: %v", err)
	}
	if _, err := s.TakePending(ctx, "b", key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other tenant take: %v", err)
	}
	got, err := s.PeekPending(ctx, "a", key)
	if err != nil || string(got.Data) != "secret" {
		t.Fatalf("peek = %+v, %v", got, err)
	}
	got.Data[0] = 'X'
	got, err = s.TakePending(ctx, "a", key)
	if err != nil || string(got.Data) != "secret" {
		t.Fatalf("take = %+v, %v", got, err)
	}
	if _, err := s.TakePending(ctx, "a", key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("replay: %v", err)
	}
	key = newKey()
	p.ExpiresAt = time.Now().Add(-time.Second)
	if err := s.PutPending(ctx, "a", key, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakePending(ctx, "a", key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
}

func testPendingAtomic(t *testing.T, s store.PendingStore) {
	key := newKey()
	p := store.Pending{Kind: "replay", ExpiresAt: time.Now().Add(-time.Minute)}
	if err := s.PutPending(ctx, "a", key, p); err != nil {
		t.Fatal(err)
	}
	p.ExpiresAt = time.Now().Add(time.Minute)
	var group sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		group.Go(func() { results <- s.PutPending(ctx, "a", key, p) })
	}
	group.Wait()
	close(results)
	created := 0
	for err := range results {
		if err == nil {
			created++
		} else if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("PutPending: %v", err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d live records, want 1", created)
	}
}

// testPendingTenants checks that the same key in two tenants holds two
// unrelated records.
func testPendingTenants(t *testing.T, s store.PendingStore) {
	key := newKey()
	expires := time.Now().Add(time.Minute)
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		p := store.Pending{Kind: "mfa", Subject: "alice", Data: []byte(tenant), ExpiresAt: expires}
		if err := s.PutPending(ctx, tenant, key, p); err != nil {
			t.Fatalf("PutPending(%s): %v", tenant, err)
		}
	}
	if got, err := s.TakePending(ctx, "tenant-b", key); err != nil || string(got.Data) != "tenant-b" {
		t.Fatalf("TakePending(b) = %+v, %v", got, err)
	}
	if got, err := s.PeekPending(ctx, "tenant-a", key); err != nil || string(got.Data) != "tenant-a" {
		t.Fatalf("PeekPending(a) after b's was taken = %+v, %v", got, err)
	}
	if got, err := s.TakePending(ctx, "tenant-a", key); err != nil || string(got.Data) != "tenant-a" {
		t.Fatalf("TakePending(a) = %+v, %v", got, err)
	}
	if _, err := s.TakePending(ctx, "tenant-b", key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("TakePending(b) again: err = %v, want ErrNotFound", err)
	}
}

var ctx = context.Background()

func newKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func record(subject string, version uint64, data string) store.Session {
	return store.Session{Subject: subject, Version: version, ExpiresAt: time.Now().Add(time.Hour), Data: []byte(data)}
}

// testSessionTenants checks that tenants are separate namespaces: the
// same key and subject in two tenants are unrelated records.
func testSessionTenants(t *testing.T, s store.Store) {
	const a, b = "tenant-a", "tenant-b"
	key := newKey()
	if err := s.SaveSession(ctx, a, key, record("alice", 1, "a1")); err != nil {
		t.Fatalf("SaveSession(a): %v", err)
	}
	if _, err := s.LoadSession(ctx, b, key); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("LoadSession(b) of a's key: err = %v, want ErrNotFound", err)
	}
	if got, err := s.ListSessions(ctx, b, "alice"); err != nil || len(got) != 0 {
		t.Errorf("ListSessions(b) = %v, %v, want none", got, err)
	}
	if err := s.SaveSession(ctx, b, key, record("alice", 2, "b2")); !errors.Is(err, store.ErrConflict) {
		t.Errorf("SaveSession(b, version 2) over a's record: err = %v, want ErrConflict", err)
	}
	if err := s.DeleteSession(ctx, b, key, 1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("DeleteSession(b, version 1) of a's record: err = %v, want ErrConflict", err)
	}
	if err := s.DeleteSession(ctx, b, key, 0); err != nil {
		t.Errorf("DeleteSession(b, 0) = %v", err)
	}
	if err := s.DeleteSessions(ctx, b, "alice"); err != nil {
		t.Errorf("DeleteSessions(b) = %v", err)
	}
	if got, err := s.LoadSession(ctx, a, key); err != nil || string(got.Data) != "a1" {
		t.Fatalf("a's record after changes through b = %+v, %v", got, err)
	}

	// The same key may hold an independent record in b.
	if err := s.SaveSession(ctx, b, key, record("alice", 1, "b1")); err != nil {
		t.Fatalf("SaveSession(b) with a's key: %v", err)
	}
	if err := s.SaveSession(ctx, b, key, record("alice", 2, "b2")); err != nil {
		t.Fatalf("SaveSession(b, version 2): %v", err)
	}
	if got, err := s.LoadSession(ctx, a, key); err != nil || got.Version != 1 || string(got.Data) != "a1" {
		t.Errorf("a's record after b saved the same key = %+v, %v", got, err)
	}
	if err := s.DeleteSessions(ctx, a, "alice"); err != nil {
		t.Fatalf("DeleteSessions(a): %v", err)
	}
	if got, err := s.LoadSession(ctx, b, key); err != nil || got.Version != 2 || string(got.Data) != "b2" {
		t.Errorf("b's record after DeleteSessions(a) = %+v, %v", got, err)
	}
	if _, err := s.LoadSession(ctx, a, key); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("LoadSession(a) after DeleteSessions(a): err = %v, want ErrNotFound", err)
	}
	if got, err := s.ListSessions(ctx, b, "alice"); err != nil || len(got) != 1 {
		t.Errorf("ListSessions(b) = %v, %v, want one record", got, err)
	}
}
