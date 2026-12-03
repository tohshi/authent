package sqlstore_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/sqlstore"
)

func TestAttemptWindows(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		now := time.Now()
		initial := core.AttemptWindow{ID: "first", ExpiresAt: now.Add(time.Minute)}
		next := core.AttemptWindow{ID: "next", ExpiresAt: now.Add(time.Hour)}
		const tenant, key = "a", "counter"
		w, err := s.IncrementAttempt(ctx, tenant, key, now, initial)
		if err != nil || w.Count != 1 || w.ID != initial.ID || !w.ExpiresAt.Equal(initial.ExpiresAt) {
			t.Fatalf("first increment = %+v, %v", w, err)
		}
		const workers = 12
		var wg sync.WaitGroup
		counts := make(chan int64, workers)
		for range workers {
			wg.Go(func() {
				w, err := s.IncrementAttempt(ctx, tenant, key, now.Add(time.Second), next)
				if err != nil || w.ID != initial.ID || !w.ExpiresAt.Equal(initial.ExpiresAt) {
					t.Errorf("concurrent increment = %+v, %v", w, err)
				}
				counts <- w.Count
			})
		}
		wg.Wait()
		close(counts)
		got := make([]int64, 0, workers)
		for count := range counts {
			got = append(got, count)
		}
		slices.Sort(got)
		for i, count := range got {
			if count != int64(i+2) {
				t.Fatalf("concurrent counts = %v", got)
			}
		}
		if w, err := s.ReadAttempt(ctx, "b", key, now); err != nil || w.Count != 0 {
			t.Fatalf("other tenant = %+v, %v", w, err)
		}
		if w, err := s.ReadAttempt(ctx, tenant, key, initial.ExpiresAt); err != nil || w.Count != 0 {
			t.Fatalf("expired window = %+v, %v", w, err)
		}
		w, err = s.IncrementAttempt(ctx, tenant, key, initial.ExpiresAt, next)
		if err != nil || w.Count != 1 || w.ID != next.ID || !w.ExpiresAt.Equal(next.ExpiresAt) {
			t.Fatalf("new window = %+v, %v", w, err)
		}
		if cleared, err := s.ClearAttempt(ctx, tenant, key, initial.ID, initial.ExpiresAt); err != nil || cleared {
			t.Fatalf("clear stale window = %v, %v", cleared, err)
		}
		if cleared, err := s.ClearAttempt(ctx, tenant, key, next.ID, initial.ExpiresAt); err != nil || !cleared {
			t.Fatalf("clear current window = %v, %v", cleared, err)
		}

		w, err = s.IncrementAttempt(ctx, tenant, key, now, initial)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ReleaseAttempt(ctx, tenant, key, next.ID, now); err != nil {
			t.Fatal(err)
		}
		if read, err := s.ReadAttempt(ctx, tenant, key, now); err != nil || read.Count != 1 {
			t.Fatalf("window after stale release: %+v, %v", read, err)
		}
		if err := s.ReleaseAttempt(ctx, tenant, key, w.ID, now); err != nil {
			t.Fatal(err)
		}
		if read, err := s.ReadAttempt(ctx, tenant, key, now); err != nil || read.Count != 0 {
			t.Fatalf("window after release: %+v, %v", read, err)
		}

		a1, err := authent.New(authent.Config{Store: s})
		if err != nil {
			t.Fatal(err)
		}
		a2, err := authent.New(authent.Config{Store: s})
		if err != nil {
			t.Fatal(err)
		}
		for i, a := range []*authent.Auth{a1, a2} {
			if n, err := a.CounterStore().Increment(ctx, "", "ip", time.Minute); err != nil || n != int64(i+1) {
				t.Fatalf("shared counter = %d, %v", n, err)
			}
		}
	})
}

func TestInitialPasskeyAndEmailTokens(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		s := newEnv(t, b).store(t, sqlstore.Config{})
		const tenant, email = "tenant", "alice@example.com"
		key := &webauthn.Credential{ID: []byte("passkey"), UserHandle: []byte("handle")}
		n := core.NewIdentity{Email: email, EmailVerified: true, Passkey: key}
		hookErr := errors.New("rollback the account and passkey")
		_, err := s.CreateIdentity(ctx, tenant, n, "", core.Hooks{
			Created: func(ctx context.Context, tx any, tenant string, id core.Identity) error { return hookErr },
		})
		if !errors.Is(err, hookErr) {
			t.Fatalf("creation with failing hook = %v", err)
		}
		if _, err := s.Passkey(ctx, tenant, key.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("passkey survived rollback: %v", err)
		}

		u, err := s.CreateIdentity(ctx, tenant, n, "", core.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		saved, err := s.Passkey(ctx, tenant, key.ID)
		if err != nil || saved.Subject != u.ID {
			t.Fatalf("first passkey = %+v, %v", saved, err)
		}
		n.Email = "bob@example.com"
		if _, err := s.CreateIdentity(ctx, tenant, n, "", core.Hooks{}); !errors.Is(err, core.ErrExists) {
			t.Fatalf("duplicate credential = %v", err)
		}
		if _, err := s.IdentityByEmail(ctx, tenant, n.Email); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("identity survived duplicate credential: %v", err)
		}

		now := time.Now()
		if err := s.IssueToken(ctx, tenant, u.ID, "sign_in", "hash", now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConsumeToken(ctx, "other", "hash", "sign_in", now); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("cross-tenant token = %v", err)
		}
		if got, err := s.ConsumeToken(ctx, tenant, "hash", "sign_in", now); err != nil || got != u {
			t.Fatalf("consume token = %+v, %v", got, err)
		}
		if _, err := s.ConsumeToken(ctx, tenant, "hash", "sign_in", now); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("replayed token = %v", err)
		}
	})
}
