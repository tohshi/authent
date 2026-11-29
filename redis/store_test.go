package redis

import (
	"context"
	"crypto/rand"
	"os"
	"sync"
	"testing"
	"time"

	client "github.com/redis/go-redis/v9"

	"github.com/tohshi/authent/store"
	"github.com/tohshi/authent/storetest"
)

func openRedis(t *testing.T) *client.Client {
	t.Helper()
	url := os.Getenv("AUTHENT_REDIS_URL")
	if url == "" {
		if os.Getenv("AUTHENT_REQUIRE_INTEGRATION") == "1" {
			t.Fatal("AUTHENT_REDIS_URL is required")
		}
		t.Skip("AUTHENT_REDIS_URL is not set")
	}
	options, err := client.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	c := client.NewClient(options)
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Ping(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	return c
}

func testStore(t *testing.T, c *client.Client) *Store {
	t.Helper()
	s, err := New(c, rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		it := c.Scan(ctx, 0, s.prefix+"*", 100).Iterator()
		for key := range it.Vals(ctx) {
			if err := c.Del(ctx, key).Err(); err != nil {
				t.Error(err)
			}
		}
		if err := it.Err(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestRedisStore(t *testing.T) {
	c := openRedis(t)
	storetest.Run(t, func(t *testing.T) store.Store { return testStore(t, c) })
}

func TestRateLimitCounter(t *testing.T) {
	s := testStore(t, openRedis(t))
	const period = 2 * time.Second
	var wg sync.WaitGroup
	values := make(chan int64, 8)
	for range cap(values) {
		wg.Go(func() {
			n, err := s.Increment(t.Context(), "a", "login", period)
			if err != nil {
				t.Error(err)
			}
			values <- n
		})
	}
	wg.Wait()
	close(values)
	seen := make(map[int64]bool)
	for value := range values {
		if seen[value] || value < 1 || value > int64(cap(values)) {
			t.Fatalf("invalid concurrent increment %d", value)
		}
		seen[value] = true
	}
	if n, err := s.Increment(t.Context(), "b", "login", period); err != nil || n != 1 {
		t.Fatalf("counter in b: %d, %v", n, err)
	}
	if ttl, err := s.client.PTTL(t.Context(), s.tenant("a")+"c:login").Result(); err != nil || ttl <= 0 || ttl > period {
		t.Fatalf("counter expiry: %v, %v", ttl, err)
	}
}
