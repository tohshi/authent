package authent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// metadataServer serves metadata documents through a RoundTripper, which
// newMetadataClients trusts to reach only public addresses.
type metadataServer struct {
	mu      sync.Mutex
	docs    map[string]string
	fetches map[string]int
	block   chan struct{} // if set, fetches wait for it to close
	started chan string   // if set, receives the URL of each fetch
}

func newMetadataServer(docs map[string]string) *metadataServer {
	return &metadataServer{docs: docs, fetches: map[string]int{}}
}

func (s *metadataServer) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.fetches[r.URL.String()]++
	doc, ok := s.docs[r.URL.String()]
	block, started := s.block, s.started
	s.mu.Unlock()
	if started != nil {
		started <- r.URL.String()
	}
	if block != nil {
		<-block
	}
	if !ok {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(doc)),
		Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=300"}},
	}, nil
}

func (s *metadataServer) count(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches[id]
}

func metadataDoc(id, extra string) string {
	return `{"client_id":"` + id + `","client_name":"App","redirect_uris":["https://app.example/cb","https://app.example/cb2"]` + extra + `}`
}

func TestMetadataRevisionCoversOnlyWhatAuthorizes(t *testing.T) {
	const id = "https://app.example/client.json"
	revision := func(doc string) string {
		t.Helper()
		m := newMetadataClients(&http.Client{Transport: newMetadataServer(map[string]string{id: doc})})
		c, _, err := m.fetch(t.Context(), id)
		if err != nil {
			t.Fatalf("fetching %s: %v", doc, err)
		}
		return c.Revision
	}
	base := revision(metadataDoc(id, `,"scope":"openid email"`))
	for name, doc := range map[string]string{
		"reformatted":       "{\n  \"redirect_uris\": [\"https://app.example/cb\", \"https://app.example/cb2\"],\n  \"client_name\": \"App\",\n  \"scope\": \"openid email\",\n  \"client_id\": \"" + id + "\"\n}",
		"renamed":           `{"client_id":"` + id + `","client_name":"New name","redirect_uris":["https://app.example/cb","https://app.example/cb2"],"scope":"openid email"}`,
		"reordered":         `{"client_id":"` + id + `","client_name":"App","redirect_uris":["https://app.example/cb2","https://app.example/cb"],"scope":"email openid"}`,
		"unknown members":   metadataDoc(id, `,"scope":"openid email","logo_uri":"https://app.example/logo.png"`),
		"explicit defaults": metadataDoc(id, `,"scope":"openid email","grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none","id_token_signed_response_alg":"RS256"`),
	} {
		if got := revision(doc); got != base {
			t.Errorf("%s: revision changed", name)
		}
	}
	for name, doc := range map[string]string{
		"redirect added": `{"client_id":"` + id + `","client_name":"App","redirect_uris":["https://app.example/cb","https://app.example/cb2","https://app.example/cb3"],"scope":"openid email"}`,
		"scope added":    metadataDoc(id, `,"scope":"openid email profile"`),
		"refresh":        metadataDoc(id, `,"scope":"openid email","grant_types":["authorization_code","refresh_token"]`),
		"ES256":          metadataDoc(id, `,"scope":"openid email","id_token_signed_response_alg":"ES256"`),
	} {
		if got := revision(doc); got == base {
			t.Errorf("%s: revision unchanged", name)
		}
	}
}

func TestMetadataDocumentRejectsUnknownIDTokenAlgorithm(t *testing.T) {
	const id = "https://app.example/client.json"
	for _, alg := range []string{"HS256", "none", "PS256"} {
		s := newMetadataServer(map[string]string{id: metadataDoc(id, `,"id_token_signed_response_alg":"`+alg+`"`)})
		m := newMetadataClients(&http.Client{Transport: s})
		if _, _, err := m.fetch(t.Context(), id); CodeOf(err) != CodeInvalidClient {
			t.Errorf("%s document: %v", alg, err)
		}
	}
}

func TestMetadataFetchesAreShared(t *testing.T) {
	const id = "https://app.example/client.json"
	s := newMetadataServer(map[string]string{id: metadataDoc(id, "")})
	s.block = make(chan struct{})
	m := newMetadataClients(&http.Client{Transport: s})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			c, err := m.client(t.Context(), "acme", id)
			if err == nil && c.ID != id {
				err = errors.New("wrong client")
			}
			errs <- err
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(s.block)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := s.count(id); n != 1 {
		t.Fatalf("%d fetches, want 1", n)
	}
}

func TestMetadataFailuresAreCachedBriefly(t *testing.T) {
	const id = "https://app.example/missing.json"
	s := newMetadataServer(nil)
	m := newMetadataClients(&http.Client{Transport: s})
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	for range 3 {
		if _, err := m.client(t.Context(), "acme", id); CodeOf(err) != CodeInvalidClient {
			t.Fatalf("missing document: %v", err)
		}
	}
	if n := s.count(id); n != 1 {
		t.Fatalf("%d fetches of a failing document, want 1", n)
	}
	mu.Lock()
	now = now.Add(metadataFailureTTL)
	mu.Unlock()
	_, _ = m.client(t.Context(), "acme", id)
	if n := s.count(id); n != 2 {
		t.Fatalf("%d fetches after the failure expired, want 2", n)
	}
}

func TestMetadataFetchLimits(t *testing.T) {
	s := newMetadataServer(nil)
	s.block = make(chan struct{})
	s.started = make(chan string, 64)
	m := newMetadataClients(&http.Client{Transport: s})
	defer close(s.block)
	start := func(tenant, id string) {
		t.Helper()
		go func() { _, _ = m.client(context.Background(), tenant, id) }()
		select {
		case <-s.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("fetch of %s did not start", id)
		}
	}
	busy := func(tenant, id string) {
		t.Helper()
		if _, err := m.client(t.Context(), tenant, id); !errors.Is(err, ErrRateLimited) || CodeOf(err) != CodeRateLimited {
			t.Fatalf("fetch of %s for %s beyond the limit: %v", id, tenant, err)
		}
	}
	// One registrable domain, through any of its hosts.
	for i := range metadataSiteFetches {
		start("acme", "https://h"+strconv.Itoa(i)+".slow.example.com/client.json")
	}
	busy("other", "https://another.slow.example.com/client.json")
	// One tenant, across domains.
	for i := metadataSiteFetches; i < metadataTenantFetches; i++ {
		start("acme", "https://site"+strconv.Itoa(i)+".example/client.json")
	}
	busy("acme", "https://fresh.example/client.json")
	// Other tenants still get slots.
	start("other", "https://fresh.example/client.json")
}

func TestMetadataFetchWaitsForASlot(t *testing.T) {
	const id = "https://app.example/client.json"
	s := newMetadataServer(map[string]string{id: metadataDoc(id, "")})
	m := newMetadataClients(&http.Client{Transport: s})
	m.wait = 20 * time.Millisecond
	for range metadataFetches {
		m.slots <- struct{}{}
	}
	if _, err := m.client(t.Context(), "acme", id); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("fetch without a free slot: %v", err)
	}
	if n := s.count(id); n != 0 {
		t.Fatalf("%d fetches without a slot", n)
	}
	// A busy fetcher is not remembered as a failure.
	m.wait = 5 * time.Second
	go func() {
		time.Sleep(20 * time.Millisecond)
		<-m.slots
	}()
	if _, err := m.client(t.Context(), "acme", id); err != nil {
		t.Fatalf("fetch after a slot was freed: %v", err)
	}
}

func TestMetadataWaiterCanGiveUp(t *testing.T) {
	const id = "https://app.example/client.json"
	s := newMetadataServer(map[string]string{id: metadataDoc(id, "")})
	s.block = make(chan struct{})
	s.started = make(chan string, 1)
	m := newMetadataClients(&http.Client{Transport: s})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		_, err := m.client(ctx, "acme", id)
		done <- err
	}()
	<-s.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request: %v", err)
	}
	close(s.block)
	// The fetch went on for the next request.
	if _, err := m.client(t.Context(), "acme", id); err != nil {
		t.Fatal(err)
	}
	if n := s.count(id); n != 1 {
		t.Fatalf("%d fetches, want 1", n)
	}
}
