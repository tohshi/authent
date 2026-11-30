package authhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tohshi/authent"
)

type testLimiter struct {
	calls   int
	allowed bool
	err     error
}

func (l *testLimiter) Allow(_ context.Context, _ *http.Request) (bool, error) {
	l.calls++
	return l.allowed, l.err
}

func TestLimiterRejectsBeforeSignUp(t *testing.T) {
	st := authent.NewMemoryStore()
	a, err := authent.New(authent.Config{Store: st, Password: &authent.PasswordPolicy{}, Tenant: &authent.TenantSettings{Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	l := &testLimiter{}
	h := New(a, Options{Limiter: l, Carrier: Header{}})
	req := httptest.NewRequest(http.MethodPost, "/sign-up", strings.NewReader(`{"email":"a@example.com","password":"a long enough password"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "rate_limited") || l.calls != 1 {
		t.Fatalf("status=%d body=%s calls=%d", w.Code, w.Body.String(), l.calls)
	}
	l.allowed = true
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req.Clone(context.Background()))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "method_disabled") || l.calls != 2 {
		t.Fatalf("allowed request status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestLimiterFailureIsServerError(t *testing.T) {
	a, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Tenant: &authent.TenantSettings{Domain: "example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	l := &testLimiter{err: errors.New("unavailable")}
	w := httptest.NewRecorder()
	New(a, Options{Limiter: l, Carrier: Header{}}).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/sign-in", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", w.Code)
	}
}
