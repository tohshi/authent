package authhttp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

// recordingLimiter records the attempts it sees and their outcomes. It
// refuses the attempts that refuse returns true for.
type recordingLimiter struct {
	mu       sync.Mutex
	attempts []authhttp.Attempt
	reports  []report
	refuse   func(authhttp.Attempt) bool
	err      error
}

type report struct {
	attempt authhttp.Attempt
	err     error
}

func (l *recordingLimiter) Allow(_ context.Context, a authhttp.Attempt) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts = append(l.attempts, a)
	return l.refuse == nil || !l.refuse(a), l.err
}

func (l *recordingLimiter) Report(_ context.Context, a authhttp.Attempt, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reports = append(l.reports, report{a, err})
}

func (l *recordingLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.attempts, l.reports = nil, nil
}

func refuseAll(authhttp.Attempt) bool { return true }

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLimiterRunsBeforeTenantResolution(t *testing.T) {
	l := &recordingLimiter{refuse: refuseAll}
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{Limiter: l})}
	// The host has no tenant, but the limiter answers first.
	c.do("POST", "/sign-in", signUpBody("a@example.com"), func(r *http.Request) { r.Host = "unknown.example" }).
		want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
	if len(l.attempts) != 1 || l.attempts[0].Endpoint != "POST /sign-in" || l.attempts[0].Tenant != "" ||
		l.attempts[0].Account != "" || l.attempts[0].Request == nil {
		t.Fatalf("attempts = %+v", l.attempts)
	}
	l.refuse = nil
	c.do("GET", "/session", "", func(r *http.Request) { r.Host = "unknown.example" }).
		want(t, http.StatusNotFound, authent.CodeTenantNotFound)
	if len(l.attempts) != 2 || l.attempts[1].Endpoint != "GET /session" {
		t.Fatalf("attempts = %+v", l.attempts)
	}
}

func TestLimiterSkipsUnknownRoutes(t *testing.T) {
	l := &recordingLimiter{refuse: refuseAll}
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{Limiter: l})}
	if res := c.do("GET", "/no-such-endpoint", ""); res.Code != http.StatusNotFound {
		t.Fatalf("status = %d", res.Code)
	}
	if res := c.do("DELETE", "/sign-in", ""); res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", res.Code)
	}
	if len(l.attempts) != 0 {
		t.Fatalf("attempts = %+v", l.attempts)
	}
}

func TestLimiterSeesAccountAndOutcome(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "alice@example.com")
	l := &recordingLimiter{}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{Limiter: l, Carrier: authhttp.Header{}})}

	c.do("POST", "/sign-in", `{"email":"Alice@Example.COM","password":"wrong password"}`).
		want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	if len(l.attempts) != 2 {
		t.Fatalf("attempts = %+v", l.attempts)
	}
	account := l.attempts[1]
	if account.Endpoint != "POST /sign-in" || account.Tenant != authent.DefaultTenantID || account.Account != "email:alice@example.com" {
		t.Fatalf("account attempt = %+v", account)
	}
	if len(l.reports) != 1 || l.reports[0].attempt.Account != account.Account || !errors.Is(l.reports[0].err, authent.ErrUnauthenticated) {
		t.Fatalf("reports = %+v", l.reports)
	}

	l.reset()
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	if len(l.reports) != 1 || l.reports[0].err != nil {
		t.Fatalf("reports = %+v", l.reports)
	}

	// A refused account attempt checks no credential and is not
	// reported.
	l.reset()
	l.refuse = func(a authhttp.Attempt) bool { return a.Account != "" }
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
	if len(l.attempts) != 2 || len(l.reports) != 0 {
		t.Fatalf("attempts = %+v, reports = %+v", l.attempts, l.reports)
	}

	// An address that cannot be normalized has no account.
	l.reset()
	c.do("POST", "/sign-in", `{"email":"not an address","password":"x"}`)
	if len(l.attempts) != 1 {
		t.Fatalf("attempts = %+v", l.attempts)
	}
}

func TestLimiterAccountsHideSecrets(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "alice@example.com")
	l := &recordingLimiter{}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{Limiter: l, Carrier: authhttp.Header{}})}
	res := c.do("POST", "/sign-in", signUpBody("alice@example.com"))
	res.want(t, http.StatusOK, "")
	token := res.body["session"].(map[string]any)["token"].(string)
	c.header = http.Header{"Authorization": {"Bearer " + token}}

	const pending = "pending-id-that-the-limiter-must-not-see"
	for _, tc := range []struct {
		path, body, account string
	}{
		{"/continue", `{"pending":"` + pending + `","totp":"123456"}`, "pending:" + digest(pending)},
		{"/totp/confirm", `{"pending":"` + pending + `","code":"123456"}`, "pending:" + digest(pending)},
		{"/password-reset/complete", `{"token":"` + pending + `","password":"x"}`, "token:" + digest(pending)},
		{"/email-verification/complete", `{"token":"` + pending + `"}`, "token:" + digest(pending)},
		{"/password-reset/request", `{"email":"Alice@example.com"}`, "email:alice@example.com"},
		{"/email-verification/request", `{"email":"Alice@example.com"}`, "email:alice@example.com"},
		{"/step-up", `{"email":"alice@example.com","password":"wrong"}`, "session:" + digest(token)},
	} {
		l.reset()
		c.do("POST", tc.path, tc.body)
		if len(l.attempts) != 2 || l.attempts[1].Account != tc.account || l.attempts[1].Endpoint != "POST "+tc.path {
			t.Errorf("%s: attempts = %+v", tc.path, l.attempts)
		}
		if len(l.reports) != 1 {
			t.Errorf("%s: reports = %+v", tc.path, l.reports)
		}
	}
}

func TestLimiterFailureIsServerError(t *testing.T) {
	l := &recordingLimiter{err: errors.New("unavailable")}
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{Limiter: l, Carrier: authhttp.Header{}})}
	c.do("POST", "/sign-in", signUpBody("a@example.com")).want(t, http.StatusInternalServerError, authhttp.CodeInternal)
}

func TestLimiterRejectionOnOAuthEndpoints(t *testing.T) {
	l := &recordingLimiter{refuse: refuseAll}
	h := authhttp.New(newAuth(t, nil), authhttp.Options{Limiter: l})
	for _, path := range []string{"/token", "/authorize?client_id=x", "/jwks"} {
		method := http.MethodPost
		if path != "/token" {
			method = http.MethodGet
		}
		r := httptest.NewRequest(method, "https://app.example"+path, strings.NewReader(url.Values{"grant_type": {"x"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests || strings.TrimSpace(w.Body.String()) != `{"error":"temporarily_unavailable"}` {
			t.Errorf("%s: status = %d, body = %s", path, w.Code, w.Body)
		}
	}
}

func TestDefaultLimiterUsesIPAndNormalizedAccountAcrossHandlers(t *testing.T) {
	m := &capturingMailer{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Mailer: m, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	for i := range 6 {
		address := fmt.Sprintf("192.0.2.%d:1234", i+1)
		email := "alice@example.com"
		if i == 5 {
			email = "Alice@EXAMPLE.COM"
			c.h = authhttp.New(a, authhttp.Options{})
		}
		res := c.do("POST", "/password-reset/request", fmt.Sprintf(`{"email":%q}`, email), func(r *http.Request) { r.RemoteAddr = address })
		if i < 5 {
			res.want(t, http.StatusNoContent, "")
		} else {
			res.want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
		}
	}
	for i := range 21 {
		res := c.do("POST", "/password-reset/request", fmt.Sprintf(`{"email":"user%d@example.com"}`, i), func(r *http.Request) {
			r.RemoteAddr = "[2001:db8::1]:4321"
			r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		})
		if i < 20 {
			res.want(t, http.StatusNoContent, "")
		} else {
			res.want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
		}
	}
}

type saturatedCounters struct{}

func (saturatedCounters) Increment(context.Context, string, string, time.Duration) (int64, error) {
	return 1000, nil
}

func TestDefaultLimiterCoversAccountCredentialRoutes(t *testing.T) {
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{CounterStore: saturatedCounters{}})}
	for _, route := range []string{"/password/change", "/email/change", "/invitations/accept"} {
		c.do("POST", route, "{}").want(t, http.StatusTooManyRequests, authent.CodeRateLimited)
	}
}

func TestTenantHTTPRateRulesAndUnknownTenantBaseline(t *testing.T) {
	a := newAuth(t, nil)
	for _, tc := range []struct {
		id     string
		policy *authent.TenantPolicy
	}{
		{"low", &authent.TenantPolicy{HTTPRateLimits: map[string]authent.HTTPRateLimit{
			"password":        {IP: 2, Account: 1},
			"password-assess": {IP: 1},
		}}},
		{"inherited", nil},
	} {
		if _, err := a.CreateTenant(t.Context(), tc.id, authent.TenantSettings{Domain: tc.id + ".example", Policy: tc.policy}); err != nil {
			t.Fatal(err)
		}
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	check := func(host, ip, path, body string, status int, code authent.Code) {
		t.Helper()
		c.do("POST", path, body, func(r *http.Request) {
			r.Host, r.RemoteAddr = host+".example", ip
		}).want(t, status, code)
	}
	const ip = "192.0.2.7:1234"
	// Unknown hosts share a separate baseline, even when the host varies.
	for range 40 {
		check("unknown", ip, "/sign-in", "{}", http.StatusNotFound, authent.CodeTenantNotFound)
	}
	check("also-unknown", ip, "/sign-in", "{}", http.StatusTooManyRequests, authent.CodeRateLimited)

	const signIn = `{"email":"alice@example.com","password":"wrong"}`
	check("low", ip, "/sign-in", signIn, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	check("low", "192.0.2.8:1234", "/sign-in", signIn, http.StatusTooManyRequests, authent.CodeRateLimited)
	check("inherited", ip, "/sign-in", signIn, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	check("low", ip, "/password/assess", `{"password":"test candidate password"}`, http.StatusOK, "")
	check("low", ip, "/password/assess", `{"password":"test candidate password"}`, http.StatusTooManyRequests, authent.CodeRateLimited)
	check("inherited", ip, "/password/assess", `{"password":"test candidate password"}`, http.StatusOK, "")
}
