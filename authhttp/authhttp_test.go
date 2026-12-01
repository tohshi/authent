package authhttp_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/password"
)

func TestMain(m *testing.M) {
	password.ForTests = &password.Params{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	os.Exit(m.Run())
}

const pw = "correct horse battery staple"

// sessionCookie is the name of the default tenant's session cookie.
const sessionCookie = authhttp.DefaultCookieName + ".default"

func newAuth(t *testing.T, st authent.Store) *authent.Auth {
	t.Helper()
	if st == nil {
		st = authent.NewMemoryStore()
	}
	a, err := authent.New(authent.Config{Store: st, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Tenant: &authent.TenantSettings{Domain: "app.example"}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

type client struct {
	t       *testing.T
	h       http.Handler
	cookies []*http.Cookie
	header  http.Header
}

type response struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func (c *client) do(method, path, body string, edit ...func(*http.Request)) response {
	c.t.Helper()
	r := httptest.NewRequest(method, "https://app.example"+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.header {
		r.Header[k] = v
	}
	for _, ck := range c.cookies {
		r.AddCookie(ck)
	}
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	res := response{ResponseRecorder: w}
	if w.Body.Len() > 0 && w.Header().Get("Content-Type") == "application/json" {
		if err := json.Unmarshal(w.Body.Bytes(), &res.body); err != nil {
			c.t.Fatalf("%s %s: body %q: %v", method, path, w.Body, err)
		}
	}
	for _, ck := range w.Result().Cookies() {
		c.cookies = slicesDeleteName(c.cookies, ck.Name)
		if ck.MaxAge >= 0 {
			c.cookies = append(c.cookies, ck)
		}
	}
	return res
}

func slicesDeleteName(cs []*http.Cookie, name string) []*http.Cookie {
	out := cs[:0]
	for _, c := range cs {
		if c.Name != name {
			out = append(out, c)
		}
	}
	return out
}

func (r response) want(t *testing.T, status int, code authent.Code) {
	t.Helper()
	if r.Code != status {
		t.Fatalf("status = %d, want %d; body %s", r.Code, status, r.Body)
	}
	if code != "" && r.body["code"] != string(code) {
		t.Fatalf("code = %v, want %s", r.body["code"], code)
	}
}

func signUpBody(email string) string {
	return fmt.Sprintf(`{"email":%q,"password":%q}`, email, pw)
}

func provisionPassword(t *testing.T, tenant *authent.Tenant, email string) {
	t.Helper()
	if _, err := tenant.Users().CreatePassword(t.Context(), authent.SignUp{Email: email, Password: pw}); err != nil {
		t.Fatal(err)
	}
}

func TestCookieFlow(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "Alice@example.com")
	h := authhttp.New(a, authhttp.Options{})
	c := &client{t: t, h: h}

	res := c.do("POST", "/sign-in", signUpBody("Alice@example.com"))
	res.want(t, http.StatusOK, "")
	if res.body["next"] != "done" {
		t.Errorf("body = %v", res.body)
	}
	session := res.body["session"].(map[string]any)
	if _, ok := session["token"]; ok || session["expires_at"] == nil {
		t.Errorf("session = %v, want an expiry and no token", session)
	}
	cookies := res.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	ck := cookies[0]
	if ck.Name != sessionCookie || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode ||
		ck.Path != "/" || ck.Domain != "" || ck.MaxAge < 86000 || ck.MaxAge > 86400 {
		t.Errorf("cookie = %+v", ck)
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", res.Header().Get("Cache-Control"))
	}

	res = c.do("GET", "/session", "")
	res.want(t, http.StatusOK, "")
	subject := res.body["subject"]
	if subject == "" || res.body["tenant"] != authent.DefaultTenantID || fmt.Sprint(res.body["amr"]) != "[pwd]" {
		t.Errorf("session = %v", res.body)
	}

	// Signing in again replaces the session.
	old := c.cookies[0].Value
	res = c.do("POST", "/sign-in", signUpBody("alice@example.com"))
	res.want(t, http.StatusOK, "")
	if c.cookies[0].Value == old {
		t.Error("sign-in kept the old session token")
	}
	stale := &client{t: t, h: h, cookies: []*http.Cookie{{Name: sessionCookie, Value: old}}}
	stale.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)
	if len(stale.cookies) != 0 {
		t.Error("an invalid session cookie was not cleared")
	}

	res = c.do("POST", "/sign-out", "")
	res.want(t, http.StatusNoContent, "")
	if len(c.cookies) != 0 {
		t.Errorf("cookies after sign-out = %v", c.cookies)
	}
	c.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeUnauthenticated)
	c.do("POST", "/sign-out", "").want(t, http.StatusNoContent, "")
}

func TestHeaderFlow(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "alice@example.com")
	h := authhttp.New(a, authhttp.Options{Carrier: authhttp.Header{}})
	c := &client{t: t, h: h}
	res := c.do("POST", "/sign-in", signUpBody("alice@example.com"))
	res.want(t, http.StatusOK, "")
	if len(res.Result().Cookies()) != 0 {
		t.Error("the Header carrier set a cookie")
	}
	token, _ := res.body["session"].(map[string]any)["token"].(string)
	if token == "" {
		t.Fatalf("no token in %v", res.body)
	}
	c.header = http.Header{"Authorization": {"Bearer " + token}}
	c.do("GET", "/session", "").want(t, http.StatusOK, "")

	// The Header carrier is not subject to cross-origin checks: a browser
	// never sends it on its own.
	c.do("POST", "/sign-out", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }).want(t, http.StatusNoContent, "")
	c.do("GET", "/session", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)
}

func TestErrors(t *testing.T) {
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Mailer: &capturingMailer{},
		Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionPassword(t, a.Default(), "alice@example.com")
	h := authhttp.New(a, authhttp.Options{})
	c := &client{t: t, h: h}
	for _, tc := range []struct {
		name, method, path, body string
		edit                     func(*http.Request)
		status                   int
		code                     authent.Code
	}{
		{"bad email", "POST", "/sign-up", signUpBody("alice"), nil, 400, authent.CodeInvalidEmail},
		{"short password", "POST", "/sign-up", `{"email":"bob@example.com","password":"short"}`, nil, 400, authent.CodePasswordTooShort},
		{"wrong password", "POST", "/sign-in", `{"email":"alice@example.com","password":"wrong wrong wrong"}`, nil, 401, authent.CodeInvalidCredentials},
		{"unknown user", "POST", "/sign-in", signUpBody("bob@example.com"), nil, 401, authent.CodeInvalidCredentials},
		{"no content type", "POST", "/sign-in", signUpBody("alice@example.com"), func(r *http.Request) { r.Header.Del("Content-Type") }, 400, authent.CodeInvalidRequest},
		{"form", "POST", "/sign-in", "email=a&password=b", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 400, authent.CodeInvalidRequest},
		{"bad JSON", "POST", "/sign-in", `{"email":`, nil, 400, authent.CodeInvalidRequest},
		{"trailing data", "POST", "/sign-in", signUpBody("alice@example.com") + `{}`, nil, 400, authent.CodeInvalidRequest},
		{"duplicate member", "POST", "/sign-in", `{"email":"bob@example.com","email":"alice@example.com","password":"x"}`, nil, 400, authent.CodeInvalidRequest},
		{"large body", "POST", "/sign-in", `{"email":"` + strings.Repeat("a", authhttp.DefaultMaxBodyBytes) + `"}`, nil, 413, authhttp.CodeRequestTooLarge},
		{"cross-site authorize", "POST", "/authorize", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 400, ""},
		{"cross-site", "POST", "/sign-in", signUpBody("alice@example.com"), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403, authent.CodeForbidden},
		{"foreign origin", "POST", "/sign-up", signUpBody("eve@example.com"), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403, authent.CodeForbidden},
		{"two cookies", "GET", "/session", "", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "a"})
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "b"})
		}, 401, authent.CodeInvalidSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var edit []func(*http.Request)
			if tc.edit != nil {
				edit = append(edit, tc.edit)
			}
			c.do(tc.method, tc.path, tc.body, edit...).want(t, tc.status, tc.code)
		})
	}
	if res := c.do("GET", "/sign-in", ""); res.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /sign-in = %d", res.Code)
	}
	// A cross-site GET is safe and allowed.
	c.do("GET", "/session", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }).want(t, 401, authent.CodeUnauthenticated)
}

// failingStore fails lookups, as a database outage would.
type failingStore struct{ *authent.MemoryStore }

func (failingStore) PasswordByEmail(context.Context, string, string) (core.Identity, string, error) {
	return core.Identity{}, "", errors.New("connection to 10.0.0.5 refused")
}

func TestServerErrorsHideDetails(t *testing.T) {
	var logged error
	h := authhttp.New(newAuth(t, failingStore{authent.NewMemoryStore()}), authhttp.Options{
		ErrorMapper: func(err error) (int, any) {
			logged = err
			return authhttp.DefaultErrorMapper(err)
		},
	})
	c := &client{t: t, h: h}
	res := c.do("POST", "/sign-in", signUpBody("alice@example.com"))
	res.want(t, http.StatusInternalServerError, authhttp.CodeInternal)
	if strings.Contains(res.Body.String(), "10.0.0.5") {
		t.Errorf("response reveals the cause: %s", res.Body)
	}
	if logged == nil || !strings.Contains(logged.Error(), "10.0.0.5") {
		t.Errorf("ErrorMapper got %v", logged)
	}
}

func TestMiddleware(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "alice@example.com")
	h := authhttp.New(a, authhttp.Options{})
	var seen *authent.Session
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = authhttp.SessionFrom(r.Context())
		w.WriteHeader(http.StatusTeapot)
	})
	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", h))
	mux.Handle("/private", h.Require(app))
	mux.Handle("/public", h.Optional(app))
	c := &client{t: t, h: mux}

	c.do("GET", "/private", "").want(t, http.StatusUnauthorized, authent.CodeUnauthenticated)
	if res := c.do("GET", "/public", ""); res.Code != http.StatusTeapot || seen != nil {
		t.Fatalf("anonymous /public = %d, session %v", res.Code, seen)
	}

	c.do("POST", "/auth/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	for _, path := range []string{"/private", "/public"} {
		seen = nil
		if res := c.do("GET", path, ""); res.Code != http.StatusTeapot || seen == nil || seen.Subject == "" {
			t.Fatalf("%s = %d, session %v", path, res.Code, seen)
		}
		// The application's own endpoints are protected from cross-site
		// requests too.
		c.do("POST", path, "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }).want(t, http.StatusForbidden, authent.CodeForbidden)
	}

	// An invalid session is rejected by Require, ignored and cleared by
	// Optional.
	bad := &client{t: t, h: mux, cookies: []*http.Cookie{{Name: sessionCookie, Value: "stale"}}}
	seen = nil
	if res := bad.do("GET", "/public", ""); res.Code != http.StatusTeapot || seen != nil || len(bad.cookies) != 0 {
		t.Fatalf("/public with a stale cookie = %d, session %v, cookies %v", res.Code, seen, bad.cookies)
	}
	bad.cookies = []*http.Cookie{{Name: sessionCookie, Value: "stale"}}
	bad.do("GET", "/private", "").want(t, http.StatusUnauthorized, authent.CodeInvalidSession)
}

func TestHeaderToken(t *testing.T) {
	for _, tc := range []struct {
		values []string
		token  string
		ok     bool
	}{
		{nil, "", true},
		{[]string{"Bearer abc.DEF-_~+/=="}, "abc.DEF-_~+/==", true},
		{[]string{"bearer abc"}, "abc", true},
		{[]string{"Basic dXNlcjpwYXNz"}, "", true},
		{[]string{"Bearer"}, "", false},
		{[]string{"Bearer "}, "", false},
		{[]string{"Bearer a b"}, "", false},
		{[]string{"Bearer ="}, "", false},
		{[]string{"Bearer a=b"}, "", false},
		{[]string{"Bearer a", "Bearer b"}, "", false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header["Authorization"] = tc.values
		token, err := authhttp.Header{}.Token(r)
		if token != tc.token || (err == nil) != tc.ok {
			t.Errorf("Token(%q) = %q, %v", tc.values, token, err)
		}
	}
}

func TestDefaultErrorMapper(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   authent.Code
	}{
		{&authent.Error{Code: "x", Kind: authent.ErrUnauthenticated}, 401, "x"},
		{&authent.Error{Code: "x", Kind: authent.ErrForbidden}, 403, "x"},
		{&authent.Error{Code: "x", Kind: authent.ErrConflict}, 409, "x"},
		{&authent.Error{Code: "x", Kind: authent.ErrInvalidInput}, 400, "x"},
		{&authent.Error{Code: "x", Kind: authent.ErrRateLimited}, 429, "x"},
		{&authent.Error{Code: "x", Kind: authent.ErrNotFound}, 404, "x"},
		{&authent.Error{Code: "x"}, 500, authhttp.CodeInternal},
		{authent.ErrUnauthenticated, 500, authhttp.CodeInternal},
		{errors.New("boom"), 500, authhttp.CodeInternal},
	} {
		status, body := authhttp.DefaultErrorMapper(tc.err)
		if status != tc.status || body.(authhttp.ErrorBody).Code != tc.code {
			t.Errorf("DefaultErrorMapper(%v) = %d, %v", tc.err, status, body)
		}
	}
}
