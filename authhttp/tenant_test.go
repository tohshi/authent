package authhttp_test

import (
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func newTenants(t *testing.T) *authent.Auth {
	t.Helper()
	a := newAuth(t, nil)
	for _, id := range []string{"tenant-a", "tenant-b"} {
		if _, err := a.CreateTenant(t.Context(), id, authent.TenantSettings{Domain: id + ".example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func host(h string) func(*http.Request) { return func(r *http.Request) { r.Host = h } }

func provisionNamedTenant(t *testing.T, a *authent.Auth, id string) *authent.Tenant {
	t.Helper()
	tenant, err := a.Tenant(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	provisionPassword(t, tenant, "alice@example.com")
	return tenant
}

func TestHostResolver(t *testing.T) {
	a := newTenants(t)
	provisionNamedTenant(t, a, "tenant-a")
	var seen *authent.Tenant
	h := authhttp.New(a, authhttp.Options{TenantResolver: authhttp.Host(a)})
	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", h))
	mux.Handle("/app", h.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = authhttp.TenantFrom(r.Context())
		s, _ := authhttp.SessionFrom(r.Context())
		if s.Tenant != seen.ID() {
			t.Errorf("session of %s in a request of %s", s.Tenant, seen.ID())
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	c := &client{t: t, h: mux}

	c.do("POST", "/auth/sign-in", signUpBody("alice@example.com"), host("tenant-a.example.com")).want(t, 200, "")
	if len(c.cookies) != 1 || c.cookies[0].Name != authhttp.DefaultCookieName+".tenant-a" {
		t.Fatalf("cookies = %v", c.cookies)
	}
	res := c.do("GET", "/auth/session", "", host("TENANT-A.example.com:8443"))
	res.want(t, 200, "")
	if res.body["tenant"] != "tenant-a" {
		t.Errorf("session tenant = %v", res.body["tenant"])
	}
	c.do("GET", "/app", "", host("tenant-a.example.com")).want(t, http.StatusNoContent, "")
	if seen == nil || seen.ID() != "tenant-a" {
		t.Errorf("TenantFrom = %v", seen)
	}

	// b sees no session of its own, and does not accept a's token.
	c.do("GET", "/auth/session", "", host("tenant-b.example.com")).want(t, 401, authent.CodeUnauthenticated)
	c.do("POST", "/auth/sign-in", signUpBody("alice@example.com"), host("tenant-b.example.com")).want(t, 401, authent.CodeInvalidCredentials)
	forged := &http.Cookie{Name: authhttp.DefaultCookieName + ".tenant-b", Value: c.cookies[0].Value}
	c.do("GET", "/auth/session", "", host("tenant-b.example.com"), func(r *http.Request) { r.AddCookie(forged) }).
		want(t, 401, authent.CodeInvalidSession)
	c.do("GET", "/app", "", host("tenant-b.example.com")).want(t, 401, authent.CodeUnauthenticated)

	for _, unknown := range []string{"example.com", "other.example.com"} {
		c.do("GET", "/auth/session", "", host(unknown)).want(t, 404, authent.CodeTenantNotFound)
		c.do("GET", "/app", "", host(unknown)).want(t, 404, authent.CodeTenantNotFound)
	}
	// a's session survived the requests to b.
	c.do("GET", "/auth/session", "", host("tenant-a.example.com")).want(t, 200, "")
}

func TestPathValueResolver(t *testing.T) {
	a := newTenants(t)
	provisionNamedTenant(t, a, "tenant-a")
	provisionNamedTenant(t, a, "tenant-b")
	provisionPassword(t, a.Default(), "alice@example.com")
	h := authhttp.New(a, authhttp.Options{TenantResolver: authhttp.PathValue(a, "tenant")})
	mux := http.NewServeMux()
	mux.HandleFunc("/t/{tenant}/auth/", func(w http.ResponseWriter, r *http.Request) {
		http.StripPrefix("/t/"+r.PathValue("tenant")+"/auth", h).ServeHTTP(w, r)
	})
	c := &client{t: t, h: mux}

	c.do("POST", "/t/tenant-a/auth/sign-in", signUpBody("alice@example.com")).want(t, 200, "")
	c.do("POST", "/t/tenant-b/auth/sign-in", signUpBody("alice@example.com")).want(t, 200, "")
	if len(c.cookies) != 2 {
		t.Fatalf("cookies = %v, want one per tenant", c.cookies)
	}
	subjects := map[string]any{}
	for _, id := range []string{"tenant-a", "tenant-b"} {
		res := c.do("GET", "/t/"+id+"/auth/session", "")
		res.want(t, 200, "")
		if res.body["tenant"] != id {
			t.Errorf("session of /t/%s = %v", id, res.body)
		}
		subjects[id] = res.body["subject"]
	}
	if subjects["tenant-a"] == subjects["tenant-b"] {
		t.Error("the same email is the same user in two tenants")
	}

	// Signing out of a leaves b signed in.
	c.do("POST", "/t/tenant-a/auth/sign-out", "").want(t, http.StatusNoContent, "")
	c.do("GET", "/t/tenant-a/auth/session", "").want(t, 401, authent.CodeUnauthenticated)
	c.do("GET", "/t/tenant-b/auth/session", "").want(t, 200, "")

	c.do("GET", "/t/nope/auth/session", "").want(t, 404, authent.CodeTenantNotFound)
	// The default tenant is reachable by its ID, with a cookie of its
	// own.
	c.do("POST", "/t/default/auth/sign-in", signUpBody("alice@example.com")).want(t, 200, "")
	found := false
	for _, ck := range c.cookies {
		found = found || ck.Name == sessionCookie
	}
	if !found || len(c.cookies) != 2 {
		t.Errorf("cookies = %v, want those of tenant-b and %s", c.cookies, sessionCookie)
	}
}

func TestDisabledTenantHTTP(t *testing.T) {
	a := newTenants(t)
	tn := provisionNamedTenant(t, a, "tenant-a")
	h := authhttp.New(a, authhttp.Options{TenantResolver: authhttp.Host(a), Carrier: authhttp.Header{}})
	c := &client{t: t, h: h}
	res := c.do("POST", "/sign-in", signUpBody("alice@example.com"), host("tenant-a.example.com"))
	res.want(t, 200, "")
	token := res.body["session"].(map[string]any)["token"].(string)

	s := tn.Settings()
	s.Disabled = true
	if _, err := tn.UpdateSettings(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	bearer := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	c.do("GET", "/session", "", host("tenant-a.example.com"), bearer).want(t, 403, authent.CodeTenantDisabled)
	c.do("POST", "/sign-in", signUpBody("alice@example.com"), host("tenant-a.example.com")).want(t, 403, authent.CodeTenantDisabled)
	c.do("POST", "/sign-out", "", host("tenant-a.example.com"), bearer).want(t, http.StatusNoContent, "")
}

// TestDefaultResolverIsHost checks that a zero Options resolves tenants
// by host, so that a request is never served by the default tenant just
// because nothing chose another one.
func TestDefaultResolverIsHost(t *testing.T) {
	a := newTenants(t)
	provisionNamedTenant(t, a, "tenant-a")
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	res := c.do("POST", "/sign-in", signUpBody("alice@example.com"), host("tenant-a.example.com"))
	res.want(t, 200, "")
	if len(c.cookies) != 1 || c.cookies[0].Name != authhttp.DefaultCookieName+".tenant-a" {
		t.Fatalf("cookies = %v", c.cookies)
	}
	c.do("GET", "/session", "", host("tenant-a.example.com")).want(t, 200, "")
	c.do("GET", "/session", "", host("unknown.example.com")).want(t, 404, authent.CodeTenantNotFound)

	// A default tenant without a domain serves no host.
	noDomain, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}})
	if err != nil {
		t.Fatal(err)
	}
	c = &client{t: t, h: authhttp.New(noDomain, authhttp.Options{})}
	for _, h := range []string{"app.example", "localhost:8080", "127.0.0.1", ""} {
		c.do("POST", "/sign-up", signUpBody("alice@example.com"), host(h)).want(t, 404, authent.CodeTenantNotFound)
	}
}
