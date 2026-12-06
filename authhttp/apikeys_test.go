package authhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/rebac"
)

func TestRequireAPIKey(t *testing.T) {
	ctx := t.Context()
	schema, err := rebac.ParseSchema("type user\ntype doc { relation viewer: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, ReBAC: schema,
		APIKeys: &authent.APIKeyPolicy{}, Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	user, err := a.Default().Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := a.Default().APIKeys().Create(ctx, authent.NewAPIKey{Owner: rebac.Obj("user", user), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	app := h.RequireAPIKey(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k, ok := authhttp.APIKeyFrom(r.Context())
		tenant, _ := authhttp.TenantFrom(r.Context())
		if !ok || k.Owner != rebac.Obj("user", user) || tenant == nil {
			t.Errorf("key = %+v, %v", k, ok)
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	for _, tc := range []struct {
		header string
		status int
	}{
		{"", http.StatusUnauthorized},
		{"Basic " + secret, http.StatusUnauthorized},
		{"Bearer authent_wrong_key", http.StatusUnauthorized},
		{"Bearer " + secret, http.StatusTeapot},
		{"bearer " + secret, http.StatusTeapot},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://app.example/api", nil)
		if tc.header != "" {
			r.Header.Set("Authorization", tc.header)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%q: status = %d, want %d; %s", tc.header, w.Code, tc.status, w.Body)
		}
		if w.Code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" && tc.header == "Bearer authent_wrong_key" {
			t.Errorf("%q: no WWW-Authenticate", tc.header)
		}
	}
}
