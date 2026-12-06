package authhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestClientRegistration(t *testing.T) {
	const issuer = "https://auth.example.test"
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(),
		Tenant: &authent.TenantSettings{
			Domain: "auth.example.test", Issuer: issuer, ClientRegistration: &authent.ClientRegistrationPolicy{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	register := func(body, contentType, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, issuer+"/register", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Origin", "https://client.example.test")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const metadata = `{"redirect_uris":["https://client.example.test/cb"],"client_name":"Client","logo_uri":"ignored"}`
	w := register(metadata, "application/json", "")
	if w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("without a token = %d %s", w.Code, w.Body)
	}
	token, err := a.Default().Clients().CreateInitialAccessToken(t.Context(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if w := register(metadata, "text/plain", token); w.Code != 400 {
		t.Errorf("text body = %d %s", w.Code, w.Body)
	}
	if w := register(`{"redirect_uris":"x"}`, "application/json", token); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_client_metadata") {
		t.Errorf("malformed metadata = %d %s", w.Code, w.Body)
	}
	if w := register(`{"redirect_uris":["ftp://x"]}`, "application/json", token); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_redirect_uri") {
		t.Errorf("bad redirect URI = %d %s", w.Code, w.Body)
	}
	w = register(metadata, "application/json", token)
	var out map[string]any
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["client_id"] == nil || out["client_secret"] == nil ||
		out["client_name"] != "Client" || out["logo_uri"] != nil || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("registration = %d %s", w.Code, w.Body)
	}
	if w := register(metadata, "application/json", token); w.Code != 401 {
		t.Errorf("reused token = %d %s", w.Code, w.Body)
	}
}
