package authhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestDiscoveryMetadata(t *testing.T) {
	const origin = "https://auth.example.test"
	const metadataPath = "/.well-known/oauth-authorization-server"

	for _, mount := range []struct {
		name, prefix string
	}{
		{name: "root"},
		{name: "path", prefix: "/auth"},
	} {
		t.Run(mount.name, func(t *testing.T) {
			issuer := origin + mount.prefix
			a, err := authent.New(authent.Config{
				Store:    authent.NewMemoryStore(),
				Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
				Tenant:   &authent.TenantSettings{Issuer: issuer, Domain: "auth.example.test"},
			})
			if err != nil {
				t.Fatal(err)
			}
			h := authhttp.New(a, authhttp.Options{})
			var handler http.Handler = h
			if mount.prefix != "" {
				mux := http.NewServeMux()
				mux.Handle(mount.prefix+"/", http.StripPrefix(mount.prefix, h))
				mux.Handle(metadataPath+mount.prefix, h.AuthorizationServerMetadata())
				handler = mux
			}

			for _, doc := range []struct {
				name, url string
			}{
				{name: "openid", url: issuer + "/.well-known/openid-configuration"},
				{name: "oauth", url: origin + metadataPath + mount.prefix},
			} {
				t.Run(doc.name, func(t *testing.T) {
					call := func(method string, wantStatus int) *httptest.ResponseRecorder {
						t.Helper()
						req := httptest.NewRequest(method, doc.url, nil)
						req.Header.Set("Origin", "https://client.example.test")
						req.Header.Set("Sec-Fetch-Site", "cross-site")
						if method == http.MethodOptions {
							req.Header.Set("Access-Control-Request-Method", "GET")
							req.Header.Set("Access-Control-Request-Headers", "Authorization")
						}
						w := httptest.NewRecorder()
						handler.ServeHTTP(w, req)
						if w.Code != wantStatus {
							t.Errorf("%s = HTTP %d, want %d (body %q)", method, w.Code, wantStatus, w.Body.String())
						}
						for name, want := range map[string]string{
							"Access-Control-Allow-Origin":   "*",
							"Access-Control-Expose-Headers": "WWW-Authenticate",
						} {
							if got := w.Header().Get(name); got != want {
								t.Errorf("%s %s = %q, want %q", method, name, got, want)
							}
						}
						return w
					}

					w := call(http.MethodGet, http.StatusOK)
					var metadata map[string]any
					if err := json.Unmarshal(w.Body.Bytes(), &metadata); err != nil {
						t.Fatal(err)
					}
					if got := metadata["issuer"]; got != issuer {
						t.Errorf("issuer = %v, want %q", got, issuer)
					}
					if got := metadata["request_uri_parameter_supported"]; doc.name == "openid" && got != false {
						t.Errorf("request_uri_parameter_supported = %v, want false", got)
					}
					algs := []any{"RS256", "ES256", "PS256", "EdDSA"}
					for key, want := range map[string][]any{
						"revocation_endpoint_auth_methods_supported":               {"client_secret_basic", "client_secret_post", "private_key_jwt", "none"},
						"revocation_endpoint_auth_signing_alg_values_supported":    algs,
						"introspection_endpoint_auth_methods_supported":            {"client_secret_basic", "client_secret_post", "private_key_jwt"},
						"introspection_endpoint_auth_signing_alg_values_supported": algs,
					} {
						if got := metadata[key]; !reflect.DeepEqual(got, want) {
							t.Errorf("%s = %v, want %v", key, got, want)
						}
					}

					preflight := call(http.MethodOptions, http.StatusNoContent)
					for name, want := range map[string]string{
						"Access-Control-Allow-Methods": "GET, POST",
						"Access-Control-Allow-Headers": "Content-Type, Authorization, DPoP",
						"Access-Control-Max-Age":       "600",
					} {
						if got := preflight.Header().Get(name); got != want {
							t.Errorf("OPTIONS %s = %q, want %q", name, got, want)
						}
					}
				})
			}
		})
	}
}
