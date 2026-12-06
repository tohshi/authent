package authhttp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/dpop"
	"github.com/tohshi/authent/internal/jwt"
)

func TestServiceGrants(t *testing.T) {
	const (
		issuer   = "https://auth.example.test"
		resource = "https://api.example.test/"
		secret   = "worker-secret-worker-secret-worker-secret"
	)
	ctx := t.Context()
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Secrets: secrets,
		Tenant: &authent.TenantSettings{
			Domain: "auth.example.test", Issuer: issuer,
			OAuthResources: []authent.OAuthResource{{URI: resource, Scopes: []string{"read", "write"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant := a.Default()
	key, err := tenant.Keys().Stage(ctx, "")
	if err == nil {
		err = tenant.Keys().Activate(ctx, key.ID)
	}
	if err == nil {
		err = tenant.Clients().Set(ctx, authent.OAuthClient{
			ID: "worker", Secret: secret, Scopes: []string{"read", "write"},
			GrantTypes: []string{authent.GrantClientCredentials, authent.GrantTokenExchange},
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	token := func(form url.Values, basic bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basic {
			r.SetBasicAuth("worker", secret)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// client_secret_post.
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"worker"}, "client_secret": {secret},
		"resource": {resource}, "scope": {"read"},
	}
	w := token(form, false)
	var out authent.OAuthTokens
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Scope != "read" || out.TokenType != "Bearer" {
		t.Fatalf("client_secret_post = %d %s", w.Code, w.Body)
	}
	for name, edit := range map[string]func(url.Values){
		"wrong secret": func(v url.Values) { v.Set("client_secret", "x"+secret[1:]) },
		"empty secret": func(v url.Values) { v.Set("client_secret", "") },
		"no client ID": func(v url.Values) { v.Del("client_id") },
		"with assertion": func(v url.Values) {
			v.Set("client_assertion", "a.b.c")
			v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		},
		"repeated secrets": func(v url.Values) { v.Add("client_secret", secret) },
	} {
		v := url.Values{}
		for k, vs := range form {
			v[k] = slices.Clone(vs)
		}
		edit(v)
		if w := token(v, false); w.Code == 200 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Two methods at once.
	if w := token(form, true); w.Code != 401 {
		t.Errorf("Basic and client_secret_post = %d %s", w.Code, w.Body)
	}

	// Token exchange answers with the issued token type.
	w = token(url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {out.AccessToken},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "resource": {resource},
	}, true)
	var exchanged map[string]any
	if w.Code != 400 || json.Unmarshal(w.Body.Bytes(), &exchanged) != nil || exchanged["error"] != "invalid_request" {
		// A client token acts for no user.
		t.Errorf("exchange of a client token = %d %s", w.Code, w.Body)
	}

	// A DPoP proof binds the token.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prover, err := dpop.NewProver(jwt.ES256, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := prover.Proof("POST", issuer+"/token", "")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", proof)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var bound authent.OAuthTokens
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &bound) != nil || bound.TokenType != "DPoP" {
		t.Errorf("DPoP token request = %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequest(http.MethodOptions, issuer+"/token", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "DPoP") {
		t.Errorf("preflight allows %q", w.Header().Get("Access-Control-Allow-Headers"))
	}

	r = httptest.NewRequest(http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var meta struct {
		Grants  []string `json:"grant_types_supported"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil || !slices.Contains(meta.Grants, "client_credentials") ||
		!slices.Contains(meta.Grants, "urn:ietf:params:oauth:grant-type:token-exchange") || !slices.Contains(meta.Methods, "client_secret_post") {
		t.Errorf("metadata = %+v, %v", meta, err)
	}
}
