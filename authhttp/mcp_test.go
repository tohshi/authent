package authhttp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/resource"
)

type mcpTransport func(*http.Request) (*http.Response, error)

func (f mcpTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMCPAuthorization(t *testing.T) {
	const (
		issuer   = "https://auth.example.test/t/acme"
		aud      = "https://mcp.example.test/files"
		id       = "https://client.example.test/oauth.json"
		callback = "http://127.0.0.1:56789/callback"
		verifier = "a-unique-test-code-verifier-with-a-long-length"
	)
	ctx := t.Context()
	var fetches atomic.Int32
	metadata := &http.Client{Transport: mcpTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != id {
			t.Fatalf("metadata fetched from %s", r.URL)
		}
		fetches.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"max-age=60"}},
			Body: io.NopCloser(strings.NewReader(`{"client_id":"` + id + `","client_name":"Files Client","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`)),
		}, nil
	})}
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Store: authent.NewMemoryStore(), Secrets: secrets, ClientMetadataHTTPClient: metadata,
		Tenant: &authent.TenantSettings{
			Issuer: issuer, Domain: "auth.example.test", ConsentURL: "/consent", ClientMetadataDocuments: true,
			OAuthResources: []authent.OAuthResource{{URI: aud, Scopes: []string{"files:read"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant := a.Default()
	key, err := tenant.Keys().Stage(ctx, "ES256")
	if err != nil {
		t.Fatal(err)
	}
	if err = tenant.Keys().Activate(ctx, key.ID); err != nil {
		t.Fatal(err)
	}
	if err := tenant.Clients().Set(ctx, authent.OAuthClient{ID: "static-public", Public: true, RedirectURIs: []string{callback}, Scopes: []string{"files:read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tenant.Users().CreatePassword(ctx, authent.SignUp{Email: "reader@example.test", Password: "reader can use a long password"}); err != nil {
		t.Fatal(err)
	}
	signed, err := tenant.SignIn(ctx, authent.Password{Email: "reader@example.test", Password: "reader can use a long password"})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	mux := http.NewServeMux()
	mux.Handle("/t/acme/", http.StripPrefix("/t/acme", h))
	mux.Handle("/.well-known/oauth-authorization-server/t/acme", h.AuthorizationServerMetadata())
	call := func(method, raw, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, raw, strings.NewReader(body))
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	want := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("HTTP %d, want %d, body %s", w.Code, status, w.Body.String())
		}
	}
	w := call("GET", tenant.AuthorizationServerMetadataURL(), "", nil)
	want(w, 200)
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m["issuer"] != issuer ||
		m["client_id_metadata_document_supported"] != true || m["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("metadata: %+v (%v)", m, err)
	}
	want(call("GET", issuer+"/.well-known/oauth-authorization-server", "", nil), 404)
	sessionHeader := map[string]string{"Cookie": authhttp.DefaultCookieName + ".default=" + signed.Session.Token}
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {id}, "redirect_uri": {callback}, "scope": {"files:read"}, "resource": {aud},
		"response_type": {"code"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	authorize := func() *url.URL {
		t.Helper()
		w := call("GET", issuer+"/authorize?"+q.Encode(), "", sessionHeader)
		want(w, 303)
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	consent := authorize().Query().Get("interaction")
	if consent == "" {
		t.Fatal("metadata client did not require consent")
	}
	w = call("GET", issuer+"/authorize/consent?interaction="+consent, "", sessionHeader)
	want(w, 200)
	var requested authent.ConsentRequest
	if err := json.Unmarshal(w.Body.Bytes(), &requested); err != nil || requested.ClientName != "Files Client" || requested.Audience != aud {
		t.Fatalf("consent request: %+v (%v)", requested, err)
	}
	r, err := tenant.CompleteConsent(ctx, consent, signed.Session.Token, true)
	if err != nil {
		t.Fatal(err)
	}
	result, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {id}, "code": {result.Query().Get("code")},
		"redirect_uri": {callback}, "code_verifier": {verifier}, "resource": {aud + "-other"},
	}
	token := func() *httptest.ResponseRecorder {
		return call("POST", issuer+"/token", form.Encode(), map[string]string{
			"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://client.example.test",
			"Sec-Fetch-Site": "cross-site",
		})
	}
	want(token(), 400)
	form.Set("resource", aud)
	w = token()
	want(w, 200)
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("token endpoint lacks CORS")
	}
	var out authent.OAuthTokens
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.AccessToken == "" || out.RefreshToken == "" || out.IDToken != "" {
		t.Fatalf("token response: access=%t refresh=%t ID=%t (%v)", out.AccessToken != "", out.RefreshToken != "", out.IDToken != "", err)
	}
	want(call("GET", issuer+"/userinfo", "", map[string]string{"Authorization": "Bearer " + out.AccessToken}), 401)
	if got := authorize().Query().Get("interaction"); got == "" || got == consent {
		t.Fatal("metadata client reused consent")
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("metadata requests = %d", got)
	}
	asClient := &http.Client{Transport: mcpTransport(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Result(), nil
	})}
	v, err := resource.New(resource.Config{Resource: aud, Issuer: issuer, JWKSURL: issuer + "/jwks", HTTPClient: asClient})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, resource.Request{Authorization: "Bearer " + out.AccessToken}, "files:read"); err != nil {
		t.Fatal(err)
	}

	// A browser client reaches the other OAuth endpoints from its origin.
	crossSite := map[string]string{"Origin": "https://client.example.test", "Sec-Fetch-Site": "cross-site"}
	for _, path := range []string{"/jwks", "/.well-known/openid-configuration", "/revoke", "/introspect", "/userinfo"} {
		pre := call("OPTIONS", issuer+path, "", crossSite)
		want(pre, 204)
		if pre.Header().Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(pre.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
			t.Errorf("preflight of %s: %v", path, pre.Header())
		}
	}
	for _, path := range []string{"/jwks", "/.well-known/openid-configuration"} {
		if w := call("GET", issuer+path, "", crossSite); w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("GET %s = %d, %v", path, w.Code, w.Header())
		}
	}
	formHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://client.example.test", "Sec-Fetch-Site": "cross-site"}
	// A public client cannot introspect, but is not stopped by the origin check.
	want(call("POST", issuer+"/introspect", url.Values{"client_id": {id}, "token": {out.AccessToken}}.Encode(), formHeaders), 401)
	w = call("POST", issuer+"/revoke", url.Values{"client_id": {id}, "token": {out.RefreshToken}}.Encode(), formHeaders)
	want(w, 200)
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("revocation endpoint lacks CORS")
	}
	// Session endpoints keep the cross-origin protection.
	want(call("POST", issuer+"/sign-out", "", crossSite), 403)
}
