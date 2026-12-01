package authhttp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/jwt"
)

func TestOpenIDProvider(t *testing.T) {
	const (
		issuer       = "https://auth.example.test/auth"
		clientID     = "portal"
		clientSecret = "test-client-secret-test-client-secret"
		redirectURI  = "https://portal.example.test/callback"
		logoutURI    = "https://portal.example.test/logged-out"
		verifier     = "S256-checks-a-long-unique-verifier-723004913"
	)
	ctx := t.Context()
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Secrets: secrets, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant: &authent.TenantSettings{Domain: "auth.example.test", Issuer: issuer, LoginURL: "/login", ConsentURL: "/consent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant := a.Default()
	keys := tenant.Keys()
	first, err := keys.Stage(ctx, "")
	if err != nil || first.Algorithm != "RS256" {
		t.Fatalf("first key: %+v, %v", first, err)
	}
	if err = keys.Activate(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	err = tenant.Clients().Set(ctx, authent.OAuthClient{
		ID: clientID, Secret: clientSecret, RedirectURIs: []string{redirectURI},
		PostLogoutRedirectURIs: []string{logoutURI}, Scopes: []string{"openid", "email"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := http.StripPrefix("/auth", authhttp.New(a, authhttp.Options{}))
	call := func(method, path, body, contentType string, edit func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, issuer+path, strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if edit != nil {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	assertStatus := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("status = %d, want %d, body = %s", w.Code, status, w.Body.String())
		}
	}
	location := func(w *httptest.ResponseRecorder) *url.URL {
		t.Helper()
		assertStatus(w, 303)
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || u.Path == "" {
			t.Fatalf("Location = %q (%v)", w.Header().Get("Location"), err)
		}
		return u
	}
	basic := func(r *http.Request) { r.SetBasicAuth(clientID, clientSecret) }
	decode := func(w *httptest.ResponseRecorder, out any) {
		t.Helper()
		assertStatus(w, 200)
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	creds := `{"email":"person@example.test","password":"a long unique test password"}`
	if _, err := tenant.Users().CreatePassword(ctx, authent.SignUp{Email: "person@example.test", Password: "a long unique test password"}); err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "scope": {"openid email"}, "redirect_uri": {redirectURI},
		"state": {"client-state"}, "nonce": {"client-nonce"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"}, "prompt": {"login"}, "max_age": {"0"},
	}
	login := location(call("GET", "/authorize?"+q.Encode(), "", "", nil))
	if login.Path != "/login" || login.Query().Get("interaction") == "" {
		t.Fatalf("login location = %q", login)
	}
	signIn := call("POST", "/sign-in?"+login.RawQuery, creds, "application/json", nil)
	var signed struct {
		ReturnTo string `json:"return_to"`
	}
	decode(signIn, &signed)
	resp := signIn.Result()
	defer resp.Body.Close()
	cookies := resp.Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(signed.ReturnTo, issuer+"/authorize?") {
		t.Fatalf("sign in result = %+v, %d cookies", signed, len(cookies))
	}
	cookie := func(r *http.Request) { r.AddCookie(cookies[0]) }
	consent := location(call("GET", strings.TrimPrefix(signed.ReturnTo, issuer), "", "", cookie))
	if consent.Path != "/consent" {
		t.Fatalf("consent location = %q", consent)
	}
	assertStatus(call("GET", strings.TrimPrefix(signed.ReturnTo, issuer), "", "", cookie), 400)
	var request authent.ConsentRequest
	decode(call("GET", "/authorize/consent?"+consent.RawQuery, "", "", cookie), &request)
	if request.ClientID != clientID {
		t.Fatalf("consent request = %+v", request)
	}
	body := `{"approve":true,"interaction":"` + consent.Query().Get("interaction") + `"}`
	approved := call("POST", "/authorize/consent", body, "application/json", cookie)
	assertStatus(approved, 200)
	var approval struct {
		URL string `json:"url"`
	}
	decode(approved, &approval)
	allowed, err := url.Parse(approval.URL)
	if err != nil || approved.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("consent response = %q, %v, Cache-Control %q", approval.URL, err, approved.Header().Get("Cache-Control"))
	}
	if allowed.Host != "portal.example.test" || allowed.Query().Get("state") != "client-state" || allowed.Query().Get("iss") != issuer {
		t.Fatalf("client redirect = %q", allowed)
	}
	assertStatus(call("POST", "/authorize/consent", body, "application/json", cookie), 400)
	form := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {redirectURI}, "code": {allowed.Query().Get("code")}, "code_verifier": {verifier}}
	exchange := func(form url.Values) *httptest.ResponseRecorder {
		return call("POST", "/token", form.Encode(), "application/x-www-form-urlencoded", basic)
	}
	form.Set("code_verifier", strings.Repeat("X", 43))
	assertStatus(exchange(form), 400)
	form.Set("code_verifier", verifier)
	var once sync.WaitGroup
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		once.Go(func() { results <- exchange(form) })
	}
	once.Wait()
	close(results)
	var tokens authent.OAuthTokens
	var successes int
	for w := range results {
		if w.Code == 200 {
			decode(w, &tokens)
			successes++
		} else {
			assertStatus(w, 400)
		}
	}
	if successes != 1 {
		t.Fatalf("successful exchanges = %d", successes)
	}
	// A replayed code revokes what it was exchanged for.
	assertStatus(exchange(form), 400)
	var revoked authent.OAuthIntrospection
	decode(call("POST", "/introspect", url.Values{"token": {tokens.AccessToken}}.Encode(), "application/x-www-form-urlencoded", basic), &revoked)
	if revoked.Active {
		t.Fatal("code replay did not revoke the grant")
	}
	// The consent is remembered, so the next authorization returns a code
	// right away.
	again := url.Values{}
	for k, v := range q {
		again[k] = v
	}
	again.Del("prompt")
	again.Del("max_age")
	again.Set("state", "again")
	// By form POST too (OIDC Core 3.1.2.1). Posted from the client's
	// site, the browser leaves out the Lax cookie, so it signs in again.
	crossSite := func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }
	if got := location(call("POST", "/authorize", again.Encode(), "application/x-www-form-urlencoded", crossSite)); got.Path != "/login" {
		t.Fatalf("cross-site POST authorization = %q", got)
	}
	second := location(call("POST", "/authorize", again.Encode(), "application/x-www-form-urlencoded", cookie))
	if second.Host != "portal.example.test" || second.Query().Get("code") == "" {
		t.Fatalf("second authorization = %q", second)
	}
	assertStatus(call("POST", "/authorize?client_id=portal", again.Encode(), "application/x-www-form-urlencoded", cookie), 400)
	tooLarge := call("POST", "/token", "grant_type="+strings.Repeat("x", 64<<10), "application/x-www-form-urlencoded", basic)
	if tooLarge.Code != http.StatusRequestEntityTooLarge || !strings.Contains(tooLarge.Body.String(), `"invalid_request"`) {
		t.Fatalf("large token request = %d %s", tooLarge.Code, tooLarge.Body)
	}
	form.Set("code", second.Query().Get("code"))
	decode(exchange(form), &tokens)
	var jwks jwt.JWKSet
	decode(call("GET", "/jwks", "", "", nil), &jwks)
	idVerifier, err := jwt.NewVerifier(jwt.NewStaticKeySet(jwks.Keys...), jwt.WithAlgorithms(jwt.RS256), jwt.WithIssuer(issuer), jwt.WithAudience(clientID))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := idVerifier.Verify(ctx, tokens.IDToken)
	if err != nil || claims.Extra["nonce"] != "client-nonce" || claims.Extra["acr"] != "urn:authent:acr:single" {
		t.Fatalf("ID token claims: %+v, %v", claims, err)
	}
	next, err := keys.Stage(ctx, "ES256")
	if err != nil {
		t.Fatal(err)
	}
	if err = keys.Activate(ctx, next.ID); err != nil {
		t.Fatal(err)
	}
	var user map[string]any
	decode(call("GET", "/userinfo", "", "", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	}), &user)
	if user["email"] != "person@example.test" || user["sub"] != claims.Subject {
		t.Fatalf("userinfo = %+v", user)
	}
	var refreshed authent.OAuthTokens
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}}
	decode(exchange(refresh), &refreshed)
	assertStatus(exchange(refresh), 400)
	refresh.Set("refresh_token", refreshed.RefreshToken)
	assertStatus(exchange(refresh), 400)
	var status authent.OAuthIntrospection
	decode(call("POST", "/introspect", url.Values{"token": {refreshed.AccessToken}}.Encode(), "application/x-www-form-urlencoded", basic), &status)
	if status.Active {
		t.Fatal("refresh token replay did not revoke the grant")
	}
	// Step-up gives the session a new token; the ID token still signs it out.
	stepped := call("POST", "/step-up", creds, "application/json", cookie)
	assertStatus(stepped, 200)
	if got := stepped.Result().Cookies(); len(got) != 1 {
		t.Fatalf("step-up cookies = %d", len(got))
	} else {
		cookies = got
	}
	logout := url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {logoutURI}, "state": {"logged-out"}}
	// The relying party's form needs an ID token, and goes on as a GET,
	// which carries the Lax cookie.
	assertStatus(call("POST", "/end-session", url.Values{"state": {"x"}}.Encode(), "application/x-www-form-urlencoded", crossSite), 400)
	posted := call("POST", "/end-session", logout.Encode(), "application/x-www-form-urlencoded", crossSite)
	if posted.Code != http.StatusSeeOther || posted.Header().Get("Location") != "end-session?"+logout.Encode() {
		t.Fatalf("cross-site logout = %d, Location %q", posted.Code, posted.Header().Get("Location"))
	}
	assertStatus(call("GET", "/session", "", "", cookie), 200)
	if got := location(call("GET", "/end-session?"+logout.Encode(), "", "", cookie)); got.String() != logoutURI+"?state=logged-out" {
		t.Fatalf("logout redirect = %q", got)
	}
	assertStatus(call("GET", "/session", "", "", cookie), 401)
	// Without a post-logout URI, the browser gets a page to stay on.
	page := call("GET", "/end-session?id_token_hint="+tokens.IDToken, "", "", nil)
	assertStatus(page, 200)
	if page.Header().Get("Content-Type") != "text/html; charset=utf-8" || page.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(page.Body.String(), "signed out") {
		t.Fatalf("signed-out page = %v %s", page.Header(), page.Body)
	}
	for _, path := range []string{"/jwks", "/.well-known/openid-configuration"} {
		if got := call("GET", path, "", "", nil).Header().Get("Cache-Control"); got != "public, max-age=300" {
			t.Errorf("%s Cache-Control = %q", path, got)
		}
	}
}
