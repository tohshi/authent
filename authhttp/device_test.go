package authhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestDeviceAuthorizationGrant(t *testing.T) {
	const issuer = "https://auth.example.test"
	ctx := t.Context()
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Secrets: secrets, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant: &authent.TenantSettings{
			Domain: "auth.example.test", Issuer: issuer, LoginURL: "/login", ConsentURL: "/consent", DeviceURL: "/device",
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
		err = tenant.Clients().Set(ctx, authent.OAuthClient{ID: "cli", Public: true, GrantTypes: []string{authent.GrantDeviceCode}})
	}
	if err == nil {
		_, err = tenant.Users().CreatePassword(ctx, authent.SignUp{Email: "person@example.test", Password: "a long unique test password"})
	}
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	call := func(method, path, body, contentType string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, issuer+path, strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	decode := func(w *httptest.ResponseRecorder, status int, out any) {
		t.Helper()
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatalf("status = %d, want %d, body = %s", w.Code, status, w.Body)
		}
	}
	const form = "application/x-www-form-urlencoded"
	var device authent.DeviceAuthorization
	decode(call("POST", "/device_authorization", "client_id=cli&scope=openid", form, nil), 200, &device)
	poll := "grant_type=" + url.QueryEscape(authent.GrantDeviceCode) + "&client_id=cli&device_code=" + device.DeviceCode
	var pending map[string]string
	decode(call("POST", "/token", poll, form, nil), 400, &pending)
	if pending["error"] != "authorization_pending" {
		t.Fatalf("poll = %v", pending)
	}

	signIn := call("POST", "/sign-in", `{"email":"person@example.test","password":"a long unique test password"}`, "application/json", nil)
	resp := signIn.Result()
	defer resp.Body.Close()
	cookies := resp.Cookies()
	var next struct {
		URL string `json:"url"`
	}
	var bad map[string]string
	decode(call("POST", "/device/verify", `{"user_code":"BBBB-BBBB"}`, "application/json", cookies), 400, &bad)
	if bad["error"] != "invalid_user_code" {
		t.Fatalf("unknown user code = %v", bad)
	}
	decode(call("POST", "/device/verify", `{"user_code":"`+device.UserCode+`"}`, "application/json", cookies), 200, &next)
	consent, err := url.Parse(next.URL)
	if err != nil || consent.Path != "/consent" {
		t.Fatalf("verify = %q", next.URL)
	}
	var request authent.ConsentRequest
	decode(call("GET", "/authorize/consent?"+consent.RawQuery, "", "", cookies), 200, &request)
	if !request.Device {
		t.Fatalf("consent request = %+v", request)
	}
	body := `{"approve":true,"interaction":"` + consent.Query().Get("interaction") + `"}`
	decode(call("POST", "/authorize/consent", body, "application/json", cookies), 200, &next)
	if next.URL != issuer+"/device?status=approved" {
		t.Fatalf("approval = %q", next.URL)
	}
	var tokens authent.OAuthTokens
	decode(call("POST", "/token", poll, form, nil), 200, &tokens)
	if tokens.AccessToken == "" {
		t.Fatalf("tokens = %+v", tokens)
	}

	r := httptest.NewRequest(http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var meta map[string]any
	decode(w, 200, &meta)
	if meta["device_authorization_endpoint"] != issuer+"/device_authorization" {
		t.Errorf("metadata = %v", meta)
	}
}
