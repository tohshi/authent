package authhttp_test

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestCustomSignInChallengeHTTP(t *testing.T) {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant:   &authent.TenantSettings{Domain: "app.example"},
		SignInChallenge: &authent.SignInChallengePolicy{
			Name: "staff_check",
			Begin: func(context.Context, authent.SignInChallengeAttempt) (*authent.SignInChallengeData, error) {
				return &authent.SignInChallengeData{Payload: jsontext.Value(`{"prompt":"Confirm staff status"}`), State: []byte("server-only")}, nil
			},
			Verify: func(_ context.Context, _ authent.SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
				return string(state) == "server-only" && string(response) == `{"assertion":"verified"}`, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionPassword(t, a.Default(), "alice@example.com")
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	begin := func() string {
		res := c.do("POST", "/sign-in", signUpBody("alice@example.com"))
		res.want(t, http.StatusOK, "")
		challenge, ok := res.body["challenge"].(map[string]any)
		if !ok || challenge["name"] != "staff_check" || challenge["expires_at"] == nil ||
			challenge["payload"].(map[string]any)["prompt"] != "Confirm staff status" || len(challenge) != 3 {
			t.Fatalf("challenge = %v", res.body)
		}
		pending, ok := res.body["pending"].(string)
		if !ok || pending == "" || res.body["next"] != "sign_in_challenge" || res.body["session"] != nil ||
			len(res.Result().Cookies()) != 0 || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("initial response = %v, cookies = %v", res.body, res.Result().Cookies())
		}
		return pending
	}
	pending := begin()
	for _, fields := range []string{
		`"challenge_response":null`,
		`"challenge_response":{"assertion":"verified"},"totp":"123456"`,
		`"challenge_response":{"assertion":"verified"},"recovery_code":"code"`,
		`"challenge_response":{"assertion":"verified"},"passkey_pending":"other"`,
		`"challenge_response":{"assertion":"verified","assertion":"duplicate"}`,
	} {
		res := c.do("POST", "/continue", fmt.Sprintf(`{"pending":%q,%s}`, pending, fields))
		res.want(t, http.StatusBadRequest, authent.CodeInvalidRequest)
	}

	rejected := c.do("POST", "/continue", fmt.Sprintf(`{"pending":%q,"challenge_response":{"assertion":"denied"}}`, pending))
	rejected.want(t, http.StatusUnauthorized, authent.CodeInvalidSignInChallenge)
	if len(rejected.Result().Cookies()) != 0 {
		t.Fatalf("rejected response set cookies: %v", rejected.Result().Cookies())
	}
	c.do("POST", "/continue", fmt.Sprintf(`{"pending":%q,"challenge_response":{"assertion":"verified"}}`, pending)).
		want(t, http.StatusUnauthorized, authent.CodeInvalidPending)

	pending = begin()
	body := fmt.Sprintf(`{"pending":%q,"challenge_response":{"assertion":"verified"}}`, pending)
	res := c.do("POST", "/continue", body)
	res.want(t, http.StatusOK, "")
	if res.body["next"] != "done" || res.body["session"] == nil || res.body["challenge"] != nil || len(res.Result().Cookies()) != 1 {
		t.Fatalf("continuation = %v, cookies = %v", res.body, res.Result().Cookies())
	}
	s := c.do("GET", "/session", "")
	s.want(t, http.StatusOK, "")
	if fmt.Sprint(s.body["amr"]) != "[pwd]" || s.body["acr"] != "urn:authent:acr:single" {
		t.Fatalf("session = %v", s.body)
	}
	c.do("POST", "/continue", body).want(t, http.StatusUnauthorized, authent.CodeInvalidPending)
}
