package authhttp_test

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/internal/webauthntest"
)

func TestPasskeyChallengeRoutes(t *testing.T) {
	a, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Passkey: &authent.PasskeyPolicy{}, Tenant: &authent.TenantSettings{Domain: "app.example", Origins: []string{"https://example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	r := c.do(http.MethodPost, "/passkey/options", `{}`)
	r.want(t, http.StatusOK, "")
	pending, ok := r.body["pending"].(string)
	if !ok || pending == "" {
		t.Fatalf("options = %v", r.body)
	}
	c.do(http.MethodPost, "/passkey/sign-in", `{"pending":"`+pending+`","response":{}}`).want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	c.do(http.MethodPost, "/passkey/sign-in", `{"pending":"`+pending+`","response":{}}`).want(t, http.StatusUnauthorized, authent.CodeInvalidPending)
}

func TestPasskeyRegistrationEndsSession(t *testing.T) {
	a, err := authent.New(authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Passkey:  &authent.PasskeyPolicy{},
		Tenant:   &authent.TenantSettings{Domain: "app.example", Origins: []string{"https://example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	provisionPassword(t, a.Default(), "a@example.com")
	c.do(http.MethodPost, "/sign-in", signUpBody("a@example.com")).want(t, http.StatusOK, "")
	r := c.do(http.MethodPost, "/passkey/register/begin", "")
	r.want(t, http.StatusOK, "")
	raw, err := json.Marshal(r.body["options"])
	if err != nil {
		t.Fatal(err)
	}
	var opts webauthn.CreationOptions
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatal(err)
	}
	resp := webauthntest.New(t, "example.com", "https://example.com").Create(opts)
	body, err := json.Marshal(map[string]any{"pending": r.body["pending"], "response": jsontext.Value(resp)})
	if err != nil {
		t.Fatal(err)
	}
	c.do(http.MethodPost, "/passkey/register/finish", string(body)).want(t, http.StatusNoContent, "")
	if len(c.cookies) != 0 {
		t.Fatal("session cookie kept after enrollment revoked the session")
	}
}
