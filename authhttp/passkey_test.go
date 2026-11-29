package authhttp_test

import (
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestPasskeyChallengeRoutes(t *testing.T) {
	a, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Passkey: &authent.PasskeyPolicy{RPID: "example.com", RPName: "Example", Origins: []string{"https://example.com"}}})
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
