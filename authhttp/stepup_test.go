package authhttp_test

import (
	"github.com/tohshi/authent/authhttp"
	"net/http"
	"testing"
)

func TestStepUpEndpointRotatesCookie(t *testing.T) {
	a := newAuth(t, nil)
	provisionPassword(t, a.Default(), "a@example.com")
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	body := `{"email":"a@example.com","password":"correct horse battery staple"}`
	c.do(http.MethodPost, "/sign-in", body).want(t, http.StatusOK, "")
	if len(c.cookies) != 1 {
		t.Fatalf("cookies = %d", len(c.cookies))
	}
	old := c.cookies[0].Value
	c.do(http.MethodPost, "/step-up", body).want(t, http.StatusOK, "")
	if len(c.cookies) != 1 || c.cookies[0].Value == old {
		t.Fatal("session cookie was not rotated")
	}
	c.do(http.MethodGet, "/session", "").want(t, http.StatusOK, "")
}
