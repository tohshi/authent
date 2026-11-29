package authhttp_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

type capturingMailer struct{ mails []authent.Mail }

func (m *capturingMailer) Send(_ context.Context, mail authent.Mail) error {
	m.mails = append(m.mails, mail)
	return nil
}
func TestEmailRecoveryRoutes(t *testing.T) {
	m := &capturingMailer{}
	a, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{}, Mailer: m, Tenant: &authent.TenantSettings{Domain: "app.example"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	body := `{"email":"alice@example.com","password":"correct horse battery staple"}`
	r := c.do(http.MethodPost, "/sign-up", body)
	r.want(t, http.StatusOK, "")
	if r.body["next"] != "verify_email" || len(m.mails) != 1 {
		t.Fatalf("signup = %v, mails = %d", r.body, len(m.mails))
	}
	c.do(http.MethodPost, "/email-verification/complete", `{"token":"`+m.mails[0].Token+`"}`).want(t, http.StatusNoContent, "")
	c.do(http.MethodPost, "/password-reset/request", `{"email":"alice@example.com"}`).want(t, http.StatusNoContent, "")
	if len(m.mails) != 2 {
		t.Fatalf("mails = %d", len(m.mails))
	}
	r = c.do(http.MethodPost, "/password-reset/complete", `{"token":"`+m.mails[1].Token+`","password":"another correct horse battery staple"}`)
	r.want(t, http.StatusOK, "")
	if r.body["next"] != "done" {
		t.Fatalf("reset = %v", r.body)
	}
}
