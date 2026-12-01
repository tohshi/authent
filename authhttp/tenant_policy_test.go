package authhttp_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
)

func TestTenantAuthenticationPoliciesByHost(t *testing.T) {
	ctx := context.Background()
	m := &capturingMailer{}
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, TOTP: &authent.TOTPPolicy{}, Secrets: secrets,
		Mailer: m, Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := a.CreateTenant(ctx, "closed", authent.TenantSettings{
		Domain: "closed.example", Policy: &authent.TenantPolicy{PasswordSignUp: new(false), RequireMFA: new(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	const email = "alice@example.com"
	const password = "correct horse battery staple"
	h := authhttp.New(a, authhttp.Options{})
	other := &client{t: t, h: h}
	c := &client{t: t, h: h}
	host := func(r *http.Request) { r.Host = "closed.example" }
	in := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	c.do("POST", "/sign-up", in, host).want(t, http.StatusBadRequest, authent.CodeMethodDisabled)
	other.do("POST", "/sign-up", in).want(t, http.StatusOK, "")
	other.do("POST", "/email-verification/complete", fmt.Sprintf(`{"token":%q}`, m.mails[0].Token)).want(t, http.StatusNoContent, "")
	other.do("POST", "/sign-in", in).want(t, http.StatusOK, "")
	if len(other.cookies) == 0 {
		t.Fatal("inheriting tenant did not issue a session")
	}
	if _, err := closed.Users().Provision(ctx, authent.ProvisionUser{Email: email, EmailVerified: true, Password: password}); err != nil {
		t.Fatal(err)
	}
	res := c.do("POST", "/sign-in", in, host)
	res.want(t, http.StatusOK, "")
	if res.body["next"] != string(authent.StepEnrollFactor) || len(c.cookies) != 0 || m.mails[len(m.mails)-1].Kind != authent.MailMFAEnrollment {
		t.Fatalf("first step = %+v, cookies = %d, mails = %d", res.body, len(c.cookies), len(m.mails))
	}
	proof := fmt.Sprintf(`{"factor":"totp","token":%q}`, m.mails[len(m.mails)-1].Token)
	other.do("POST", "/mfa/enrollment/begin", proof).want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)
	res = c.do("POST", "/mfa/enrollment/begin", proof, host)
	res.want(t, http.StatusOK, "")
	if res.body["pending"] == nil || res.body["uri"] == nil || len(c.cookies) != 0 {
		t.Fatalf("enrollment start = %+v, cookies = %d", res.body, len(c.cookies))
	}
	c.do("POST", "/mfa/enrollment/begin", proof, host).want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)
}
