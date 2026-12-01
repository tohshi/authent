package authhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/totp"
)

type challengeVerifier struct {
	calls []authhttp.Challenge
}

func (v *challengeVerifier) Verify(_ context.Context, ch authhttp.Challenge) (bool, error) {
	v.calls = append(v.calls, ch)
	if ch.Token == "provider-down" {
		return false, errors.New("challenge provider unavailable")
	}
	return ch.Token == "passed", nil
}

func TestChallengeBeforePublicAuthentication(t *testing.T) {
	m := &capturingMailer{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Mailer: m, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Passkey: &authent.PasskeyPolicy{},
		Tenant: &authent.TenantSettings{Domain: "app.example", Origins: []string{"https://app.example"}, Passwordless: true, RequireChallenge: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := &challengeVerifier{}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{
		ChallengeVerifier: v,
		ClientIP:          func(*http.Request) string { return "192.0.2.1" },
	})}
	c.do("POST", "/sign-up", signUpBody("alice@example.com")).want(t, http.StatusForbidden, authent.CodeChallengeRequired)
	c.do("POST", "/sign-in", `{"email":"alice@example.com","password":"wrong","challenge":"denied"}`).
		want(t, http.StatusForbidden, authent.CodeInvalidChallenge)
	c.do("POST", "/passkey/options", `{"challenge":"provider-down"}`).want(t, http.StatusInternalServerError, authhttp.CodeInternal)
	c.do("GET", "/social/example/start", "").want(t, http.StatusForbidden, authent.CodeChallengeRequired)
	if len(m.mails) != 0 || len(v.calls) != 2 {
		t.Fatalf("mail count = %d, verifier calls = %d", len(m.mails), len(v.calls))
	}
	res := c.do("POST", "/email/start", `{"email":"alice@example.com","delivery":"code","purpose":"sign_up","challenge":"passed"}`)
	res.want(t, http.StatusOK, "")
	if len(v.calls) != 3 || v.calls[2].Action != "sign_up" || v.calls[2].Tenant != authent.DefaultTenantID || v.calls[2].ClientIP != "192.0.2.1" {
		t.Fatalf("verifier calls = %+v", v.calls)
	}
	pending := res.body["pending"].(string)
	proof := fmt.Sprintf(`{"pending":%q,"proof":%q}`, pending, m.mails[0].Token)
	c.do("POST", "/email/sign-up", proof).want(t, http.StatusOK, "")
	c.do("POST", "/email/sign-up", proof).want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)

	unconfigured := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	unconfigured.do("POST", "/sign-up", signUpBody("bob@example.com")).want(t, http.StatusInternalServerError, authhttp.CodeInternal)
}

func TestAccountUnlockRequiresPOST(t *testing.T) {
	m := &capturingMailer{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Mailer: m, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Tenant: &authent.TenantSettings{Domain: "app.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	const email = "alice@example.com"
	c.do("POST", "/sign-up", signUpBody(email)).want(t, http.StatusOK, "")
	c.do("POST", "/email-verification/complete", fmt.Sprintf(`{"token":%q}`, m.mails[0].Token)).want(t, http.StatusNoContent, "")
	for range 10 {
		c.do("POST", "/sign-in", `{"email":"alice@example.com","password":"wrong"}`).want(t, http.StatusUnauthorized, authent.CodeInvalidCredentials)
	}
	c.do("POST", "/account-unlock/request", `{"email":"alice@example.com"}`).want(t, http.StatusNoContent, "")
	if len(m.mails) != 2 || m.mails[1].Kind != authent.MailAccountUnlock {
		t.Fatalf("mail count = %d", len(m.mails))
	}
	token := m.mails[1].Token
	c.do("GET", "/account-unlock/complete?token="+token, "").want(t, http.StatusMethodNotAllowed, "")
	c.do("POST", "/sign-in", signUpBody(email)).want(t, http.StatusTooManyRequests, authent.CodeAccountLocked)
	c.do("POST", "/account-unlock/complete", fmt.Sprintf(`{"token":%q}`, token), func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}).want(t, http.StatusForbidden, authent.CodeForbidden)
	c.do("POST", "/account-unlock/complete", fmt.Sprintf(`{"token":%q}`, token)).want(t, http.StatusNoContent, "")
	c.do("POST", "/sign-in", signUpBody(email)).want(t, http.StatusOK, "")
}

func TestRememberDeviceCookie(t *testing.T) {
	secret, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Secrets: secret,
		TOTP: &authent.TOTPPolicy{}, RememberDeviceKey: make([]byte, 32),
		Tenant: &authent.TenantSettings{Domain: "app.example", RememberDevice: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tenant := a.Default()
	id, err := tenant.Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	c := &client{t: t, h: h}
	c.do("POST", "/sign-in", signUpBody("alice@example.com")).want(t, http.StatusOK, "")
	enroll, err := tenant.BeginTOTP(ctx, c.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := totp.ParseURI(enroll.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := uri.Key.Code(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := tenant.ConfirmTOTP(ctx, enroll.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() response {
		t.Helper()
		res := c.do("POST", "/sign-in", signUpBody("alice@example.com"))
		res.want(t, http.StatusOK, "")
		return res
	}
	first := signIn()
	res := c.do("POST", "/continue", fmt.Sprintf(`{"pending":%q,"recovery_code":%q,"remember_device":true}`, first.body["pending"], codes[0]))
	res.want(t, http.StatusOK, "")

	found := false
	for _, cookie := range res.Result().Cookies() {
		if cookie.Name != authhttp.DeviceCookieName+".default" {
			continue
		}
		found = true
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/" || cookie.MaxAge <= 0 {
			t.Fatalf("incorrect remembered-device cookie attributes: %+v", cookie)
		}
	}
	if !found {
		t.Fatal("no remembered-device cookie")
	}
	c.do("POST", "/sign-out", "").want(t, http.StatusNoContent, "")
	if res = signIn(); res.body["next"] != "done" {
		t.Fatalf("remembered sign-in = %v", res.body)
	}
	if err := tenant.Users().RevokeSessions(ctx, id); err != nil {
		t.Fatal(err)
	}
	if res = signIn(); res.body["next"] != "second_factor" {
		t.Fatalf("sign-in after revocation = %v", res.body)
	}
}

func TestMagicLinkRequiresInitiatingBrowser(t *testing.T) {
	m := &capturingMailer{}
	a, err := authent.New(authent.Config{Store: authent.NewMemoryStore(), Mailer: m,
		Tenant: &authent.TenantSettings{Domain: "app.example", Passwordless: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := authhttp.New(a, authhttp.Options{})
	first, other := &client{t: t, h: h}, &client{t: t, h: h}
	res := first.do("POST", "/email/start", `{"email":"alice@example.com","delivery":"link","purpose":"sign_up"}`)
	res.want(t, http.StatusOK, "")
	binding := first.cookies[0]
	if binding.Name != authhttp.EmailFlowCookieName+".default" || !binding.Secure || !binding.HttpOnly {
		t.Fatalf("magic-link binding cookie = %+v", binding)
	}
	proof := m.mails[0].Token
	other.do("POST", "/email/sign-up", fmt.Sprintf(`{"pending":%q,"proof":%q}`, res.body["pending"], proof)).
		want(t, http.StatusUnauthorized, authent.CodeInvalidFlowToken)
	first.do("POST", "/email/sign-up", fmt.Sprintf(`{"proof":%q}`, proof)).want(t, http.StatusOK, "")
	for _, c := range first.cookies {
		if c.Name == binding.Name {
			t.Fatal("binding cookie survived a completed flow")
		}
	}
}
