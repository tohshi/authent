package authhttp_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/totp"
)

func TestAdaptiveMFABrowserCookies(t *testing.T) {
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		Secrets: secrets, TOTP: &authent.TOTPPolicy{}, RememberDeviceKey: make([]byte, 32),
		Tenant: &authent.TenantSettings{Domain: "app.example", AdaptiveMFA: authent.AdaptiveMFAEnforce, RememberDevice: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tenant := a.Default()
	const email = "alice@example.com"
	id, err := tenant.Users().Provision(ctx, authent.ProvisionUser{Email: email, Password: pw, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	missingFactor := &client{t: t, h: authhttp.New(a, authhttp.Options{})}
	missingFactor.do("POST", "/sign-in", signUpBody(email)).want(t, http.StatusForbidden, authent.CodeMFARequired)
	if len(missingFactor.cookies) != 0 {
		t.Fatal("sign-in without a factor issued a cookie")
	}
	proof, _, err := tenant.Users().CreateMFAEnrollmentToken(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := tenant.BeginMFATOTP(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := totp.ParseURI(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := uri.Key.Code(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := tenant.ConfirmTOTP(ctx, enrollment.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	first := missingFactor.do("POST", "/sign-in", signUpBody(email))
	first.want(t, http.StatusOK, "")
	if first.body["next"] != string(authent.StepSecondFactor) || len(missingFactor.cookies) != 0 {
		t.Fatalf("first sign-in = %v, cookies = %d", first.body, len(missingFactor.cookies))
	}
	res := missingFactor.do("POST", "/continue", fmt.Sprintf(`{"pending":%q,"recovery_code":%q,"remember_device":true}`, first.body["pending"], codes[0]))
	res.want(t, http.StatusOK, "")
	var browser, device *http.Cookie
	for _, cookie := range res.Result().Cookies() {
		switch cookie.Name {
		case authhttp.BrowserRecognitionCookieName + ".default":
			browser = cookie
		case authhttp.DeviceCookieName + ".default":
			device = cookie
		}
	}
	if device == nil || browser == nil || !browser.Secure || !browser.HttpOnly || browser.SameSite != http.SameSiteLaxMode ||
		browser.Domain != "" || browser.Path != "/" || browser.MaxAge <= 0 || browser.Value == device.Value {
		t.Fatal("expected distinct, host-scoped browser recognition and remembered-device cookies")
	}
	for _, tc := range []struct {
		name    string
		cookies []*http.Cookie
		step    authent.Step
	}{
		{"both proofs", []*http.Cookie{device, browser}, authent.StepDone},
		{"remembered device only", []*http.Cookie{device}, authent.StepSecondFactor},
		{"browser recognition only", []*http.Cookie{browser}, authent.StepSecondFactor},
		{"duplicate browser cookie", []*http.Cookie{device, browser, browser}, authent.StepSecondFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &client{t: t, h: missingFactor.h, cookies: tc.cookies}
			res := c.do("POST", "/sign-in", signUpBody(email))
			res.want(t, http.StatusOK, "")
			if res.body["next"] != string(tc.step) {
				t.Fatalf("sign-in = %v, want %s", res.body, tc.step)
			}
		})
	}
}
