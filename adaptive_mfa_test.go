package authent

import (
	"context"
	"errors"
	"testing"

	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/store"
)

type browserLookupStore struct {
	store.Store
	store.PendingStore
	failReads bool
}

func (s *browserLookupStore) LoadSession(ctx context.Context, tenant, key string) (store.Session, error) {
	if s.failReads {
		return store.Session{}, errors.New("test browser lookup failure")
	}
	return s.Store.LoadSession(ctx, tenant, key)
}

func TestAdaptiveMFAPasswordSignIn(t *testing.T) {
	lookup := &browserLookupStore{}
	f := newFixture(t, func(c *Config) {
		lookup.Store = c.Store.Ephemeral()
		lookup.PendingStore = lookup.Store.(store.PendingStore)
		c.Ephemeral = lookup
		c.RememberDeviceKey = make([]byte, 32)
		c.TOTP = &TOTPPolicy{}
	})
	tenant := f.createTenant(t, "adaptive", TenantSettings{RememberDevice: true, AdaptiveMFA: AdaptiveMFAReportOnly})
	in := Password{Email: "alice@example.com", Password: pw}
	id, err := tenant.Users().CreatePassword(ctx, SignUp(in))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(opts PasswordSignInOptions, step Step, want AdaptiveMFAAssessment) *Result {
		t.Helper()
		_ = f.obs.take()
		res, err := tenant.SignInPassword(ctx, in, opts)
		if err != nil || res.Next != step || (res.Session != nil) != (step == StepDone) {
			t.Fatalf("sign-in = %+v, %v, want %s", res, err, step)
		}
		events := f.obs.take()
		if len(events) != 1 || events[0].Op != OpSignIn || events[0].AdaptiveMFA != want {
			t.Fatalf("sign-in observations = %+v, want assessment %+v", events, want)
		}
		return res
	}
	unknown := AdaptiveMFAAssessment{Mode: AdaptiveMFAReportOnly, Reason: "unrecognized_browser", RequireMFA: true}
	initial := signIn(PasswordSignInOptions{}, StepDone, unknown)
	_, _, err = tenant.RecognizeBrowser(ctx, initial.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	codes := enrollRecovery(t, tenant, initial.Session.Token, f.clock.now())
	first := signIn(PasswordSignInOptions{}, StepSecondFactor, unknown)
	completed, err := tenant.Continue(ctx, first.Pending, RecoveryCode(codes[0]))
	if err != nil {
		t.Fatal(err)
	}
	recognition, expiry, err := tenant.RecognizeBrowser(ctx, completed.Session.Token)
	if err != nil || recognition == "" || !expiry.Equal(f.clock.now().Add(rememberedDeviceTTL)) {
		t.Fatalf("browser recognition expiry = %v, err = %v", expiry, err)
	}
	remembered, _, err := tenant.RememberDevice(ctx, completed.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	deviceOnly := PasswordSignInOptions{RememberedDeviceToken: remembered}
	signIn(deviceOnly, StepDone, unknown)
	lookup.failReads = true
	unavailable := AdaptiveMFAAssessment{Mode: AdaptiveMFAReportOnly, Reason: "recognition_unavailable", RequireMFA: true}
	signIn(PasswordSignInOptions{BrowserRecognitionToken: recognition}, StepSecondFactor, unavailable)
	lookup.failReads = false

	setMode := func(enforceTenantMFA bool) {
		t.Helper()
		settings := tenant.Settings()
		settings.AdaptiveMFA = AdaptiveMFAEnforce
		settings.Policy = &TenantPolicy{RequireMFA: new(enforceTenantMFA)}
		if _, err := tenant.UpdateSettings(ctx, settings); err != nil {
			t.Fatal(err)
		}
		tenant, err = f.a.Tenant(ctx, tenant.ID())
		if err != nil {
			t.Fatal(err)
		}
	}
	setMode(false)
	unknown.Mode = AdaptiveMFAEnforce
	known := AdaptiveMFAAssessment{Mode: AdaptiveMFAEnforce, Reason: "recognized_browser"}
	signIn(deviceOnly, StepSecondFactor, unknown)
	proofs := PasswordSignInOptions{RememberedDeviceToken: remembered, BrowserRecognitionToken: recognition}
	signIn(proofs, StepDone, known)
	lookup.failReads = true
	unavailable.Mode = AdaptiveMFAEnforce
	signIn(proofs, StepSecondFactor, unavailable)
	lookup.failReads = false
	signIn(PasswordSignInOptions{RememberedDeviceToken: recognition, BrowserRecognitionToken: remembered}, StepSecondFactor, unknown)
	signIn(PasswordSignInOptions{BrowserRecognitionToken: recognition}, StepSecondFactor, known)

	other := f.createTenant(t, "other", TenantSettings{AdaptiveMFA: AdaptiveMFAEnforce})
	if ok, err := tenant.browserTokenValid(ctx, "other-user", recognition, browserRecognitionPurpose); err != nil || ok {
		t.Fatalf("recognition for another user = %v, %v", ok, err)
	}
	if ok, err := other.browserTokenValid(ctx, id, recognition, browserRecognitionPurpose); err != nil || ok {
		t.Fatalf("recognition in another tenant = %v, %v", ok, err)
	}

	setMode(true)
	signIn(proofs, StepSecondFactor, known)
	if err := tenant.Users().RevokeSessions(ctx, id); err != nil {
		t.Fatal(err)
	}
	signIn(proofs, StepSecondFactor, unknown)
	_ = f.obs.take()
	_, err = tenant.SignInPassword(ctx, Password{Email: in.Email, Password: "wrong"}, proofs)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if events := f.obs.take(); len(events) != 1 || events[0].AdaptiveMFA.Mode != "" {
		t.Fatalf("observations for invalid credentials = %+v", events)
	}
}

func TestAdaptiveMFAEnrollment(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.RememberDeviceKey = make([]byte, 32)
		c.TOTP = &TOTPPolicy{}
		c.Mailer = m
		c.Tenant = &TenantSettings{AdaptiveMFA: AdaptiveMFAEnforce}
	})
	in := Password{Email: "alice@example.com", Password: pw}
	if _, err := f.t.Users().Provision(ctx, ProvisionUser{Email: in.Email, Password: pw, EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	res, err := f.t.SignIn(ctx, in)
	if err != nil || res.Next != StepEnrollFactor || res.Session != nil {
		t.Fatalf("first sign-in = %+v, %v", res, err)
	}
	if err := f.t.RequestPasswordReset(ctx, in.Email); err != nil {
		t.Fatal(err)
	}
	reset := lastMail(t, m, MailPasswordReset).Token
	const updatedPassword = "different horse battery stable"
	res, err = f.t.ResetPassword(ctx, reset, updatedPassword)
	if err != nil || res.Next != StepEnrollFactor || res.Session != nil {
		t.Fatalf("password reset = %+v, %v", res, err)
	}
	in.Password = updatedPassword
	proof := lastMail(t, m, MailMFAEnrollment).Token
	enrollment, err := f.t.BeginMFATOTP(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.t.BeginMFATOTP(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	uri, err := totp.ParseURI(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := uri.Key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := f.t.ConfirmTOTP(ctx, enrollment.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.t.SignIn(ctx, in)
	if err != nil || res.Next != StepSecondFactor || res.Session != nil {
		t.Fatalf("sign-in after enrollment = %+v, %v", res, err)
	}
	res, err = f.t.Continue(ctx, res.Pending, RecoveryCode(codes[0]))
	if err != nil || res.Session == nil {
		t.Fatalf("completed sign-in = %+v, %v", res, err)
	}
}
