package authent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/internal/webauthntest"
)

func provisionVerifiedPolicySession(t *testing.T, tenant *Tenant, email string) (string, *IssuedSession) {
	t.Helper()
	id, err := tenant.Users().Provision(ctx, ProvisionUser{Email: email, Password: pw, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	out, err := tenant.SignIn(ctx, Password{Email: email, Password: pw})
	if err != nil || out.Session == nil {
		t.Fatalf("sign-in for %s = %+v, %v", tenant.ID(), out, err)
	}
	return id, out.Session
}

func TestTenantPasswordLengthAndLockoutPolicies(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.SecurityPolicy = SecurityPolicy{
			AllowShortPasswordOnly: true, AllowDisablePasswordLockout: true,
			Defaults: TenantPolicy{PasswordFailures: 3},
		}
	})
	a := f.createTenant(t, "short", TenantSettings{Policy: &TenantPolicy{
		PasswordMinLength: 8, PasswordFailures: 2, PasswordFailureWindow: time.Minute,
	}})
	b := f.createTenant(t, "default-rules", TenantSettings{})
	const email = "alice@example.com"
	creds := Password{Email: email, Password: "shortpwd"}
	if _, err := a.Users().Provision(ctx, ProvisionUser{Email: email, Password: creds.Password, EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Users().Provision(ctx, ProvisionUser{Email: email, Password: creds.Password, EmailVerified: true}); CodeOf(err) != CodePasswordTooShort {
		t.Fatalf("inherited password minimum = %v", err)
	}
	provisionVerifiedPolicySession(t, b, email)

	for range 2 {
		_, err := a.SignIn(ctx, Password{Email: email, Password: "wrong"})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	_, err := a.SignIn(ctx, creds)
	wantReject(t, err, ErrRateLimited, CodeAccountLocked)
	if err := a.RequestAccountUnlock(ctx, email); err != nil || len(m.sent) != 1 {
		t.Fatalf("request unlock = %v, %d mails", err, len(m.sent))
	}
	if exp := m.sent[0].ExpiresAt; !exp.Equal(f.clock.now().Add(time.Minute)) {
		t.Fatalf("unlock expiry = %v", exp)
	}
	if err := a.UnlockAccount(ctx, m.sent[0].Token); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, err = b.SignIn(ctx, Password{Email: email, Password: "wrong"})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	_, err = b.SignIn(ctx, Password{Email: email, Password: pw})
	wantReject(t, err, ErrRateLimited, CodeAccountLocked)

	s := b.Settings()
	s.Policy = &TenantPolicy{PasswordLockout: new(false)}
	b, err = b.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.RequestAccountUnlock(ctx, email); err != nil || len(m.sent) != 1 {
		t.Fatalf("unlock request with lockout disabled = %v, %d mails", err, len(m.sent))
	}
	if _, err := b.SignIn(ctx, Password{Email: email, Password: pw}); err != nil {
		t.Fatalf("sign in with lockout disabled = %v", err)
	}
}

func TestTenantReauthenticationOperationAndAttemptBudget(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Mailer = &testMailer{}
		c.SecurityPolicy = SecurityPolicy{
			AllowReauthenticationFactors: true, MaxReauthenticationWindow: 20 * time.Minute, MaxStepUpAttempts: 7,
		}
	})
	a := f.createTenant(t, "custom", TenantSettings{Policy: &TenantPolicy{
		StepUpAttempts: 7,
		Reauthentication: map[ReauthenticationOperation]ReauthenticationRule{
			ReauthenticatePassword: {Window: 20 * time.Minute, Factors: []string{"password"}},
			ReauthenticateEmail:    {Factors: []string{"totp"}},
		},
	}, Session: SessionPolicy{IdleTimeout: time.Hour}})
	b := f.createTenant(t, "inherited", TenantSettings{})
	const email = "user@example.com"
	_, aSession := provisionVerifiedPolicySession(t, a, email)
	_, bSession := provisionVerifiedPolicySession(t, b, email)
	err := a.RequestEmailChange(ctx, aSession.Token, EmailChange{Email: "new@example.com", Password: pw})
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	f.clock.advance(11 * time.Minute)
	change := PasswordChange{Current: pw, New: "my much better password"}
	if err := a.ChangePassword(ctx, aSession.Token, change); err != nil {
		t.Fatal(err)
	}
	wantReject(t, b.ChangePassword(ctx, bSession.Token, change), ErrForbidden, CodeReauthenticationRequired)
	for range 6 {
		_, err := a.StepUp(ctx, aSession.Token, Password{Password: "wrong"})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	_, err = a.StepUp(ctx, aSession.Token, Password{Password: "wrong"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

type policyBreachChecker func(context.Context, string) (bool, error)

func (f policyBreachChecker) Breached(ctx context.Context, value string) (bool, error) {
	return f(ctx, value)
}

func TestTenantBreachCheckerOptOutAndFallback(t *testing.T) {
	const confirmed = "locally verified but breached"
	outage := errors.New("checker unavailable")
	down := false
	f := newFixture(t, func(c *Config) {
		c.Mailer = &testMailer{}
		c.Password.ResetCompromised = true
		c.Password.Breaches = policyBreachChecker(func(_ context.Context, candidate string) (bool, error) {
			if candidate == confirmed {
				return true, nil
			}
			if down {
				return false, outage
			}
			return false, nil
		})
		c.SecurityPolicy = SecurityPolicy{AllowBreachCheckOptOut: true, AllowBreachBlocklistFallback: true}
	})
	a := f.createTenant(t, "fallback", TenantSettings{Policy: &TenantPolicy{BreachFailure: BreachFallbackBlocklist}})
	b := f.createTenant(t, "reject", TenantSettings{})
	optOut := f.createTenant(t, "opt-out", TenantSettings{Policy: &TenantPolicy{RequireBreachCheck: new(false)}})
	const email = "alice@example.com"
	provisionVerifiedPolicySession(t, a, email)
	provisionVerifiedPolicySession(t, b, email)
	provisionVerifiedPolicySession(t, optOut, email)
	down = true
	if _, err := b.AssessPassword(ctx, pw); !errors.Is(err, outage) {
		t.Fatalf("default screening failure = %v", err)
	}
	for _, tenant := range []*Tenant{a, optOut} {
		if assessment, err := tenant.AssessPassword(ctx, pw); err != nil || !assessment.Accepted {
			t.Fatalf("%s assessment = %+v, %v", tenant.ID(), assessment, err)
		}
		if _, err := tenant.SignIn(ctx, Password{Email: email, Password: pw}); err != nil {
			t.Fatalf("%s sign-in during outage = %v", tenant.ID(), err)
		}
	}
	_, err := b.SignIn(ctx, Password{Email: email, Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if out, err := a.AssessPassword(ctx, "test only blocked password"); err != nil || out.Reason != CodePasswordBlocked {
		t.Fatalf("local blocklist = %+v, %v", out, err)
	}
	if out, err := a.AssessPassword(ctx, confirmed); err != nil || out.Reason != CodePasswordBreached {
		t.Fatalf("confirmed breach = %+v, %v", out, err)
	}
	if out, err := optOut.AssessPassword(ctx, confirmed); err != nil || !out.Accepted {
		t.Fatalf("checker opt-out = %+v, %v", out, err)
	}
}

func TestTenantEmailProofAndRememberedDeviceLimits(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer, c.TOTP = m, &TOTPPolicy{}
		c.RememberDeviceKey = make([]byte, 32)
		c.SecurityPolicy.MaxEmailProofTTL = 10 * time.Minute
	})
	a := f.createTenant(t, "custom", TenantSettings{Passwordless: true, RememberDevice: true, Policy: &TenantPolicy{
		EmailProofTTL: 8 * time.Minute, EmailProofAttempts: 1, EmailAddressAttempts: 2,
		EmailAddressWindow: time.Minute, RememberedDeviceTTL: 90 * time.Second,
	}})
	b := f.createTenant(t, "inherited", TenantSettings{Passwordless: true})
	const email = "alice@example.com"
	one := startEmailProof(t, a, m, email, EmailSignUp, EmailCode)
	_, err := a.SignUpEmail(ctx, EmailProof{Pending: one.Pending, Proof: "wrong"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	_, err = a.SignUpEmail(ctx, one)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	two := startEmailProof(t, a, m, email, EmailSignUp, EmailCode)
	_, err = a.SignUpEmail(ctx, EmailProof{Pending: two.Pending, Proof: "wrong"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	three := startEmailProof(t, a, m, email, EmailSignUp, EmailCode)
	_, err = a.SignUpEmail(ctx, three)
	wantReject(t, err, ErrRateLimited, CodeRateLimited)
	late := startEmailProof(t, a, m, email, EmailSignUp, EmailCode)
	inherited := startEmailProof(t, b, m, email, EmailSignUp, EmailCode)
	f.clock.advance(6 * time.Minute)
	_, err = b.SignUpEmail(ctx, inherited)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	if _, err := a.SignUpEmail(ctx, late); err != nil {
		t.Fatalf("proof after address window reset = %v", err)
	}

	const deviceEmail = "device@example.com"
	_, s := provisionVerifiedPolicySession(t, a, deviceEmail)
	codes := enrollRecovery(t, a, s.Token, f.clock.now())
	creds := Password{Email: deviceEmail, Password: pw}
	pending, err := a.SignIn(ctx, creds)
	if err != nil || pending.Next != StepSecondFactor {
		t.Fatalf("sign-in = %+v, %v", pending, err)
	}
	res, err := a.Continue(ctx, pending.Pending, RecoveryCode(codes[0]))
	if err != nil {
		t.Fatal(err)
	}
	device, expiry, err := a.RememberDevice(ctx, res.Session.Token)
	if err != nil || !expiry.Equal(f.clock.now().Add(90*time.Second)) {
		t.Fatalf("device expiry = %v, %v", expiry, err)
	}
	f.clock.advance(90 * time.Second)
	if res, err := a.SignInPassword(ctx, creds, PasswordSignInOptions{RememberedDeviceToken: device}); err != nil || res.Next != StepSecondFactor {
		t.Fatalf("expired remembered device = %+v, %v", res, err)
	}
}

func TestTenantArgon2idRehashesWithinDeploymentBounds(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.SecurityPolicy.MaxArgon2id = Argon2idPolicy{Concurrency: 2, Memory: 128, Iterations: 3}
	})
	a := f.createTenant(t, "custom", TenantSettings{Policy: &TenantPolicy{Argon2id: Argon2idPolicy{
		Concurrency: 1, Memory: 128, Iterations: 2,
	}}})
	b := f.createTenant(t, "inherited", TenantSettings{})
	const email = "alice@example.com"
	aID, _ := provisionVerifiedPolicySession(t, a, email)
	bID, _ := provisionVerifiedPolicySession(t, b, email)
	phc := func(tn *Tenant, id, params string) {
		t.Helper()
		hash, err := f.store.Password(ctx, tn.ID(), id)
		if err != nil || !strings.Contains(hash, "$"+params+",norm=nfc$") {
			t.Fatalf("%s hash wanted %s, got %q, %v", tn.ID(), params, hash, err)
		}
	}
	phc(a, aID, "m=128,t=2,p=1")
	phc(b, bID, "m=64,t=1,p=1")
	s := a.Settings()
	s.Policy.Argon2id.Iterations = 4
	_, err := a.UpdateSettings(ctx, s)
	wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)
	s.Policy.Argon2id.Iterations = 3
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignIn(ctx, Password{Email: email, Password: pw}); err != nil {
		t.Fatalf("sign-in using previous Argon2id parameters = %v", err)
	}
	phc(a, aID, "m=128,t=3,p=1")
}

func TestPasswordWebAuthnKeepsUserVerificationScoped(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.SecurityPolicy.AllowRelaxedPasswordWebAuthn = true
	})
	a := f.createTenant(t, "relaxed", TenantSettings{Origins: []string{"https://example.com"}, Policy: &TenantPolicy{
		PasswordWebAuthnUserVerification: new(false), PasswordWebAuthnDiscoverable: new(false),
	}})
	b := f.t
	creds := Password{Email: "alice@example.com", Password: pw}
	_, initial := provisionVerifiedPolicySession(t, a, creds.Email)
	_, strictSession := provisionVerifiedPolicySession(t, b, creds.Email)
	authenticator := webauthntest.New(t, "example.com", "https://example.com")
	authenticator.SkipUserVerification = true
	strictReg, err := b.BeginPasskeyRegistration(ctx, strictSession.Token)
	if err != nil || !strictReg.Options.AuthenticatorSelection.RequireResidentKey {
		t.Fatalf("strict registration = %+v, %v", strictReg, err)
	}
	wantReject(t, b.FinishPasskeyRegistration(ctx, strictReg.Pending, authenticator.Create(strictReg.Options), ""), ErrUnauthenticated, CodeInvalidCredentials)
	reg, err := a.BeginPasskeyRegistration(ctx, initial.Token)
	if err != nil || reg.Options.AuthenticatorSelection.RequireResidentKey {
		t.Fatalf("relaxed registration = %+v, %v", reg, err)
	}
	if err := a.FinishPasskeyRegistration(ctx, reg.Pending, authenticator.Create(reg.Options), ""); err != nil {
		t.Fatal(err)
	}
	start := func() (*Result, *PasskeyOptions) {
		t.Helper()
		pending, err := a.SignIn(ctx, creds)
		if err != nil || pending.Next != StepSecondFactor {
			t.Fatalf("password sign-in = %+v, %v", pending, err)
		}
		opts, err := a.PasskeyOptions(ctx, PasskeyOptionsRequest{Pending: pending.Pending})
		if err != nil || opts.Options.UserVerification != webauthn.UserVerificationDiscouraged {
			t.Fatalf("password second-factor options = %+v, %v", opts, err)
		}
		return pending, opts
	}
	pending, opts := start()
	weak, err := a.Continue(ctx, pending.Pending, PasskeyAssertion{Pending: opts.Pending, Response: authenticator.Get(opts.Options)})
	if err != nil {
		t.Fatal(err)
	}
	standalone, err := a.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil || standalone.Options.UserVerification != webauthn.UserVerificationRequired {
		t.Fatalf("standalone options = %+v, %v", standalone, err)
	}
	_, err = a.SignIn(ctx, PasskeyAssertion{Pending: standalone.Pending, Response: authenticator.Get(standalone.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	_, err = a.BeginPasskeyRegistration(ctx, weak.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	pending, opts = start()
	s := a.Settings()
	s.Policy.PasswordWebAuthnUserVerification = new(true)
	s.Policy.RequireMFA = new(true)
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Continue(ctx, pending.Pending, PasskeyAssertion{Pending: opts.Pending, Response: authenticator.Get(opts.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	_, err = a.Session(ctx, weak.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

func TestTenantBreachCheckerDeploymentDefaultsRequirePermissionToOptOut(t *testing.T) {
	for _, allow := range []bool{false, true} {
		f := newFixture(t, func(c *Config) {
			c.Mailer = &testMailer{}
			c.PasswordBreachChecker = breaches{}
			c.SecurityPolicy = SecurityPolicy{
				AllowBreachCheckOptOut: allow,
				Defaults:               TenantPolicy{RequireBreachCheck: new(true), ResetCompromised: new(true)},
			}
		})
		for id, policy := range map[string]*TenantPolicy{
			"disable-checker": {RequireBreachCheck: new(false)},
			"disable-reset":   {ResetCompromised: new(false)},
		} {
			tenant, err := f.a.CreateTenant(ctx, id, TenantSettings{Policy: policy})
			if !allow {
				wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)
			} else if err != nil || tenant.policy.resetCompromised {
				t.Fatalf("%s should disable compromise reset: %v", id, err)
			}
		}
	}
}
