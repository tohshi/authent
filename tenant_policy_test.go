package authent

import (
	"crypto/x509"
	"encoding/base32"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthntest"
	"github.com/tohshi/authent/rebac"
)

func TestTenantPasswordRulesAndIssuedSignUp(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Password.Blocklist = []string{"globally blocked pwd"}
		c.PasswordBreachChecker = breaches{"known breached pwd": true}
	})
	a := f.createTenant(t, "team", TenantSettings{Policy: &TenantPolicy{EmailVerificationTTL: 2 * time.Minute}})
	open := f.createTenant(t, "open", TenantSettings{})
	const email = "alice@example.com"
	long := strings.Repeat("passphrase ", 20)
	_, err := a.SignUp(ctx, SignUp{Email: email, Password: long})
	if err != nil {
		t.Fatal(err)
	}
	oldLink := lastMail(t, m, MailVerifyEmail)
	wantExpiry := f.clock.now().Add(2 * time.Minute)
	if !oldLink.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("verification expiry = %v, want %v", oldLink.ExpiresAt, wantExpiry)
	}
	s := a.Settings()
	s.Policy = &TenantPolicy{
		PasswordSignUp: new(false), PasswordMinLength: 15, PasswordMaxLength: 64,
		PasswordBlocklist: []string{"tenant blocked pwd"}, RequireBreachCheck: new(true),
		EmailVerificationTTL: time.Second, PasswordResetTTL: time.Minute, EmailChangeTTL: 2 * time.Minute,
	}
	if _, err := a.UpdateSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Policy.PasswordBlocklist[0] = "different"
	a, err = f.a.Tenant(ctx, a.ID())
	if err != nil {
		t.Fatal(err)
	}
	s = a.Settings()
	if s.Policy.PasswordSignUp == nil || *s.Policy.PasswordSignUp || s.Policy.PasswordBlocklist[0] != "tenant blocked pwd" {
		t.Fatalf("stored overrides = %+v", s.Policy)
	}
	*s.Policy.PasswordSignUp = true
	s.Policy.PasswordBlocklist[0] = "different"
	_, err = a.SignUp(ctx, SignUp{Email: "bob@example.com", Password: "uncommon replacement"})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	for pw, code := range map[string]Code{
		long: CodePasswordTooLong, "short": CodePasswordTooShort,
		"tenant blocked pwd": CodePasswordBlocked, "globally blocked pwd": CodePasswordBlocked,
		"known breached pwd": CodePasswordBreached,
	} {
		_, err := a.Users().CreatePassword(ctx, SignUp{Email: "bob@example.com", Password: pw})
		wantReject(t, err, ErrInvalidInput, code)
	}
	f.clock.advance(time.Minute)
	if err := a.VerifyEmail(ctx, oldLink.Token); err != nil {
		t.Fatalf("verify sign-up issued before tightening: %v", err)
	}
	res, err := a.SignIn(ctx, Password{Email: email, Password: long})
	if err != nil || res.Session == nil {
		t.Fatalf("old password sign-in = %+v, %v", res, err)
	}
	res, err = a.StepUp(ctx, res.Session.Token, Password{Email: email, Password: long})
	if err != nil || res.Session == nil {
		t.Fatalf("old password step-up = %+v, %v", res, err)
	}
	if err := a.RequestEmailChange(ctx, res.Session.Token, EmailChange{Email: "updated@example.com", Password: long}); err != nil {
		t.Fatal(err)
	}
	if mail := lastMail(t, m, MailConfirmEmailChange); !mail.ExpiresAt.Equal(f.clock.now().Add(2 * time.Minute)) {
		t.Fatalf("email change expiry = %v", mail.ExpiresAt)
	}
	if err := a.ChangePassword(ctx, res.Session.Token, PasswordChange{Current: long, New: "valid replacement"}); err != nil {
		t.Fatalf("change from old password: %v", err)
	}
	if err := a.RequestPasswordReset(ctx, email); err != nil {
		t.Fatal(err)
	}
	reset := lastMail(t, m, MailPasswordReset)
	if !reset.ExpiresAt.Equal(f.clock.now().Add(time.Minute)) {
		t.Fatalf("reset expiry = %v", reset.ExpiresAt)
	}
	_, err = a.ResetPassword(ctx, reset.Token, "known breached pwd")
	wantReject(t, err, ErrInvalidInput, CodePasswordBreached)
	_, err = a.ResetPassword(ctx, reset.Token, "another replacement")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open.SignUp(ctx, SignUp{Email: email, Password: "known breached pwd"}); err != nil {
		t.Fatalf("inheriting tenant sign-up: %v", err)
	}
}

func TestTenantPolicyValidation(t *testing.T) {
	for name, policy := range map[string]*TenantPolicy{
		"passwords":        {PasswordEnabled: new(true)},
		"breach checker":   {RequireBreachCheck: new(true)},
		"passkey profile":  {PasskeyAttestation: "missing"},
		"TOTP":             {TOTPEnabled: new(true)},
		"MFA":              {RequireMFA: new(true)},
		"verification":     {RequireVerifiedEmail: new(true)},
		"public sign-up":   {PasswordSignUp: new(true)},
		"organizations":    {OrganizationsEnabled: new(true)},
		"OAuth lifetime":   {AccessTokenTTL: time.Hour + time.Second},
		"reauthentication": {ReauthenticationWindow: -time.Second},
		"step-up attempts": {StepUpAttempts: MaxStepUpFailures + 1},
	} {
		t.Run(name, func(t *testing.T) {
			settings := TenantSettings{Policy: policy}
			store := NewMemoryStore()
			if _, err := New(Config{Store: store, Tenant: &settings}); err == nil {
				t.Fatal("accepted invalid default tenant policy")
			}
			a, err := New(Config{Store: store})
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.CreateTenant(ctx, "invalid", settings)
			wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)
			tenant, err := a.CreateTenant(ctx, "valid", TenantSettings{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = tenant.UpdateSettings(ctx, settings)
			wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)
			row, err := a.encodeSettings(tenant.ID(), settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.UpdateTenant(ctx, row); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Tenant(ctx, tenant.ID()); err == nil {
				t.Fatal("accepted invalid stored tenant policy")
			}
		})
	}
}

func TestTenantVerifiedEmailAndClosedSocialEnrollment(t *testing.T) {
	m := &testMailer{}
	f := newSocialFixture(t, true, func(c *Config) { c.Mailer = m })
	s := f.t.Settings()
	s.Policy = &TenantPolicy{SocialSignUp: new(false), RequireVerifiedEmail: new(false)}
	a := f.createTenant(t, "closed", s)
	const email = "alice@example.com"
	_, err := f.social(t, a, "idp", account("new", "new@example.com", true), SocialStart{})
	wantReject(t, err, ErrForbidden, CodeForbidden)
	uid, err := a.Users().Provision(ctx, ProvisionUser{Email: email, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, verified := range []bool{true, false} {
		res, err := f.social(t, a, "idp", account("alice", email, verified), SocialStart{})
		if err != nil || res.Session == nil {
			t.Fatalf("linked account = %+v, %v", res, err)
		}
		session, err := a.Session(ctx, res.Session.Token)
		if err != nil || session.Subject != uid {
			t.Fatalf("linked session = %+v, %v", session, err)
		}
	}
	_, err = f.social(t, a, "idp", account("different", email, false), SocialStart{})
	wantReject(t, err, ErrForbidden, CodeLinkRequired)
	const bob = "bob@example.com"
	_, old := provisionPasswordSession(t, a, bob)
	s.Policy.RequireVerifiedEmail = new(true)
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Session(ctx, old.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	_, err = a.SignIn(ctx, Password{Email: bob, Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeEmailNotVerified)
	if err := a.RequestEmailVerification(ctx, bob); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyEmail(ctx, lastMail(t, m, MailVerifyEmail).Token); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignIn(ctx, Password{Email: bob, Password: pw}); err != nil {
		t.Fatal(err)
	}
}

func TestTenantMandatoryMFAEnrollmentAndReauthentication(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.TOTP = &TOTPPolicy{}
	})
	a := f.createTenant(t, "required", TenantSettings{})
	b := f.createTenant(t, "optional", TenantSettings{})
	signIn := Password{Email: "alice@example.com", Password: pw}
	for _, tn := range []*Tenant{a, b} {
		if _, err := tn.Users().Provision(ctx, ProvisionUser{Email: signIn.Email, Password: pw, EmailVerified: true}); err != nil {
			t.Fatal(err)
		}
	}
	old, err := a.SignIn(ctx, signIn)
	if err != nil || old.Session == nil {
		t.Fatalf("sign-in before update = %+v, %v", old, err)
	}
	var settings = a.Settings()
	settings.Policy = &TenantPolicy{RequireMFA: new(true), MFATTL: time.Minute, ReauthenticationWindow: 45 * time.Second}
	a, err = a.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Session(ctx, old.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if res, err := b.SignIn(ctx, signIn); err != nil || res.Session == nil {
		t.Fatalf("other tenant = %+v, %v", res, err)
	}
	res, err := a.SignIn(ctx, signIn)
	if err != nil || res.Next != StepEnrollFactor || res.Session != nil || !slices.Equal(res.Factors, []FactorKind{FactorTOTP}) {
		t.Fatalf("sign-in before enrolling = %+v, %v", res, err)
	}
	mail := lastMail(t, m, MailMFAEnrollment)
	if mail.Tenant != a.ID() || !mail.ExpiresAt.Equal(f.clock.now().Add(time.Minute)) {
		t.Fatalf("enrollment mail = %+v", mail)
	}
	_, err = b.BeginMFATOTP(ctx, mail.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	enrolled, err := a.BeginMFATOTP(ctx, mail.Token)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.BeginMFATOTP(ctx, mail.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolled.Secret)
	if err != nil {
		t.Fatal(err)
	}
	key := totp.Key{Secret: secret, Algorithm: totp.SHA1, Digits: 6, Period: 30 * time.Second}
	code, err := key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := a.ConfirmTOTP(ctx, enrolled.Pending, code)
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm enrollment = %d codes, %v", len(codes), err)
	}
	res, err = a.SignIn(ctx, signIn)
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("sign-in after enrolling = %+v, %v", res, err)
	}
	res, err = a.Continue(ctx, res.Pending, RecoveryCode(codes[0]))
	if err != nil || res.Session == nil {
		t.Fatalf("recovery code as second factor = %+v, %v", res, err)
	}
	current, err := a.Session(ctx, res.Session.Token)
	if err != nil || current.ACR != acrMFA || !slices.Equal(current.AMR, []string{"pwd", "rcc"}) {
		t.Fatalf("MFA session = %+v, %v", current, err)
	}
	f.clock.advance(50 * time.Second)
	res, err = a.StepUp(ctx, res.Session.Token, signIn)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.BeginTOTP(ctx, res.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	code, err = key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	res, err = a.StepUp(ctx, res.Session.Token, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.BeginTOTP(ctx, res.Session.Token)
	wantReject(t, err, ErrConflict, CodeFactorAlreadyEnrolled)
}

func TestTenantPasskeyAttestationAndMFA(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.Passkey.Attestation = map[string]PasskeyAttestation{"managed": {Roots: x509.NewCertPool()}}
	})
	const origin = "https://managed.example.com"
	a := f.createTenant(t, "managed", TenantSettings{Origins: []string{origin}, Issuer: origin, ConsentURL: "/consent"})
	_, s := provisionPasswordSession(t, a, "alice@example.com")
	oldReg, err := a.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	auth := webauthntest.New(t, "managed.example.com", origin)
	if err := a.FinishPasskeyRegistration(ctx, oldReg.Pending, auth.Create(oldReg.Options), ""); err != nil {
		t.Fatal(err)
	}
	settings := a.Settings()
	settings.Policy = &TenantPolicy{RequireMFA: new(true), PasskeyAttestation: "managed", PasskeyTTL: time.Minute}
	a, err = a.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := a.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil || opts.Options.Timeout != time.Minute.Milliseconds() {
		t.Fatalf("passkey options = %+v, %v", opts, err)
	}
	res, err := a.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: auth.Get(opts.Options)})
	if err != nil || res.Session == nil {
		t.Fatalf("existing user-verified passkey = %+v, %v", res, err)
	}
	current, err := a.Session(ctx, res.Session.Token)
	if err != nil || current.ACR != acrMFA {
		t.Fatalf("passkey assurance = %+v, %v", current, err)
	}
	activateKey(t, a, "ES256")
	setOPClient(t, a, "ES256")
	tokens, err := opExchange(a, opCode(t, a, res.Session.Token))
	if err != nil {
		t.Fatal(err)
	}
	if claims := jwtPart(t, tokens.IDToken, 1); claims["acr"] != acrMFA {
		t.Fatalf("ID token assurance = %v", claims["acr"])
	}
	reg, err := a.BeginPasskeyRegistration(ctx, res.Session.Token)
	if err != nil || reg.Options.Attestation != "direct" || reg.Options.Timeout != time.Minute.Milliseconds() {
		t.Fatalf("managed registration = %+v, %v", reg, err)
	}
	err = a.FinishPasskeyRegistration(ctx, reg.Pending, auth.Create(reg.Options), "")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	opts, err = a.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Minute)
	_, err = a.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: auth.Get(opts.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
}

func TestTenantOrganizationPolicy(t *testing.T) {
	m := &testMailer{}
	f := orgFixture(t, m)
	a := f.createTenant(t, "custom", TenantSettings{Policy: &TenantPolicy{PasswordSignUp: new(false), InvitationTTL: time.Hour}})
	b := f.createTenant(t, "inherited", TenantSettings{})
	orgA, err := a.Organizations().Create(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := b.Organizations().Create(ctx, "B")
	if err != nil {
		t.Fatal(err)
	}
	const email = "invitee@example.com"
	var invitation string
	for _, tt := range []struct {
		tenant *Tenant
		org    string
		ttl    time.Duration
	}{{a, orgA.ID, time.Hour}, {b, orgB.ID, defaultInvitationTTL}} {
		inv, err := tt.tenant.Organizations().Invite(ctx, tt.org, Invite{Email: email, Role: "member"})
		if err != nil || !inv.ExpiresAt.Equal(f.clock.now().Add(tt.ttl)) {
			t.Fatalf("invite on %s = %+v, %v", tt.tenant.ID(), inv, err)
		}
		f.clock.advance(time.Second)
		inv, err = tt.tenant.Organizations().ResendInvitation(ctx, tt.org, inv.ID)
		if err != nil || !inv.ExpiresAt.Equal(f.clock.now().Add(tt.ttl)) {
			t.Fatalf("resend on %s = %+v, %v", tt.tenant.ID(), inv, err)
		}
		if tt.tenant == a {
			invitation = lastMail(t, m, MailInvitation).Token
		}
	}
	_, err = a.Users().Provision(ctx, ProvisionUser{Email: email, Password: pw, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcceptInvitation(ctx, InvitationAcceptance{Token: invitation}); err != nil {
		t.Fatal(err)
	}
	res, err := a.SignIn(ctx, Password{Email: email, Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	current, err := a.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	obj := rebac.Obj(OrganizationType, orgA.ID)
	if ok, err := a.Check(ctx, current, "view", obj); err != nil || !ok {
		t.Fatalf("organization access = %v, %v", ok, err)
	}
	s := a.Settings()
	s.Policy.OrganizationsEnabled = new(false)
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Organizations().Get(ctx, orgA.ID)
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
	if ok, err := a.Check(ctx, current, "view", obj); err != nil || ok {
		t.Fatalf("organization access after disabling = %v, %v", ok, err)
	}
	if _, err := b.Organizations().Get(ctx, orgB.ID); err != nil {
		t.Fatal(err)
	}
}

func TestTenantStepUpLimitAndTrustedMFAEnrollment(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	a := f.createTenant(t, "closed", TenantSettings{Policy: &TenantPolicy{StepUpAttempts: 1}})
	in := Password{Email: "alice@example.com", Password: pw}
	id, err := a.Users().Provision(ctx, ProvisionUser{Email: in.Email, Password: in.Password, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.SignIn(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.StepUp(ctx, res.Session.Token, Password{Email: in.Email, Password: "wrong"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	_, err = a.Session(ctx, res.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)

	s := a.Settings()
	s.Policy.RequireMFA = new(true)
	a, err = a.UpdateSettings(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.SignIn(ctx, in)
	wantReject(t, err, ErrForbidden, CodeMFARequired)
	proof, expires, err := a.Users().CreateMFAEnrollmentToken(ctx, id)
	if err != nil || !expires.Equal(f.clock.now().Add(pendingTTL)) {
		t.Fatalf("trusted proof expires at %v, err = %v", expires, err)
	}
	if _, err := a.BeginMFATOTP(ctx, proof); err != nil {
		t.Fatal(err)
	}
}

func TestTenantSocialFlowExpiry(t *testing.T) {
	f := newSocialFixture(t, true, nil)
	settings := f.t.Settings()
	settings.Policy = &TenantPolicy{SocialTTL: time.Minute}
	a := f.createTenant(t, "short", settings)
	redirect, err := a.StartSocial(ctx, "idp", SocialStart{})
	if err != nil || !redirect.ExpiresAt.Equal(f.clock.now().Add(time.Minute)) {
		t.Fatalf("start social = %+v, %v", redirect, err)
	}
	state, code := f.idp.Authorize(redirect.URL, account("alice", "alice@example.com", true))
	f.clock.advance(time.Minute)
	_, err = a.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: redirect.Pending, State: state, Code: code})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	if _, err := f.social(t, f.t, "idp", account("alice", "alice@example.com", true), SocialStart{}); err != nil {
		t.Fatal(err)
	}
}
