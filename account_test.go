package authent

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/authn"
	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/webauthntest"
)

const newPW = "another correct horse battery staple"

// verifiedSession signs up email through m, verifies it and signs in.
func verifiedSession(t *testing.T, f *fixture, m *testMailer, email string) (string, *IssuedSession) {
	t.Helper()
	if _, err := f.t.SignUp(ctx, SignUp{Email: email, Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[len(m.sent)-1].Token); err != nil {
		t.Fatal(err)
	}
	res, err := f.t.SignIn(ctx, Password{Email: email, Password: pw})
	if err != nil || res.Session == nil {
		t.Fatalf("SignIn = %+v, %v", res, err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s.Subject, res.Session
}

func wantSessionValid(t *testing.T, f *fixture, token string, valid bool) {
	t.Helper()
	_, err := f.t.Session(ctx, token)
	switch {
	case valid && err != nil:
		t.Errorf("session ended: %v", err)
	case !valid && !errors.Is(err, ErrUnauthenticated):
		t.Errorf("session still valid: %v", err)
	}
}

func signIn(t *testing.T, f *fixture, email, password string) *IssuedSession {
	t.Helper()
	res, err := f.t.SignIn(ctx, Password{Email: email, Password: password})
	if err != nil || res.Session == nil {
		t.Fatalf("SignIn(%s) = %+v, %v", email, res, err)
	}
	return res.Session
}

func TestChangePassword(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	_, s := verifiedSession(t, f, m, "alice@example.com")
	other := signIn(t, f, "alice@example.com", pw)
	sent := len(m.sent)

	err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: "short"})
	wantReject(t, err, ErrInvalidInput, CodePasswordTooShort)
	err = f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: strings.Repeat("a", 4097)})
	wantReject(t, err, ErrInvalidInput, CodePasswordTooLong)
	if err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW}); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old password still signs in: %v", err)
	}
	signIn(t, f, "alice@example.com", newPW)
	// Other sessions stay unless asked.
	wantSessionValid(t, f, other.Token, true)
	if got := m.sent[sent:]; len(got) != 1 || got[0].Kind != MailPasswordChanged || got[0].To != "alice@example.com" || got[0].Token != "" {
		t.Errorf("mails = %+v, want one password_changed notice", got)
	}

	if err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: newPW, New: pw, SignOutOthers: true}); err != nil {
		t.Fatal(err)
	}
	wantSessionValid(t, f, other.Token, false)
	wantSessionValid(t, f, s.Token, true)

	// The session must be recent.
	f.clock.advance(reauthWindow + time.Second)
	err = f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW})
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
}

func TestChangePasswordLimitsGuesses(t *testing.T) {
	f := newFixture(t, nil)
	_, s := f.createPasswordSession(t, "alice@example.com")
	for i := range MaxStepUpFailures - 1 {
		err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: "wrong password guess " + string(rune('a'+i)), New: newPW})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	// A success resets the count.
	if err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW}); err != nil {
		t.Fatal(err)
	}
	for range MaxStepUpFailures - 1 {
		err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: strings.Repeat("x", 5000), New: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	wantSessionValid(t, f, s.Token, false)
	signIn(t, f, "alice@example.com", newPW)
}

// socialOnly creates a user without a password and returns a session.
func socialOnly(t *testing.T, f *fixture, email string) (string, *IssuedSession) {
	t.Helper()
	l := core.Link{Issuer: "https://idp.example.com", Subject: email, CreatedAt: f.clock.now()}
	id, err := f.store.CreateIdentity(ctx, f.t.id, core.NewIdentity{Email: email, EmailVerified: true, Link: &l}, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.t.issue(ctx, id.ID, authn.MethodSocial)
	if err != nil {
		t.Fatal(err)
	}
	return id.ID, res.Session
}

func TestAddPassword(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	_, s := socialOnly(t, f, "alice@example.com")
	err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW})
	wantReject(t, err, ErrConflict, CodeNoPassword)
	err = f.t.AddPassword(ctx, s.Token, "short")
	wantReject(t, err, ErrInvalidInput, CodePasswordTooShort)
	if err := f.t.AddPassword(ctx, s.Token, pw); err != nil {
		t.Fatalf("AddPassword: %v", err)
	}
	signIn(t, f, "alice@example.com", pw)
	err = f.t.AddPassword(ctx, s.Token, newPW)
	wantReject(t, err, ErrConflict, CodePasswordExists)
	if len(m.sent) != 1 || m.sent[0].Kind != MailPasswordChanged {
		t.Errorf("mails = %+v, want one password_changed notice", m.sent)
	}
	f.clock.advance(reauthWindow + time.Second)
	_, s2 := socialOnly(t, f, "bob@example.com")
	f.clock.advance(reauthWindow + time.Second)
	err = f.t.AddPassword(ctx, s2.Token, pw)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
}

func TestEmailChange(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	alice, s := verifiedSession(t, f, m, "alice@example.com")
	verifiedSession(t, f, m, "bob@example.com")
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	resetToken := m.sent[len(m.sent)-1].Token
	sent := len(m.sent)

	// Taken addresses, the user's own included, get no mail.
	for _, email := range []string{"bob@example.com", "Alice@Example.com"} {
		if err := f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: email, Password: pw}); err != nil {
			t.Errorf("RequestEmailChange(%s): %v", email, err)
		}
	}
	if len(m.sent) != sent {
		t.Errorf("taken addresses got mail: %+v", m.sent[sent:])
	}
	err := f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: "not an address", Password: pw})
	wantReject(t, err, ErrInvalidInput, CodeInvalidEmail)

	err = f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: "Alice@New.example", Password: "wrong password guess"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if err := f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: "Alice@New.example", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != sent+1 {
		t.Fatalf("mails = %+v", m.sent[sent:])
	}
	mail := m.sent[sent]
	if mail.Kind != MailConfirmEmailChange || mail.To != "alice@new.example" || len(mail.Token) != 43 {
		t.Fatalf("mail = %+v", mail)
	}
	// Until confirmed, nothing changes.
	signIn(t, f, "alice@example.com", pw)

	if err := f.t.ConfirmEmailChange(ctx, mail.Token); err != nil {
		t.Fatalf("ConfirmEmailChange: %v", err)
	}
	got, err := f.t.Users().Get(ctx, alice)
	if err != nil || got.Email != "alice@new.example" || !got.EmailVerified {
		t.Errorf("user after change = %+v, %v", got, err)
	}
	signIn(t, f, "alice@new.example", pw)
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old address still signs in: %v", err)
	}
	wantSessionValid(t, f, s.Token, true)
	if notice := m.sent[len(m.sent)-1]; notice.Kind != MailEmailChanged || notice.To != "alice@example.com" || notice.Token != "" {
		t.Errorf("notice = %+v, want email_changed to the old address", notice)
	}
	// A reset mailed to the old address no longer works.
	_, err = f.t.ResetPassword(ctx, resetToken, newPW)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	err = f.t.ConfirmEmailChange(ctx, mail.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
}

func TestEmailChangeEnds(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	_, s := verifiedSession(t, f, m, "alice@example.com")
	request := func(token, email string) string {
		t.Helper()
		if err := f.t.RequestEmailChange(ctx, token, EmailChange{Email: email, Password: pw}); err != nil {
			t.Fatal(err)
		}
		return m.sent[len(m.sent)-1].Token
	}

	// With the session that asked for it.
	token := request(s.Token, "new@example.com")
	if err := f.t.SignOut(ctx, s.Token); err != nil {
		t.Fatal(err)
	}
	err := f.t.ConfirmEmailChange(ctx, token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	// When it expires.
	s = signIn(t, f, "alice@example.com", pw)
	token = request(s.Token, "new@example.com")
	f.clock.advance(flowTokenTTL + time.Second)
	err = f.t.ConfirmEmailChange(ctx, token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	// A step-up keeps it.
	s = signIn(t, f, "alice@example.com", pw)
	token = request(s.Token, "stepped@example.com")
	stepped, err := f.t.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.ConfirmEmailChange(ctx, token); err != nil {
		t.Fatalf("ConfirmEmailChange after a step-up: %v", err)
	}
	s = stepped.Session
	request(s.Token, "alice@example.com")
	if err := f.t.ConfirmEmailChange(ctx, m.sent[len(m.sent)-1].Token); err != nil {
		t.Fatal(err)
	}

	// When the address changed since.
	s = signIn(t, f, "alice@example.com", pw)
	first := request(s.Token, "first@example.com")
	second := request(s.Token, "second@example.com")
	if err := f.t.ConfirmEmailChange(ctx, second); err != nil {
		t.Fatal(err)
	}
	err = f.t.ConfirmEmailChange(ctx, first)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	// When someone else took the address meanwhile.
	token = request(s.Token, "taken@example.com")
	verifiedSession(t, f, m, "taken@example.com")
	err = f.t.ConfirmEmailChange(ctx, token)
	wantReject(t, err, ErrConflict, CodeAccountExists)

	// It needs a recent session and a Mailer.
	f.clock.advance(reauthWindow + time.Second)
	err = f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: "later@example.com", Password: pw})
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	g := newFixture(t, nil)
	_, gs := g.createPasswordSession(t, "alice@example.com")
	err = g.t.RequestEmailChange(ctx, gs.Token, EmailChange{Email: "new@example.com", Password: pw})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
}

func TestEmailChangeWithoutPassword(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	_, s := socialOnly(t, f, "alice@example.com")
	if err := f.t.RequestEmailChange(ctx, s.Token, EmailChange{Email: "new@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.ConfirmEmailChange(ctx, m.sent[len(m.sent)-1].Token); err != nil {
		t.Fatal(err)
	}
	if last := m.sent[len(m.sent)-1]; last.Kind != MailEmailChanged || last.To != "alice@example.com" {
		t.Errorf("notice = %+v", last)
	}
}

func TestFactorsAndPasskeys(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.TOTP = &TOTPPolicy{}
		c.Mailer = m
	})
	_, s := verifiedSession(t, f, m, "alice@example.com")
	got, err := f.t.Factors(ctx, s.Token)
	if err != nil || !got.Password || got.TOTP || len(got.Passkeys) != 0 || len(got.Links) != 0 {
		t.Fatalf("Factors = %+v, %v", got, err)
	}
	sent := len(m.sent)
	reg, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	a := webauthntest.New(t, "example.com", "https://example.com")
	err = f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), "bad\x00name")
	wantReject(t, err, ErrInvalidInput, CodeInvalidPasskeyName)
	if err := f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), "Laptop"); err != nil {
		t.Fatal(err)
	}
	if got := m.sent[sent:]; len(got) != 1 || got[0].Kind != MailFactorAdded || got[0].Factor != FactorPasskey {
		t.Errorf("mails = %+v, want factor_added passkey", got)
	}
	s = signInWithPasskey(t, f, a)
	got, err = f.t.Factors(ctx, s.Token)
	if err != nil || len(got.Passkeys) != 1 || got.Passkeys[0].Name != "Laptop" || !got.Passkeys[0].CreatedAt.Equal(f.clock.now()) {
		t.Fatalf("Factors = %+v, %v", got, err)
	}
	id := got.Passkeys[0].ID

	err = f.t.RenamePasskey(ctx, s.Token, id, strings.Repeat("é", maxPasskeyName+1))
	wantReject(t, err, ErrInvalidInput, CodeInvalidPasskeyName)
	err = f.t.RenamePasskey(ctx, s.Token, "AAAA", "Phone")
	wantReject(t, err, ErrNotFound, CodeFactorNotFound)
	err = f.t.RenamePasskey(ctx, s.Token, "not base64!", "Phone")
	wantReject(t, err, ErrNotFound, CodeFactorNotFound)
	if err := f.t.RenamePasskey(ctx, s.Token, id, "Work laptop"); err != nil {
		t.Fatal(err)
	}
	// Signing in with the passkey keeps its name.
	s = signInWithPasskey(t, f, a)
	if got, _ := f.t.Factors(ctx, s.Token); got.Passkeys[0].Name != "Work laptop" {
		t.Errorf("name after sign-in = %q", got.Passkeys[0].Name)
	}

	sent = len(m.sent)
	if err := f.t.RemovePasskey(ctx, s.Token, id); err != nil {
		t.Fatalf("RemovePasskey: %v", err)
	}
	if got := m.sent[sent:]; len(got) != 1 || got[0].Kind != MailFactorRemoved || got[0].Factor != FactorPasskey {
		t.Errorf("mails = %+v, want factor_removed passkey", got)
	}
	err = f.t.RemovePasskey(ctx, s.Token, id)
	wantReject(t, err, ErrNotFound, CodeFactorNotFound)
	// The passkey no longer signs in.
	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: a.Get(opts.Options)}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("removed passkey signs in: %v", err)
	}
}

func TestRemoveLastPasskey(t *testing.T) {
	f := newFixture(t, passkeyConfig)
	alice, s := socialOnly(t, f, "alice@example.com")
	a := registerPasskey(t, f, s.Token)
	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.t.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: a.Get(opts.Options)})
	if err != nil {
		t.Fatal(err)
	}
	factors, err := f.t.Factors(ctx, res.Session.Token)
	if err != nil || len(factors.Links) != 1 || len(factors.Passkeys) != 1 {
		t.Fatalf("Factors = %+v, %v", factors, err)
	}
	if err := f.t.Users().Unlink(ctx, alice, factors.Links[0].Issuer, factors.Links[0].Subject); err != nil {
		t.Fatal(err)
	}
	err = f.t.RemovePasskey(ctx, res.Session.Token, factors.Passkeys[0].ID)
	wantReject(t, err, ErrConflict, CodeLastSignInMethod)
}

func TestTOTPRemovalAndRecoveryCodes(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.TOTP = &TOTPPolicy{}
		c.Mailer = m
	})
	_, s := verifiedSession(t, f, m, "alice@example.com")
	_, err := f.t.RegenerateRecoveryCodes(ctx, s.Token)
	wantReject(t, err, ErrNotFound, CodeFactorNotFound)
	err = f.t.RemoveTOTP(ctx, s.Token)
	wantReject(t, err, ErrNotFound, CodeFactorNotFound)

	sent := len(m.sent)
	key := enrollTOTP(t, f, s.Token)
	if got := m.sent[sent:]; len(got) != 1 || got[0].Kind != MailFactorAdded || got[0].Factor != FactorTOTP {
		t.Errorf("mails = %+v, want factor_added totp", got)
	}
	// Enrollment ended the session; sign in with both factors.
	signInTOTP := func() *IssuedSession {
		t.Helper()
		res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
		if err != nil || res.Next != StepSecondFactor {
			t.Fatalf("SignIn = %+v, %v", res, err)
		}
		f.clock.advance(30 * time.Second)
		code, err := key.Code(f.clock.now())
		if err != nil {
			t.Fatal(err)
		}
		done, err := f.t.Continue(ctx, res.Pending, TOTPCode(code))
		if err != nil {
			t.Fatal(err)
		}
		return done.Session
	}
	s = signInTOTP()
	factors, err := f.t.Factors(ctx, s.Token)
	if err != nil || !factors.TOTP || factors.RecoveryCodes != 10 {
		t.Fatalf("Factors = %+v, %v", factors, err)
	}
	codes, err := f.t.RegenerateRecoveryCodes(ctx, s.Token)
	if err != nil || len(codes) != 10 {
		t.Fatalf("RegenerateRecoveryCodes = %v, %v", codes, err)
	}
	if last := m.sent[len(m.sent)-1]; last.Kind != MailFactorAdded || last.Factor != FactorRecovery {
		t.Errorf("notice = %+v, want factor_added recovery_code", last)
	}
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Continue(ctx, res.Pending, RecoveryCode(codes[0])); err != nil {
		t.Errorf("new recovery code: %v", err)
	}
	if factors, _ := f.t.Factors(ctx, s.Token); factors.RecoveryCodes != 9 {
		t.Errorf("RecoveryCodes = %d, want 9", factors.RecoveryCodes)
	}

	// A password alone is not recent enough to remove TOTP.
	f.clock.advance(reauthWindow + time.Second)
	stepped, err := f.t.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	err = f.t.RemoveTOTP(ctx, stepped.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	s = signInTOTP()
	if err := f.t.RemoveTOTP(ctx, s.Token); err != nil {
		t.Fatalf("RemoveTOTP: %v", err)
	}
	if last := m.sent[len(m.sent)-1]; last.Kind != MailFactorRemoved || last.Factor != FactorTOTP {
		t.Errorf("notice = %+v, want factor_removed totp", last)
	}
	res, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepDone {
		t.Errorf("SignIn after RemoveTOTP = %+v, %v", res, err)
	}
	// The other recovery codes went with the key.
	if _, err := f.t.StepUp(ctx, res.Session.Token, RecoveryCode(codes[1])); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("recovery code after RemoveTOTP: %v", err)
	}
}

func TestNotificationFailureKeepsResult(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	_, s := verifiedSession(t, f, m, "alice@example.com")
	f.a.mailer = failingMailer{}
	f.obs.take()
	if err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW}); err != nil {
		t.Fatalf("ChangePassword with a failing Mailer: %v", err)
	}
	var ops []Op
	for _, e := range f.obs.take() {
		if e.Op == OpNotify && e.Outcome != OutcomeError || e.Op == OpChangePassword && e.Outcome != OutcomeSuccess {
			t.Errorf("event = %+v", e)
		}
		ops = append(ops, e.Op)
	}
	if !slices.Contains(ops, OpNotify) || !slices.Contains(ops, OpChangePassword) {
		t.Errorf("events = %v", ops)
	}
}

func TestDeleteAccount(t *testing.T) {
	f := newFixture(t, nil)
	alice, s := f.createPasswordSession(t, "alice@example.com")
	other := signIn(t, f, "alice@example.com", pw)
	f.clock.advance(reauthWindow + time.Second)
	err := f.t.DeleteAccount(ctx, s.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	res, err := f.t.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.DeleteAccount(ctx, res.Session.Token); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Users().Get(ctx, alice)
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
	wantSessionValid(t, f, other.Token, false)
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("deleted user signs in: %v", err)
	}
}

func TestOwnSessions(t *testing.T) {
	f := newFixture(t, nil)
	_, first := f.createPasswordSession(t, "alice@example.com")
	f.clock.advance(time.Minute)
	phone := WithClientInfo(ctx, ClientInfo{IP: "192.0.2.1", UserAgent: "Phone"})
	res, err := f.t.SignIn(phone, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	second := res.Session
	_, bob := f.createPasswordSession(t, "bob@example.com")
	f.clock.advance(5 * time.Minute)
	if _, err := f.t.Session(WithClientInfo(ctx, ClientInfo{IP: "198.51.100.2", UserAgent: "Laptop"}), first.Token); err != nil {
		t.Fatal(err)
	}

	list, err := f.t.Sessions(ctx, second.Token)
	if err != nil || len(list) != 2 {
		t.Fatalf("Sessions = %+v, %v", list, err)
	}
	if list[0].Current || list[0].IP != "198.51.100.2" || list[0].UserAgent != "Laptop" || !list[0].LastUsedAt.Equal(f.clock.now()) {
		t.Errorf("first session = %+v", list[0])
	}
	// Listing uses the session, without a ClientInfo.
	if !list[1].Current || list[1].IP != "192.0.2.1" || list[1].UserAgent != "Phone" || !list[1].LastUsedAt.Equal(f.clock.now()) {
		t.Errorf("second session = %+v", list[1])
	}

	// Another user's session ID changes nothing.
	bobSession, err := f.t.Session(ctx, bob.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.RevokeSession(ctx, second.Token, bobSession.ID); err != nil {
		t.Fatal(err)
	}
	wantSessionValid(t, f, bob.Token, true)
	if err := f.t.RevokeSession(ctx, second.Token, list[0].ID); err != nil {
		t.Fatal(err)
	}
	wantSessionValid(t, f, first.Token, false)
	wantSessionValid(t, f, second.Token, true)

	third := signIn(t, f, "alice@example.com", pw)
	if err := f.t.RevokeOtherSessions(ctx, second.Token); err != nil {
		t.Fatal(err)
	}
	wantSessionValid(t, f, third.Token, false)
	wantSessionValid(t, f, second.Token, true)
	wantSessionValid(t, f, bob.Token, true)
	_, err = f.t.Sessions(ctx, third.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

func TestGrants(t *testing.T) {
	f := newOPFixture(t, "RS256")
	setOPClient(t, f.t, "")
	_, s := f.createPasswordSession(t, "alice@example.com")
	if got, err := f.t.Grants(ctx, s.Token); err != nil || len(got) != 0 {
		t.Fatalf("Grants = %+v, %v, want none", got, err)
	}
	phone := WithClientInfo(ctx, ClientInfo{IP: "192.0.2.77", UserAgent: "Phone"})
	f.clock.advance(2 * time.Minute)
	if _, err := f.t.Session(phone, s.Token); err != nil {
		t.Fatal(err)
	}
	tokens, err := opExchange(f.t, opCode(t, f.t, s.Token))
	if err != nil {
		t.Fatal(err)
	}
	// The grant keeps nothing of the device.
	for _, kind := range []string{"code", "grant"} {
		rows, err := f.store.OAuthBySubject(ctx, f.t.id, kind, subjectOf(t, f, s.Token))
		if err != nil || len(rows) == 0 {
			t.Fatalf("OAuthBySubject(%s) = %v, %v", kind, rows, err)
		}
		for _, r := range rows {
			if strings.Contains(string(r.Data), "192.0.2.77") || strings.Contains(string(r.Data), "Phone") {
				t.Errorf("%s record keeps the client: %s", kind, r.Data)
			}
		}
	}
	got, err := f.t.Grants(ctx, s.Token)
	if err != nil || len(got) != 1 {
		t.Fatalf("Grants = %+v, %v", got, err)
	}
	if g := got[0]; g.ClientID != opClient || !slices.Equal(g.Scopes, []string{"openid"}) || !g.CreatedAt.Equal(f.clock.now()) {
		t.Errorf("Grant = %+v", g)
	}
	// Another user sees none of them.
	_, bob := f.createPasswordSession(t, "bob@example.com")
	if got, err := f.t.Grants(ctx, bob.Token); err != nil || len(got) != 0 {
		t.Errorf("Grants(bob) = %+v, %v, want none", got, err)
	}

	if err := f.t.RevokeGrant(ctx, s.Token, opClient); err != nil {
		t.Fatal(err)
	}
	if got, err := f.t.Grants(ctx, s.Token); err != nil || len(got) != 0 {
		t.Errorf("Grants after RevokeGrant = %+v, %v, want none", got, err)
	}
	_, err = f.t.Token(ctx, OAuthTokenRequest{
		Client: OAuthClientAuth{ID: opClient, Secret: opSecret}, GrantType: "refresh_token", RefreshToken: tokens.RefreshToken,
	})
	if CodeOf(err) != CodeInvalidGrant {
		t.Errorf("refresh after RevokeGrant: %v", err)
	}
	if _, err := f.t.UserInfo(ctx, UserInfoRequest{AccessToken: tokens.AccessToken, Scheme: "Bearer"}); err == nil {
		t.Error("access token works after RevokeGrant")
	}
	// The client must ask for consent again.
	r, err := f.t.Authorize(ctx, s.Token, opAuthorizeQuery(""))
	if err != nil {
		t.Fatal(err)
	}
	interactionOf(t, r, "/consent")
	if err := f.t.RevokeGrant(ctx, s.Token, ""); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("RevokeGrant without a client: %v", err)
	}
}

func subjectOf(t *testing.T, f *fixture, token string) string {
	t.Helper()
	s, err := f.t.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return s.Subject
}

func TestUsersGetAndList(t *testing.T) {
	f := newFixture(t, nil)
	for _, email := range []string{"carol@example.com", "alice@example.com", "bob@example.com", "alan@example.com"} {
		f.createPasswordSession(t, email)
	}
	page, err := f.t.Users().List(ctx, UserQuery{Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	emails := func(p *UserPage) []string {
		var out []string
		for _, u := range p.Users {
			out = append(out, u.Email)
		}
		return out
	}
	if got := emails(page); !slices.Equal(got, []string{"alan@example.com", "alice@example.com", "bob@example.com"}) || page.Next != "bob@example.com" {
		t.Errorf("first page = %v, next %q", got, page.Next)
	}
	page, err = f.t.Users().List(ctx, UserQuery{Limit: 3, After: page.Next})
	if err != nil {
		t.Fatal(err)
	}
	if got := emails(page); !slices.Equal(got, []string{"carol@example.com"}) || page.Next != "" {
		t.Errorf("second page = %v, next %q", got, page.Next)
	}
	page, err = f.t.Users().List(ctx, UserQuery{EmailPrefix: "AL"})
	if err != nil {
		t.Fatal(err)
	}
	if got := emails(page); !slices.Equal(got, []string{"alan@example.com", "alice@example.com"}) {
		t.Errorf("prefix page = %v", got)
	}
	_, err = f.t.Users().List(ctx, UserQuery{Limit: 1001})
	wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)

	u := page.Users[0]
	got, err := f.t.Users().Get(ctx, u.ID)
	if err != nil || *got != u || got.Tenant != DefaultTenantID || got.Disabled {
		t.Errorf("Get = %+v, %v, want %+v", got, err, u)
	}
	_, err = f.t.Users().Get(ctx, "unknown")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
}

func TestUsersRemoveFactorsAndRequirePasswordReset(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.TOTP = &TOTPPolicy{}
		c.Mailer = m
	})
	alice, s := verifiedSession(t, f, m, "alice@example.com")
	enrollTOTP(t, f, s.Token)
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("SignIn = %+v, %v", res, err)
	}
	if err := f.t.Users().RemoveFactors(ctx, alice); err != nil {
		t.Fatal(err)
	}
	factors, err := f.t.Users().Factors(ctx, alice)
	if err != nil || factors.TOTP || factors.RecoveryCodes != 0 || !factors.Password {
		t.Errorf("Factors after RemoveFactors = %+v, %v", factors, err)
	}
	s = signIn(t, f, "alice@example.com", pw)

	if err := f.t.Users().RequirePasswordReset(ctx, alice); err != nil {
		t.Fatal(err)
	}
	wantSessionValid(t, f, s.Token, false)
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("SignIn after RequirePasswordReset: %v", err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.ResetPassword(ctx, m.sent[len(m.sent)-1].Token, newPW); err != nil {
		t.Fatal(err)
	}
	signIn(t, f, "alice@example.com", newPW)
	for _, err := range []error{
		f.t.Users().RemoveFactors(ctx, "unknown"),
		f.t.Users().RequirePasswordReset(ctx, "unknown"),
	} {
		wantReject(t, err, ErrNotFound, CodeUserNotFound)
	}
	_, err = f.t.Users().Factors(ctx, "unknown")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)
}
