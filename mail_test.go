package authent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type testMailer struct{ sent []Mail }

func (m *testMailer) Send(_ context.Context, mail Mail) error {
	m.sent = append(m.sent, mail)
	return nil
}

func TestSignUpRequiresMailer(t *testing.T) {
	f := newFixture(t, nil)
	f.createPasswordSession(t, "existing@example.com")
	for _, email := range []string{"existing@example.com", "new@example.com"} {
		res, err := f.t.SignUp(ctx, SignUp{Email: email, Password: pw})
		wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
		if res != nil {
			t.Errorf("SignUp(%q) issued a result", email)
		}
	}
	_, err := f.t.SignIn(ctx, Password{Email: "new@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
}

func TestResetTokenExpiryAndConcurrentUse(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	expired := m.sent[1].Token
	f.clock.advance(flowTokenTTL + time.Second)
	if _, err := f.t.ResetPassword(ctx, expired, "another correct horse battery staple"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired reset: %v", err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	token := m.sent[2].Token
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.t.ResetPassword(ctx, token, "another correct horse battery staple")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	success, rejected := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrUnauthenticated):
			rejected++
		default:
			t.Fatalf("reset error: %v", err)
		}
	}
	if success != 1 || rejected != 1 {
		t.Fatalf("success=%d rejected=%d", success, rejected)
	}
}
func TestEmailVerificationAndPasswordReset(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	res, err := f.t.SignUp(ctx, SignUp{Email: "Alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Next != StepVerifyEmail || res.Session != nil || len(m.sent) != 1 {
		t.Fatalf("signup = %+v; mails = %d", res, len(m.sent))
	}
	res, err = f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepVerifyEmail || len(m.sent) != 2 {
		t.Fatalf("repeat signup = %+v, %v; mails = %d", res, err, len(m.sent))
	}
	// The password is set only by the verification.
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); CodeOf(err) != CodeInvalidCredentials {
		t.Fatalf("unverified sign in: %v", err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); err != nil {
		t.Fatal(err)
	}
	for _, mail := range m.sent[:2] {
		if err := f.t.VerifyEmail(ctx, mail.Token); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("reused or other verify token: %v", err)
		}
	}
	res, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	old := res.Session.Token
	if err := f.t.RequestPasswordReset(ctx, "missing@example.com"); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != 2 {
		t.Fatal("unknown account got mail")
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	res, err = f.t.ResetPassword(ctx, m.sent[2].Token, "another correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if res.Session == nil {
		t.Fatal("missing session")
	}
	if _, err := f.t.Session(ctx, old); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old session: %v", err)
	}
	if _, err := f.t.ResetPassword(ctx, m.sent[2].Token, "another correct horse battery staple"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("reused reset token: %v", err)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old password: %v", err)
	}
}

func TestResetPasswordChecksTokenBeforeHashing(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	guessed := strings.Repeat("A", 43)
	// A password the policy rejects shows whether the token was checked
	// first.
	_, err := f.t.ResetPassword(ctx, guessed, "short")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
}

func TestResetPasswordRejectsTooManyBytes(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Password = &PasswordPolicy{Blocklist: []string{"test only blocked password"}, MaxLength: 64}
	})
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	token := m.sent[1].Token
	// 64 Hangul syllables in NFD: 64 code points after normalization,
	// which the policy accepts, but 576 bytes, which sign-in rejects.
	long := strings.Repeat("각", 64)
	_, err := f.t.ResetPassword(ctx, token, long)
	wantReject(t, err, ErrInvalidInput, CodePasswordTooLong)
	if _, err := f.t.ResetPassword(ctx, token, "another correct horse battery staple"); err != nil {
		t.Fatalf("token unusable after a rejected password: %v", err)
	}
}

func TestResetPasswordEndsOtherResetTokens(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.t.ResetPassword(ctx, m.sent[2].Token, "another correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	_, err := f.t.ResetPassword(ctx, m.sent[1].Token, "attacker correct horse battery")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	// The verification token is of another kind and still works.
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); err != nil {
		t.Fatalf("verification token after reset: %v", err)
	}
}

func TestResetPasswordVerifiesEmail(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	res, err := f.t.ResetPassword(ctx, m.sent[1].Token, "another correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if res.Next != StepDone || res.Session == nil {
		t.Fatalf("reset of an unverified user = %+v", res)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: "another correct horse battery staple"}); err != nil {
		t.Fatalf("sign-in after reset: %v", err)
	}
}

func TestVerifyEmailWithSecondToken(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestEmailVerification(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[1].Token); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); CodeOf(err) != CodeInvalidFlowToken {
		t.Fatalf("sign-up token after verification: %v", err)
	}
	// A resent token proves the address but not the sign-up password.
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); CodeOf(err) != CodeInvalidCredentials {
		t.Fatalf("sign-in after a resent token: %v", err)
	}
}

func TestSignUpCannotChooseThePasswordOfAnotherAddress(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	const attackerPW, victimPW = "attacker horse battery staple", "victim horse battery staple"
	for _, p := range []string{attackerPW, victimPW} {
		res, err := f.t.SignUp(ctx, SignUp{Email: "victim@example.com", Password: p})
		if err != nil || res.Next != StepVerifyEmail {
			t.Fatalf("SignUp = %+v, %v", res, err)
		}
	}
	if len(m.sent) != 2 || m.sent[1].Kind != MailVerifyEmail {
		t.Fatalf("mails = %+v", m.sent)
	}
	// The victim verifies with the token of their own sign-up.
	if err := f.t.VerifyEmail(ctx, m.sent[1].Token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "victim@example.com", Password: attackerPW}); CodeOf(err) != CodeInvalidCredentials {
		t.Fatalf("attacker's password: %v", err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); CodeOf(err) != CodeInvalidFlowToken {
		t.Fatalf("attacker's token after verification: %v", err)
	}
	res, err := f.t.SignIn(ctx, Password{Email: "victim@example.com", Password: victimPW})
	if err != nil || res.Next != StepDone {
		t.Fatalf("victim's password = %+v, %v", res, err)
	}
	// Signing up again with a verified address mails the owner a way to
	// reset, and changes nothing else.
	if _, err := f.t.SignUp(ctx, SignUp{Email: "victim@example.com", Password: attackerPW}); err != nil {
		t.Fatal(err)
	}
	notice := m.sent[2]
	if notice.Kind != MailAccountExists || notice.To != "victim@example.com" {
		t.Fatalf("notice = %+v", notice)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "victim@example.com", Password: victimPW}); err != nil {
		t.Fatalf("sign-in after a repeated sign-up: %v", err)
	}
	if _, err := f.t.ResetPassword(ctx, notice.Token, "a new horse battery staple"); err != nil {
		t.Fatalf("reset with the notice's token: %v", err)
	}
}

type failingMailer struct{}

func (failingMailer) Send(context.Context, Mail) error { return errors.New("smtp down") }

func TestMailFailuresDoNotRevealAccounts(t *testing.T) {
	var events []Event
	f := newFixture(t, func(c *Config) {
		c.Mailer = failingMailer{}
		c.Observer = ObserverFunc(func(_ context.Context, e Event) { events = append(events, e) })
	})
	if _, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"alice@example.com", "bob@example.com"} {
		events = nil
		res, err := f.t.SignUp(ctx, SignUp{Email: email, Password: pw})
		if err != nil || res.Next != StepVerifyEmail {
			t.Errorf("SignUp(%s) = %+v, %v", email, res, err)
		}
		if err := f.t.RequestPasswordReset(ctx, email); err != nil {
			t.Errorf("RequestPasswordReset(%s): %v", email, err)
		}
		if err := f.t.RequestEmailVerification(ctx, email); err != nil {
			t.Errorf("RequestEmailVerification(%s): %v", email, err)
		}
		if len(events) != 3 || events[0].Outcome != OutcomeError || events[1].Op != OpRequestPasswordReset {
			t.Errorf("%s: events = %+v", email, events)
		}
	}
}

func TestFlowTokensOfDisabledUser(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	if _, err := f.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	id, err := f.store.FlowToken(ctx, f.t.ID(), pendingHash(m.sent[1].Token), "reset", f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.Users().SetDisabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	const attacker = "attacker correct horse battery"
	_, err = f.t.ResetPassword(ctx, m.sent[1].Token, attacker)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	err = f.t.VerifyEmail(ctx, m.sent[0].Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	if err := f.t.Users().SetDisabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	// Disabling ended both tokens, so enabling does not revive them.
	_, err = f.t.ResetPassword(ctx, m.sent[1].Token, attacker)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	err = f.t.VerifyEmail(ctx, m.sent[0].Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	// Neither token changed the account.
	_, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: attacker})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if u, err := f.store.Identity(ctx, f.t.ID(), id); err != nil || u.EmailVerified {
		t.Fatalf("user = %+v, %v", u, err)
	}
}
