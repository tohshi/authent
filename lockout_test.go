package authent

import "testing"

func TestPasswordLockoutAndUnlock(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	const email = "alice@example.com"
	if _, err := f.t.SignUp(ctx, SignUp{Email: email, Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.VerifyEmail(ctx, m.sent[0].Token); err != nil {
		t.Fatal(err)
	}
	m.sent = nil

	password := Password{Email: "Alice@Example.COM", Password: pw}
	lockPassword := func(address string) {
		t.Helper()
		for range passwordFailureLimit {
			_, err := f.t.SignIn(ctx, Password{Email: address, Password: "wrong"})
			wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
		}
		_, err := f.t.SignIn(ctx, Password{Email: address, Password: pw})
		wantReject(t, err, ErrRateLimited, CodeAccountLocked)
	}
	lockPassword(email)
	lockPassword("unknown@example.com")
	if err := f.t.RequestAccountUnlock(ctx, "unknown@example.com"); err != nil || len(m.sent) != 0 {
		t.Fatalf("unknown unlock request = %v, mail count %d", err, len(m.sent))
	}
	for range 2 {
		if err := f.t.RequestAccountUnlock(ctx, password.Email); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.sent) != 2 || m.sent[0].Kind != MailAccountUnlock {
		t.Fatalf("unlock mail count = %d", len(m.sent))
	}
	first, stale := m.sent[0].Token, m.sent[1].Token
	if err := f.t.UnlockAccount(ctx, first); err != nil {
		t.Fatal(err)
	}
	wantReject(t, f.t.UnlockAccount(ctx, first), ErrUnauthenticated, CodeInvalidFlowToken)
	if res, err := f.t.SignIn(ctx, password); err != nil || res.Session == nil {
		t.Fatalf("sign in after unlock = %+v, %v", res, err)
	}
	lockPassword(email)
	wantReject(t, f.t.UnlockAccount(ctx, stale), ErrUnauthenticated, CodeInvalidFlowToken)
	_, err := f.t.SignIn(ctx, password)
	wantReject(t, err, ErrRateLimited, CodeAccountLocked)
	f.clock.advance(passwordFailureWindow)
	if res, err := f.t.SignIn(ctx, password); err != nil || res.Session == nil {
		t.Fatalf("sign in after expiry = %+v, %v", res, err)
	}
}

func TestSuccessfulPasswordVerificationReturnsSlot(t *testing.T) {
	f := newFixture(t, nil)
	const email = "alice@example.com"
	f.createPasswordSession(t, email)
	for range passwordFailureLimit + 1 {
		signIn(t, f, email, pw)
	}
	window, err := f.store.ReadAttempt(ctx, f.t.ID(), f.t.lockKey(email), f.clock.now())
	if err != nil || window.Count != 0 {
		t.Fatalf("attempt window after successful verification = %+v, %v", window, err)
	}
}
