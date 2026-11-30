package authent

import (
	"context"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/webauthn"
	"github.com/tohshi/authent/internal/webauthntest"
)

func passkeyConfig(c *Config) {
	c.Passkey = &PasskeyPolicy{}
	c.Tenant = &TenantSettings{Name: "Example", Origins: []string{"https://example.com"}}
}

// registerPasskey registers a new authenticator with the session token,
// which enrollment then revokes.
func registerPasskey(t *testing.T, f *fixture, token string) *webauthntest.Authenticator {
	t.Helper()
	a := webauthntest.New(t, "example.com", "https://example.com")
	reg, err := f.t.BeginPasskeyRegistration(ctx, token)
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	if err := f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), ""); err != nil {
		t.Fatalf("FinishPasskeyRegistration: %v", err)
	}
	return a
}

// signInWithPasskey signs in with a password and then a.
func signInWithPasskey(t *testing.T, f *fixture, a *webauthntest.Authenticator) *IssuedSession {
	t.Helper()
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("SignIn = %+v, %v", res, err)
	}
	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{Pending: res.Pending})
	if err != nil {
		t.Fatal(err)
	}
	done, err := f.t.Continue(ctx, res.Pending, PasskeyAssertion{Pending: opts.Pending, Response: a.Get(opts.Options)})
	if err != nil {
		t.Fatalf("Continue with passkey: %v", err)
	}
	return done.Session
}

func TestEnrollmentNeedsRecentAuthentication(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.TOTP = &TOTPPolicy{}
	})
	_, s := f.createPasswordSession(t, "alice@example.com")
	f.clock.advance(reauthWindow + time.Second)
	_, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	_, err = f.t.BeginTOTP(ctx, s.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	res, err := f.t.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.BeginTOTP(ctx, res.Session.Token); err != nil {
		t.Fatalf("BeginTOTP after step-up: %v", err)
	}
	a := registerPasskey(t, f, res.Session.Token)

	// With a passkey enrolled, a recent password alone is not enough.
	s = signInWithPasskey(t, f, a)
	f.clock.advance(reauthWindow + time.Second)
	res, err = f.t.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.t.BeginPasskeyRegistration(ctx, res.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)
	_, err = f.t.BeginTOTP(ctx, res.Session.Token)
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{SessionToken: res.Session.Token})
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.t.StepUp(ctx, res.Session.Token, PasskeyAssertion{Pending: opts.Pending, Response: a.Get(opts.Options)})
	if err != nil {
		t.Fatalf("passkey step-up: %v", err)
	}
	if _, err := f.t.BeginPasskeyRegistration(ctx, res.Session.Token); err != nil {
		t.Fatalf("BeginPasskeyRegistration after passkey step-up: %v", err)
	}
}

func TestFinishPasskeyRegistrationConflicts(t *testing.T) {
	st := &revokingStore{MemoryStore: NewMemoryStore()}
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.Store = st
	})
	_, s := f.createPasswordSession(t, "alice@example.com")
	// Two tabs start a first registration, each with a new user handle.
	first, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	a := webauthntest.New(t, "example.com", "https://example.com")
	b := webauthntest.New(t, "example.com", "https://example.com")
	// The first finishes while the second is being saved.
	st.beforeSave = func() {
		st.beforeSave = nil
		if err := f.t.FinishPasskeyRegistration(ctx, first.Pending, a.Create(first.Options), ""); err != nil {
			t.Error(err)
		}
	}
	err = f.t.FinishPasskeyRegistration(ctx, second.Pending, b.Create(second.Options), "")
	wantReject(t, err, ErrConflict, CodeFactorAlreadyEnrolled)

	// The same authenticator again, and for another user.
	s = signInWithPasskey(t, f, a)
	again, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	err = f.t.FinishPasskeyRegistration(ctx, again.Pending, a.Create(again.Options), "")
	wantReject(t, err, ErrConflict, CodeFactorAlreadyEnrolled)
	_, bob := f.createPasswordSession(t, "bob@example.com")
	reg, err := f.t.BeginPasskeyRegistration(ctx, bob.Token)
	if err != nil {
		t.Fatal(err)
	}
	err = f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), "")
	wantReject(t, err, ErrConflict, CodeFactorAlreadyEnrolled)
}

// revokingStore signs out a session while a passkey assertion is checked,
// and runs beforeSave before a passkey is saved.
type revokingStore struct {
	*MemoryStore
	during     func()
	beforeSave func()
}

func (s *revokingStore) SavePasskey(ctx context.Context, tenant string, c webauthn.Credential) error {
	if s.beforeSave != nil {
		s.beforeSave()
	}
	return s.MemoryStore.SavePasskey(ctx, tenant, c)
}

func (s *revokingStore) UpdatePasskey(ctx context.Context, tenant string, c webauthn.Credential) error {
	if s.during != nil {
		s.during()
	}
	return s.MemoryStore.UpdatePasskey(ctx, tenant, c)
}

func TestPasskeyStepUpOfSessionEndedMeanwhile(t *testing.T) {
	st := &revokingStore{MemoryStore: NewMemoryStore()}
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.Store = st
	})
	_, s := f.createPasswordSession(t, "alice@example.com")
	a := registerPasskey(t, f, s.Token)
	s = signInWithPasskey(t, f, a)
	opts, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{SessionToken: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	st.during = func() {
		if err := f.t.SignOut(ctx, s.Token); err != nil {
			t.Error(err)
		}
	}
	_, err = f.t.StepUp(ctx, s.Token, PasskeyAssertion{Pending: opts.Pending, Response: a.Get(opts.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

func TestEnrollmentEndsWithItsSession(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		passkeyConfig(c)
		c.TOTP = &TOTPPolicy{}
	})
	id, s := f.createPasswordSession(t, "alice@example.com")
	enrollment, err := f.t.BeginTOTP(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := f.t.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	// Another session of the same user does not keep them alive.
	if _, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.SignOut(ctx, s.Token); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.ConfirmTOTP(ctx, enrollment.Pending, "000000")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	a := webauthntest.New(t, "example.com", "https://example.com")
	err = f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), "")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// The same through Users.RevokeSessions.
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	reg, err = f.t.BeginPasskeyRegistration(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.Users().RevokeSessions(ctx, id); err != nil {
		t.Fatal(err)
	}
	err = f.t.FinishPasskeyRegistration(ctx, reg.Pending, a.Create(reg.Options), "")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	if creds, err := f.store.ListPasskeys(ctx, f.t.ID(), id); err != nil || len(creds) != 0 {
		t.Fatalf("passkeys = %v, %v", creds, err)
	}
}
