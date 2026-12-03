package authent

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthntest"
)

func passwordlessFixture(t *testing.T, m Mailer) *fixture {
	t.Helper()
	return newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Passkey = &PasskeyPolicy{}
		c.TOTP = &TOTPPolicy{}
		c.Tenant = &TenantSettings{Passwordless: true, Origins: []string{"https://example.com"}}
	})
}

func startEmailProof(t *testing.T, tenant *Tenant, m *testMailer, email string, purpose EmailPurpose, delivery EmailDelivery) EmailProof {
	t.Helper()
	before := len(m.sent)
	flow, err := tenant.StartEmail(ctx, email, purpose, delivery)
	if err != nil || flow == nil || len(m.sent) != before+1 {
		t.Fatalf("StartEmail = %+v, %v, delivered %d messages", flow, err, len(m.sent)-before)
	}
	msg := m.sent[before]
	if msg.Purpose != purpose || !msg.ExpiresAt.Equal(flow.ExpiresAt) {
		t.Fatalf("mail metadata = %+v", msg)
	}
	return EmailProof{Pending: flow.Pending, Proof: msg.Token}
}

func TestEmailSignUpAndSignIn(t *testing.T) {
	m := &testMailer{}
	f := passwordlessFixture(t, m)
	const email = "alice@example.com"
	proof := startEmailProof(t, f.t, m, "Alice@Example.COM", EmailSignUp, EmailCode)
	if len(proof.Proof) != 8 || m.sent[0].To != email || m.sent[0].Kind != MailEmailCode {
		t.Fatal("did not deliver an eight-digit code to the normalized address")
	}
	if _, err := f.store.IdentityByEmail(ctx, f.t.id, email); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("account created before verification: %v", err)
	}
	_, err := f.t.SignInEmail(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	res, err := f.t.SignUpEmail(ctx, proof)
	if err != nil || res.Session == nil {
		t.Fatalf("SignUpEmail = %+v, %v", res, err)
	}
	user, err := f.store.IdentityByEmail(ctx, f.t.id, email)
	if err != nil || !user.EmailVerified {
		t.Fatalf("created account = %+v, %v", user, err)
	}
	if _, err := f.store.Password(ctx, f.t.id, user.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("passwordless account has a password: %v", err)
	}
	_, err = f.t.SignUpEmail(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	link := startEmailProof(t, f.t, m, email, EmailSignIn, EmailLink)
	if m.sent[1].Kind != MailMagicLink || len(link.Proof) != 43 {
		t.Fatal("did not deliver a magic-link proof")
	}
	other, err := f.a.CreateTenant(ctx, "other", TenantSettings{Passwordless: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = other.SignInEmail(ctx, link)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	_, err = f.t.SignInEmail(ctx, EmailProof{Proof: link.Proof})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := f.t.SignInEmail(ctx, link)
			if err == nil {
				s, err := f.t.Session(ctx, result.Session.Token)
				if err != nil || !slices.Equal(s.AMR, []string{"email"}) || s.Subject != user.ID {
					t.Errorf("email session = %+v, %v", s, err)
				}
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	var successes int
	for err := range results {
		if err == nil {
			successes++
		} else {
			wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent completion successes = %d", successes)
	}

	duplicate := startEmailProof(t, f.t, m, email, EmailSignUp, EmailCode)
	_, err = f.t.SignUpEmail(ctx, duplicate)
	wantReject(t, err, ErrConflict, CodeAccountExists)
}

func TestEmailProofLimitsAndInvalidation(t *testing.T) {
	m := &testMailer{}
	f := passwordlessFixture(t, m)
	const email = "alice@example.com"
	proof := startEmailProof(t, f.t, m, email, EmailSignUp, EmailCode)
	for range 5 {
		_, err := f.t.SignUpEmail(ctx, EmailProof{Pending: proof.Pending, Proof: "wrong"})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	}
	_, err := f.t.SignUpEmail(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	expired := startEmailProof(t, f.t, m, email, EmailSignUp, EmailLink)
	f.clock.advance(pendingTTL)
	_, err = f.t.SignUpEmail(ctx, expired)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	proof = startEmailProof(t, f.t, m, email, EmailSignUp, EmailCode)
	if _, err := f.t.SignUpEmail(ctx, proof); err != nil {
		t.Fatal(err)
	}
	link := startEmailProof(t, f.t, m, email, EmailSignIn, EmailLink)
	id, err := f.store.IdentityByEmail(ctx, f.t.id, email)
	if err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{true, false} {
		if err := f.t.Users().SetDisabled(ctx, id.ID, disabled); err != nil {
			t.Fatal(err)
		}
	}
	_, err = f.t.SignInEmail(ctx, link)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	before := len(m.sent)
	unknown, err := f.t.StartEmail(ctx, "unknown@example.com", EmailSignIn, EmailCode)
	if err != nil || len(m.sent) != before || unknown == nil || len(unknown.Pending) != 43 {
		t.Fatalf("unknown sign-in = %+v, %v, mail count = %d", unknown, err, len(m.sent)-before)
	}
}

func TestPasskeyOnlySignUp(t *testing.T) {
	m := &testMailer{}
	f := passwordlessFixture(t, m)
	const email = "passkey@example.com"
	proof := startEmailProof(t, f.t, m, email, EmailPasskeySignUp, EmailLink)
	creation, err := f.t.BeginPasskeySignUp(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.IdentityByEmail(ctx, f.t.id, email); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("account exists before passkey registration: %v", err)
	}
	_, err = f.t.BeginPasskeySignUp(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	key := webauthntest.New(t, "example.com", "https://example.com")
	resp := key.Create(creation.Options)
	result, err := f.t.FinishPasskeySignUp(ctx, creation.Pending, resp, "first key")
	if err != nil || result.Session == nil {
		t.Fatalf("registration = %+v, %v", result, err)
	}
	_, err = f.t.FinishPasskeySignUp(ctx, creation.Pending, resp, "")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	options, err := f.t.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	result, err = f.t.SignIn(ctx, PasskeyAssertion{Pending: options.Pending, Response: key.Get(options.Options)})
	if err != nil || result.Session == nil {
		t.Fatalf("passkey sign-in = %+v, %v", result, err)
	}
	s, err := f.t.Session(ctx, result.Session.Token)
	if err != nil || !slices.Equal(s.AMR, []string{"hwk"}) {
		t.Fatalf("passkey session = %+v, %v", s, err)
	}
	if _, err := f.t.StartEmail(ctx, email, EmailSignIn, EmailCode); err != nil || len(m.sent) != 1 {
		t.Fatalf("emailed sign-in to passkey account: %v, count=%d", err, len(m.sent))
	}
}

func TestEmailSignInRequiresTOTP(t *testing.T) {
	m := &testMailer{}
	f := passwordlessFixture(t, m)
	const email = "alice@example.com"
	proof := startEmailProof(t, f.t, m, email, EmailSignUp, EmailCode)
	registered, err := f.t.SignUpEmail(ctx, proof)
	if err != nil {
		t.Fatal(err)
	}
	recovery := enrollRecovery(t, f.t, registered.Session.Token, f.clock.now())
	proof = startEmailProof(t, f.t, m, email, EmailSignIn, EmailCode)
	res, err := f.t.SignInEmail(ctx, proof)
	if err != nil || res.Session != nil || res.Next != StepSecondFactor {
		t.Fatalf("email sign-in = %+v, %v", res, err)
	}
	res, err = f.t.Continue(ctx, res.Pending, RecoveryCode(recovery[0]))
	if err != nil || res.Session == nil {
		t.Fatalf("email MFA = %+v, %v", res, err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil || !slices.Equal(s.AMR, []string{"email", "rcc"}) {
		t.Fatalf("email MFA session = %+v, %v", s, err)
	}
}

func enrollRecovery(t *testing.T, tenant *Tenant, session string, now time.Time) []string {
	t.Helper()
	enroll, err := tenant.BeginTOTP(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := totp.ParseURI(enroll.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := uri.Key.Code(now)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := tenant.ConfirmTOTP(ctx, enroll.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func TestDisablingEmailSignInInvalidatesEmailSession(t *testing.T) {
	for name, policy := range map[string]*TenantPolicy{"default": nil, "explicit": {}} {
		t.Run(name, func(t *testing.T) {
			m := &testMailer{}
			f := passwordlessFixture(t, m)
			tn, err := f.a.CreateTenant(ctx, "customer", TenantSettings{Passwordless: true, Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			proof := startEmailProof(t, tn, m, "alice@example.com", EmailSignUp, EmailCode)
			res, err := tn.SignUpEmail(ctx, proof)
			if err != nil {
				t.Fatal(err)
			}
			updated, err := tn.UpdateSettings(ctx, TenantSettings{Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			_, err = updated.Session(ctx, res.Session.Token)
			wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
		})
	}
}

func TestPasswordlessSignUpRunsSignInDecision(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Tenant = &TenantSettings{Passwordless: true}
		c.Hooks.BeforeSignIn = func(_ context.Context, attempt SignInAttempt) bool {
			if attempt.Subject == "" || attempt.Method != "email" {
				t.Fatalf("sign-in decision = %+v", attempt)
			}
			return false
		}
	})
	proof := startEmailProof(t, f.t, m, "alice@example.com", EmailSignUp, EmailCode)
	res, err := f.t.SignUpEmail(ctx, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if res != nil {
		t.Fatal("denied sign-in returned a result")
	}
}
