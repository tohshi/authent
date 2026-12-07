package authent

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/tohshi/authent/store"
)

var challengePassword = Password{Email: "alice@example.com", Password: pw}

func challengePolicy() *SignInChallengePolicy {
	return &SignInChallengePolicy{
		Name: "staff_check_v1",
		Begin: func(_ context.Context, a SignInChallengeAttempt) (*SignInChallengeData, error) {
			payload, err := json.Marshal(map[string]string{"request_id": a.ID})
			return &SignInChallengeData{Payload: payload, State: []byte("internal:" + a.ID)}, err
		},
		Verify: func(_ context.Context, a SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
			var id string
			err := json.Unmarshal(response, &id)
			return err == nil && id == a.ID && string(state) == "internal:"+a.ID, nil
		},
	}
}

func startChallenge(t *testing.T, tenant *Tenant, opts PasswordSignInOptions) (*Result, SignInChallengeResponse) {
	t.Helper()
	res, err := tenant.SignInPassword(ctx, challengePassword, opts)
	if err != nil || res.Next != StepSignInChallenge || res.Session != nil || res.Pending == "" ||
		res.Challenge == nil || res.Challenge.Name != "staff_check_v1" || len(res.Factors) != 0 {
		t.Fatalf("sign-in = %+v, %v", res, err)
	}
	var payload map[string]jsontext.Value
	if err := json.Unmarshal(res.Challenge.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	return res, SignInChallengeResponse{Response: payload["request_id"], Browser: opts}
}

func TestSignInChallengeContinuation(t *testing.T) {
	policy := challengePolicy()
	begin, verify := policy.Begin, policy.Verify
	var attempts []SignInChallengeAttempt
	var received []SignInChallengeAttempt
	policy.Begin = func(ctx context.Context, a SignInChallengeAttempt) (*SignInChallengeData, error) {
		attempts = append(attempts, a)
		return begin(ctx, a)
	}
	policy.Verify = func(ctx context.Context, a SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
		received = append(received, a)
		return verify(ctx, a, state, response)
	}
	f := newFixture(t, func(c *Config) { c.SignInChallenge = policy })
	sub, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword))
	if err != nil {
		t.Fatal(err)
	}
	other := f.createTenant(t, "elsewhere", TenantSettings{})
	f.obs.take()
	wrong := Password{Email: challengePassword.Email, Password: "wrong"}
	_, err = f.t.SignIn(ctx, wrong)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if len(attempts) != 0 {
		t.Fatal("Begin reached without a valid password")
	}
	f.obs.take()

	first, firstProof := startChallenge(t, f.t, PasswordSignInOptions{})
	second, secondProof := startChallenge(t, f.t, PasswordSignInOptions{})
	if first.Pending == second.Pending || attempts[0].ID == attempts[1].ID ||
		attempts[0].ID == first.Pending || !first.Challenge.ExpiresAt.Equal(f.clock.now().Add(5*time.Minute)) {
		t.Fatalf("attempts = %+v", attempts)
	}
	if sessions, err := f.t.Users().ListSessions(ctx, sub); err != nil || len(sessions) != 0 {
		t.Fatalf("pending sign-in created sessions: %v, %v", sessions, err)
	}
	var pendingEvents int
	for _, e := range f.obs.take() {
		if e.Op == OpSignIn && e.Outcome == OutcomePending && e.Subject == sub {
			pendingEvents++
		}
	}
	if pendingEvents != 2 {
		t.Fatalf("pending sign-in observations = %d", pendingEvents)
	}

	_, err = other.Continue(ctx, first.Pending, firstProof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	if len(received) != 0 {
		t.Fatal("cross-tenant request reached Verify")
	}
	_, err = f.t.Continue(ctx, second.Pending, firstProof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSignInChallenge)
	_, err = f.t.Continue(ctx, second.Pending, secondProof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// A separate Auth instance resumes via the shared store.
	replica, err := New(Config{
		Store: f.store, SignInChallenge: policy, argon2: cheap, now: f.clock.now,
		Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := replica.Default().Continue(ctx, first.Pending, firstProof)
	if err != nil || out.Next != StepDone || out.Session == nil {
		t.Fatalf("continuation = %+v, %v", out, err)
	}
	if !slices.Equal(received, []SignInChallengeAttempt{attempts[1], attempts[0]}) ||
		received[1].Tenant != f.t.ID() || received[1].Subject != sub || received[1].Method != "password" {
		t.Fatalf("Verify received %+v, Begin received %+v", received, attempts)
	}
	s, err := f.t.Session(ctx, out.Session.Token)
	if err != nil || s.Subject != sub || s.ACR != acrSingle || !slices.Equal(s.AMR, []string{"pwd"}) {
		t.Fatalf("session = %+v, %v", s, err)
	}
	_, err = f.t.Continue(ctx, first.Pending, firstProof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
}

func TestSignInChallengeExpiry(t *testing.T) {
	for _, duringVerify := range []bool{false, true} {
		t.Run(map[bool]string{false: "before verification", true: "during verification"}[duringVerify], func(t *testing.T) {
			policy := challengePolicy()
			var calls int
			var f *fixture
			verify := policy.Verify
			policy.Verify = func(ctx context.Context, a SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
				calls++
				f.clock.advance(pendingTTL)
				return verify(ctx, a, state, response)
			}
			f = newFixture(t, func(c *Config) { c.SignInChallenge = policy })
			if _, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword)); err != nil {
				t.Fatal(err)
			}
			res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
			wantCalls := 1
			if !duringVerify {
				f.clock.advance(pendingTTL)
				wantCalls = 0
			}
			out, err := f.t.Continue(ctx, res.Pending, proof)
			wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
			if out != nil || calls != wantCalls {
				t.Fatalf("expired continuation = %+v, Verify calls = %d", out, calls)
			}
		})
	}
}

func TestSignInChallengeConcurrentContinuation(t *testing.T) {
	policy := challengePolicy()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	verify := policy.Verify
	var calls atomic.Int32
	policy.Verify = func(ctx context.Context, a SignInChallengeAttempt, state []byte, response jsontext.Value) (bool, error) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		return verify(ctx, a, state, response)
	}
	f := newFixture(t, func(c *Config) { c.SignInChallenge = policy })
	sub, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword))
	if err != nil {
		t.Fatal(err)
	}
	res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
	first := make(chan error, 1)
	go func() {
		_, err := f.t.Continue(ctx, res.Pending, proof)
		first <- err
	}()
	select {
	case <-entered:
	case err := <-first:
		close(release)
		t.Fatalf("first continuation finished before Verify: %v", err)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("first continuation did not reach Verify")
	}
	second := make(chan error, 1)
	go func() {
		_, err := f.t.Continue(ctx, res.Pending, proof)
		second <- err
	}()
	select {
	case err := <-second:
		wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	case <-entered:
		t.Error("both requests reached Verify")
	case <-time.After(5 * time.Second):
		t.Error("racing continuation did not finish")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if sessions, err := f.t.Users().ListSessions(ctx, sub); err != nil || len(sessions) != 1 || calls.Load() != 1 {
		t.Fatalf("sessions = %v, Verify calls = %d, error = %v", sessions, calls.Load(), err)
	}
}

func TestSignInChallengePreservesMFA(t *testing.T) {
	policy := challengePolicy()
	enabled := false
	begin := policy.Begin
	policy.Begin = func(ctx context.Context, a SignInChallengeAttempt) (*SignInChallengeData, error) {
		if !enabled {
			return nil, nil
		}
		return begin(ctx, a)
	}
	f := newFixture(t, func(c *Config) {
		c.SignInChallenge = policy
		c.TOTP = &TOTPPolicy{}
		c.RememberDeviceKey = make([]byte, 32)
	})
	tenant := f.createTenant(t, "staff", TenantSettings{RememberDevice: true, AdaptiveMFA: AdaptiveMFAReportOnly})
	sub, session := provisionPasswordSession(t, tenant, challengePassword.Email)
	recovery := enrollRecovery(t, tenant, session.Token, f.clock.now())
	before, err := tenant.SignIn(ctx, challengePassword)
	if err != nil || before.Next != StepSecondFactor {
		t.Fatalf("sign-in = %+v, %v", before, err)
	}
	done, err := tenant.Continue(ctx, before.Pending, RecoveryCode(recovery[0]))
	if err != nil {
		t.Fatal(err)
	}
	device, _, err := tenant.RememberDevice(ctx, done.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	recognition, _, err := tenant.RecognizeBrowser(ctx, done.Session.Token)
	if err != nil {
		t.Fatal(err)
	}

	enabled = true
	proofs := PasswordSignInOptions{RememberedDeviceToken: device, BrowserRecognitionToken: recognition}
	for _, tc := range []struct {
		name       string
		mode       AdaptiveMFAMode
		requireMFA bool
		initial    PasswordSignInOptions
		resume     PasswordSignInOptions
		want       Step
	}{
		{"trusted browser", AdaptiveMFAEnforce, false, proofs, proofs, StepDone},
		{"device added at continuation", AdaptiveMFAReportOnly, false, PasswordSignInOptions{}, proofs, StepSecondFactor},
		{"recognition absent at continuation", AdaptiveMFAEnforce, false, proofs, PasswordSignInOptions{RememberedDeviceToken: device}, StepSecondFactor},
		{"tenant requires MFA", AdaptiveMFAEnforce, true, proofs, proofs, StepSecondFactor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := tenant.Settings()
			settings.AdaptiveMFA = tc.mode
			settings.Policy = &TenantPolicy{RequireMFA: &tc.requireMFA}
			if _, err := tenant.UpdateSettings(ctx, settings); err != nil {
				t.Fatal(err)
			}
			current, err := f.a.Tenant(ctx, tenant.ID())
			if err != nil {
				t.Fatal(err)
			}
			start, answer := startChallenge(t, current, tc.initial)
			answer.Browser = tc.resume
			out, err := current.Continue(ctx, start.Pending, answer)
			if err != nil || out.Next != tc.want || (out.Session != nil) != (tc.want == StepDone) {
				t.Fatalf("continuation = %+v, %v, want %s", out, err, tc.want)
			}
			if tc.requireMFA {
				_, err = current.Continue(ctx, start.Pending, RecoveryCode(recovery[1]))
				wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
				done, err := current.Continue(ctx, out.Pending, RecoveryCode(recovery[1]))
				if err != nil || done.Session == nil || done.Next != StepDone {
					t.Fatalf("second factor = %+v, %v", done, err)
				}
				s, err := current.Session(ctx, done.Session.Token)
				if err != nil || s.Subject != sub || s.ACR != acrMFA || !slices.Equal(s.AMR, []string{"pwd", "rcc"}) {
					t.Fatalf("MFA session = %+v, %v", s, err)
				}
			}
		})
	}
}

func TestSignInChallengeInvalidatedByAccountChanges(t *testing.T) {
	for _, change := range []struct {
		name string
		run  func(*fixture, string) error
	}{
		{"disabled", func(f *fixture, sub string) error { return f.t.Users().SetDisabled(ctx, sub, true) }},
		{"deleted", func(f *fixture, sub string) error { return f.t.Users().Delete(ctx, sub) }},
		{"password replaced", func(f *fixture, sub string) error {
			hash, err := f.t.policy.hasher.Hash(ctx, "another secure password")
			if err != nil {
				return err
			}
			return f.store.SetPassword(ctx, f.t.id, sub, hash)
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			policy := challengePolicy()
			policy.Verify = func(context.Context, SignInChallengeAttempt, []byte, jsontext.Value) (bool, error) {
				t.Error("Verify reached for an invalidated attempt")
				return true, nil
			}
			f := newFixture(t, func(c *Config) { c.SignInChallenge = policy })
			sub, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword))
			if err != nil {
				t.Fatal(err)
			}
			res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
			if err := change.run(f, sub); err != nil {
				t.Fatal(err)
			}
			out, err := f.t.Continue(ctx, res.Pending, proof)
			wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
			if out != nil {
				t.Fatalf("continuation returned %+v", out)
			}
		})
	}
}

func TestSignInChallengeConfiguration(t *testing.T) {
	password := &PasswordPolicy{Blocklist: []string{"test only blocked password"}}
	for _, label := range []string{"missing password", "missing pending store", "missing begin", "missing verify", "invalid name"} {
		t.Run(label, func(t *testing.T) {
			c := Config{Store: NewMemoryStore(), Password: password, SignInChallenge: challengePolicy(), argon2: cheap}
			switch label {
			case "missing password":
				c.Password = nil
			case "missing pending store":
				c.Ephemeral = struct{ store.Store }{Store: c.Store.Ephemeral()}
			case "missing begin":
				c.SignInChallenge.Begin = nil
			case "missing verify":
				c.SignInChallenge.Verify = nil
			case "invalid name":
				c.SignInChallenge.Name = "bad name"
			}
			if _, err := New(c); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestSignInChallengeVerifierError(t *testing.T) {
	failure := errors.New("external service unavailable")
	policy := challengePolicy()
	policy.Verify = func(context.Context, SignInChallengeAttempt, []byte, jsontext.Value) (bool, error) {
		return false, failure
	}
	f := newFixture(t, func(c *Config) { c.SignInChallenge = policy })
	if _, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword)); err != nil {
		t.Fatal(err)
	}
	res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
	out, err := f.t.Continue(ctx, res.Pending, proof)
	if out != nil || !errors.Is(err, failure) {
		t.Fatalf("continuation = %+v, %v", out, err)
	}
	_, err = f.t.Continue(ctx, res.Pending, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
}

func TestSignInChallengeBeforeMFAEnrollment(t *testing.T) {
	mailer := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.SignInChallenge = challengePolicy()
		c.TOTP = &TOTPPolicy{}
		c.Mailer = mailer
		c.Tenant = &TenantSettings{Policy: &TenantPolicy{RequireMFA: new(true)}}
	})
	if _, err := f.t.Users().Provision(ctx, ProvisionUser{Email: challengePassword.Email, Password: pw, EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
	if len(mailer.sent) != 0 {
		t.Fatal("enrollment mail sent before the challenge was verified")
	}
	out, err := f.t.Continue(ctx, res.Pending, proof)
	if err != nil || out.Next != StepEnrollFactor || out.Session != nil || !slices.Equal(out.Factors, []FactorKind{FactorTOTP}) {
		t.Fatalf("continuation = %+v, %v", out, err)
	}
	lastMail(t, mailer, MailMFAEnrollment)
}

func TestSignInChallengeAfterPasswordRehash(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.SignInChallenge = challengePolicy() })
	sub, err := f.t.Users().CreatePassword(ctx, SignUp(challengePassword))
	if err != nil {
		t.Fatal(err)
	}
	legacyHash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.t.Users().ImportPasswordHash(ctx, sub, string(legacyHash)); err != nil {
		t.Fatal(err)
	}
	res, proof := startChallenge(t, f.t, PasswordSignInOptions{})
	current, err := f.store.Password(ctx, f.t.id, sub)
	if err != nil || current == string(legacyHash) {
		t.Fatalf("password was not upgraded: %v", err)
	}
	done, err := f.t.Continue(ctx, res.Pending, proof)
	if err != nil || done.Session == nil {
		t.Fatalf("continuation after rehash = %+v, %v", done, err)
	}
}
