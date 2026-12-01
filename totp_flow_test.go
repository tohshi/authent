package authent

import (
	"encoding/base32"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/totp"
)

func TestTOTPContinueAndRecovery(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	_, initial := f.createPasswordSession(t, "alice@example.com")
	enrollment, err := f.t.BeginTOTP(ctx, initial.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enrollment.URI, "otpauth://totp/") {
		t.Fatal(enrollment.URI)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	key := totp.Key{Secret: secret, Algorithm: totp.SHA1, Digits: 6, Period: 30 * time.Second}
	code, err := key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := f.t.ConfirmTOTP(ctx, enrollment.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 {
		t.Fatalf("recovery codes = %d", len(codes))
	}
	withoutMFA, err := New(Config{Store: f.store, Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}}, argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withoutMFA.Default().SignIn(ctx, Password{Email: "alice@example.com", Password: pw}); err == nil || errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("disabled MFA bypass: %v", err)
	}
	if _, err := f.t.ConfirmTOTP(ctx, enrollment.Pending, code); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("replayed enrollment: %v", err)
	}
	result, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if result.Next != StepSecondFactor || result.Session != nil || result.Pending == "" {
		t.Fatalf("first step: %+v", result)
	}
	if _, err := f.t.Continue(ctx, result.Pending, TOTPCode(code)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("reused confirmation code: %v", err)
	}
	result, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(30 * time.Second)
	code, err = key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	done, err := f.t.Continue(ctx, result.Pending, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.t.Session(ctx, done.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.AMR) != 2 || s.AMR[0] != "pwd" || s.AMR[1] != "otp" {
		t.Fatalf("AMR = %v", s.AMR)
	}
	if s.ACR != "urn:authent:acr:mfa" {
		t.Fatalf("ACR = %s", s.ACR)
	}
	f.clock.advance(30 * time.Second)
	stepCode, err := key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	stepped, err := f.t.StepUp(ctx, done.Session.Token, TOTPCode(stepCode))
	if err != nil {
		t.Fatal(err)
	}
	if stepped.Session.Token == done.Session.Token {
		t.Fatal("TOTP step-up did not rotate token")
	}
	if _, err := f.t.Session(ctx, done.Session.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old step-up token: %v", err)
	}
	result, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	done, err = f.t.Continue(ctx, result.Pending, RecoveryCode(codes[0]))
	if err != nil {
		t.Fatal(err)
	}
	if done.Session == nil {
		t.Fatal("missing recovery session")
	}
	result, err = f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.Continue(ctx, result.Pending, RecoveryCode(codes[0])); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("replayed recovery code: %v", err)
	}
}
