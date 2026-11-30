package authent

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
)

// countingTOTPStore counts the lookups of TOTP keys, one for each code
// that a step-up checks.
type countingTOTPStore struct {
	*MemoryStore
	lookups atomic.Int64
}

func (s *countingTOTPStore) TOTP(ctx context.Context, tenant, id string) (core.TOTP, error) {
	s.lookups.Add(1)
	return s.MemoryStore.TOTP(ctx, tenant, id)
}

// mfaSession enrolls TOTP for alice and returns its key and a session
// that passed it.
func mfaSession(t *testing.T, f *fixture) (totp.Key, string) {
	t.Helper()
	_, s := f.createPasswordSession(t, "alice@example.com")
	key := enrollTOTP(t, f, s.Token)
	res, err := f.t.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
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
	return key, done.Session.Token
}

// wrongCode returns a code that key does not accept now.
func wrongCode(t *testing.T, f *fixture, key totp.Key) TOTPCode {
	t.Helper()
	for _, c := range []string{"000000", "111111"} {
		if _, err := key.Verify(c, f.clock.now(), totp.DefaultSkew); err != nil {
			return TOTPCode(c)
		}
	}
	t.Fatal("no wrong code")
	return ""
}

func TestStepUpEndsSessionAfterFailedCodes(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	key, token := mfaSession(t, f)
	bad := wrongCode(t, f, key)
	for i := range MaxStepUpFailures - 1 {
		_, err := f.t.StepUp(ctx, token, bad)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidSecondFactor)
		if _, err := f.t.Session(ctx, token); err != nil {
			t.Fatalf("session after %d failures: %v", i+1, err)
		}
	}
	// A success resets the count.
	f.clock.advance(30 * time.Second)
	code, err := key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.t.StepUp(ctx, token, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	token = res.Session.Token
	bad = wrongCode(t, f, key)
	for range MaxStepUpFailures - 1 {
		_, err := f.t.StepUp(ctx, token, bad)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidSecondFactor)
	}
	_, err = f.t.StepUp(ctx, token, RecoveryCode("AAAAA-AAAAA"))
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	if _, err := f.t.Session(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session after the last failure: %v", err)
	}
	f.clock.advance(30 * time.Second)
	code, err = key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.t.StepUp(ctx, token, TOTPCode(code))
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
}

func TestStepUpCountsConcurrentAttempts(t *testing.T) {
	st := &countingTOTPStore{MemoryStore: NewMemoryStore()}
	f := newFixture(t, func(c *Config) {
		c.TOTP = &TOTPPolicy{}
		c.Store = st
	})
	key, token := mfaSession(t, f)
	bad := wrongCode(t, f, key)
	before := st.lookups.Load()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, err := f.t.StepUp(ctx, token, bad)
			if !errors.Is(err, ErrUnauthenticated) && !errors.Is(err, ErrRateLimited) {
				t.Errorf("concurrent step-up: %v", err)
			}
		})
	}
	wg.Wait()
	if n := st.lookups.Load() - before; n > MaxStepUpFailures {
		t.Fatalf("checked %d codes, want at most %d", n, MaxStepUpFailures)
	}
	if _, err := f.t.Session(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("session after concurrent failures: %v", err)
	}
}

func TestPasswordStepUpRotatesSession(t *testing.T) {
	f := newFixture(t, nil)
	_, first := f.createPasswordSession(t, "alice@example.com")
	_, _ = f.createPasswordSession(t, "bob@example.com")
	_, err := f.t.StepUp(ctx, first.Token, Password{Email: "bob@example.com", Password: pw})
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("other account: %v", err)
	}
	if _, err := f.t.Session(ctx, first.Token); err != nil {
		t.Fatalf("failed step-up changed session: %v", err)
	}
	res, err := f.t.StepUp(ctx, first.Token, Password{Email: "alice@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	if res.Session == nil || res.Session.Token == first.Token {
		t.Fatal("session token was not rotated")
	}
	if _, err := f.t.Session(ctx, first.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("old token: %v", err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.AMR) != 1 || s.AMR[0] != "pwd" {
		t.Fatalf("AMR = %v", s.AMR)
	}
	if !res.Session.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatal("step-up extended absolute expiry")
	}
}
