package authent

import (
	"errors"
	"testing"
)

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
