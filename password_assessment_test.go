package authent

import (
	"context"
	"testing"
)

func TestPasswordAssessmentMatchesSignUpPolicy(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Password.Blocklist = []string{"café blocklisted"}
		c.Password.Breaches = breaches{"breached password": true}
		c.Mailer = &testMailer{}
	})
	for _, tc := range []struct {
		password string
		want     Code
	}{
		{"short", CodePasswordTooShort},
		{"cafe\u0301 blocklisted", CodePasswordBlocked},
		{"breached password", CodePasswordBreached},
		{"valid unique password", ""},
	} {
		assessment, err := f.t.AssessPassword(ctx, tc.password)
		if err != nil || assessment.Reason != tc.want || assessment.Accepted != (tc.want == "") {
			t.Fatalf("AssessPassword(%q) = %+v, %v", tc.password, assessment, err)
		}
		_, err = f.t.SignUp(ctx, SignUp{Email: "new@example.com", Password: tc.password})
		if tc.want != "" {
			wantReject(t, err, ErrInvalidInput, tc.want)
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPasswordPolicyRequiresScreening(t *testing.T) {
	_, err := New(Config{Store: NewMemoryStore(), Password: &PasswordPolicy{}})
	if err == nil {
		t.Fatal("empty password policy unexpectedly accepted")
	}
}

func TestContextualPasswordAssessment(t *testing.T) {
	var events []Event
	f := newFixture(t, func(c *Config) {
		c.Mailer = &testMailer{}
		c.Observer = ObserverFunc(func(_ context.Context, e Event) { events = append(events, e) })
		c.Password.Context = func(email string) PasswordContext {
			return PasswordContext{
				Blocklist: []string{"company " + email},
				Advisory:  []string{"service plus " + email},
			}
		}
	})
	const email = "alice@example.com"
	const blocked = "company " + email
	result, err := f.t.AssessPasswordForEmail(ctx, email, blocked)
	if err != nil || result.Accepted || result.Reason != CodePasswordBlocked {
		t.Fatalf("blocked assessment = %+v, %v", result, err)
	}
	_, err = f.t.SignUp(ctx, SignUp{Email: email, Password: blocked})
	wantReject(t, err, ErrInvalidInput, CodePasswordBlocked)
	result, err = f.t.AssessPasswordForEmail(ctx, email, "service plus "+email)
	if err != nil || !result.Accepted || result.Advisory != CodePasswordContextual {
		t.Fatalf("advisory assessment = %+v, %v", result, err)
	}
	if e := events[len(events)-1]; e.Op != OpAssessPassword || e.Subject != "" || e.Advisory != CodePasswordContextual {
		t.Fatalf("assessment event = %+v", e)
	}
}

func TestPasswordHistoryOnChangeAndReset(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Password.History = 1
	})
	const email = "alice@example.com"
	_, s := verifiedSession(t, f, m, email)
	err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: pw})
	wantReject(t, err, ErrInvalidInput, CodePasswordReused)
	if err := f.t.ChangePassword(ctx, s.Token, PasswordChange{Current: pw, New: newPW}); err != nil {
		t.Fatal(err)
	}
	if err := f.t.RequestPasswordReset(ctx, email); err != nil {
		t.Fatal(err)
	}
	token := m.sent[len(m.sent)-1].Token
	_, err = f.t.ResetPassword(ctx, token, pw)
	wantReject(t, err, ErrInvalidInput, CodePasswordReused)
	if _, err := f.t.ResetPassword(ctx, token, "third distinct passphrase"); err != nil {
		t.Fatalf("valid reset after reuse: %v", err)
	}
}

func TestCompromisedPasswordRequiresReset(t *testing.T) {
	m := &testMailer{}
	checker := breaches{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.Password.Breaches = checker
		c.Password.ResetCompromised = true
	})
	const email = "alice@example.com"
	_, s := verifiedSession(t, f, m, email)
	checker[pw] = true
	_, err := f.t.SignIn(ctx, Password{Email: email, Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	wantSessionValid(t, f, s.Token, false)
	delete(checker, pw)
	_, err = f.t.SignIn(ctx, Password{Email: email, Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if err := f.t.RequestPasswordReset(ctx, email); err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.ResetPassword(ctx, m.sent[len(m.sent)-1].Token, newPW); err != nil {
		t.Fatal(err)
	}
}
