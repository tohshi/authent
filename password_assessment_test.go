package authent

import "testing"

func TestPasswordAssessmentMatchesSignUpPolicy(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Password.AllowLegacyUnscreened = false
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
