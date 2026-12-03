package authent

import (
	"context"
	"errors"
	"testing"

	"github.com/tohshi/authent/internal/core"
)

func TestLazyPasswordMigration(t *testing.T) {
	const legacy = "old"
	var calls int
	f := newFixture(t, func(c *Config) {
		c.Hooks.MigratePassword = func(_ context.Context, tenant string, in Password) (LegacyAccount, error) {
			calls++
			if tenant != DefaultTenantID {
				t.Errorf("legacy verifier tenant = %q", tenant)
			}
			if in.Email == "error@example.com" {
				return LegacyAccount{Valid: true}, errors.New("legacy unavailable")
			}
			return LegacyAccount{Valid: in.Password == legacy, EmailVerified: true}, nil
		}
	})
	id, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "local@example.com", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	in := Password{Email: "Legacy@Example.com", Password: legacy}
	for range 2 {
		res, err := f.t.SignIn(ctx, in)
		if err != nil || res == nil || res.Session == nil {
			t.Fatalf("legacy sign-in = %+v, %v", res, err)
		}
	}
	migrated, hash, err := f.store.PasswordByEmail(ctx, f.t.id, "legacy@example.com")
	if err != nil || !migrated.EmailVerified || f.a.hasher.Verify(ctx, legacy, hash) != nil {
		t.Fatalf("migrated identity or hash is invalid: %+v, %v", migrated, err)
	}
	if calls != 1 {
		t.Errorf("legacy verifier called %d times on successful sign-ins", calls)
	}
	for _, email := range []string{"local@example.com", "error@example.com"} {
		_, err := f.t.SignIn(ctx, Password{Email: email, Password: legacy})
		wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	}
	if _, err := f.store.IdentityByEmail(ctx, f.t.id, "error@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("legacy verifier error created a user: %v", err)
	}
	if _, err := f.t.SignIn(ctx, Password{Email: "local@example.com", Password: pw}); err != nil {
		t.Fatalf("local password stopped working: %v", err)
	}
	if err := f.t.Users().SetDisabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.SignIn(ctx, Password{Email: "local@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if calls != 3 {
		t.Errorf("legacy verifier called %d times, want 3", calls)
	}
}

func TestLazyPasswordMigrationRespectsEmailVerification(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Mailer = &testMailer{}
		c.Hooks.MigratePassword = func(context.Context, string, Password) (LegacyAccount, error) {
			return LegacyAccount{Valid: true}, nil
		}
	})
	res, err := f.t.SignIn(ctx, Password{Email: "unverified@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeEmailNotVerified)
	if res != nil {
		t.Fatalf("unverified legacy credentials issued a result: %+v", res)
	}
	id, _, err := f.store.PasswordByEmail(ctx, f.t.id, "unverified@example.com")
	if err != nil || id.EmailVerified {
		t.Fatalf("legacy verification was elevated: %+v, %v", id, err)
	}
}

func TestLazyPasswordMigrationRunsSignUpDecision(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Hooks.MigratePassword = func(context.Context, string, Password) (LegacyAccount, error) {
			return LegacyAccount{Valid: true, EmailVerified: true}, nil
		}
		c.Hooks.BeforeSignUp = func(_ context.Context, user NewUser) bool {
			if user.Email != "legacy@example.com" || !user.EmailVerified {
				t.Fatalf("sign-up decision = %+v", user)
			}
			return false
		}
	})
	_, err := f.t.SignIn(ctx, Password{Email: "Legacy@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if _, err := f.store.IdentityByEmail(ctx, f.t.ID(), "legacy@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("identity after denied sign-up: %v", err)
	}
}
