package sqlstore_test

import (
	"bytes"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/sqlstore"
)

// TestTenants runs the flows of two tenants on one database, with an
// application users table that holds the users of both.
func TestTenants(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		s := e.store(t, sqlstore.Config{Users: e.appUsers(t)})
		secrets, err := authent.AESGCM(authent.Key{ID: "k1", Bytes: bytes.Repeat([]byte{7}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		a, err := authent.New(authent.Config{Store: s, Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Secrets: secrets, TOTP: &authent.TOTPPolicy{}})
		if err != nil {
			t.Fatal(err)
		}
		acme, err := a.CreateTenant(ctx, "acme", authent.TenantSettings{Name: "Acme", Domain: "acme.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.CreateTenant(ctx, "other", authent.TenantSettings{Domain: "ACME.example.com"}); authent.CodeOf(err) != authent.CodeDomainInUse {
			t.Fatalf("CreateTenant with a taken domain: err = %v", err)
		}
		if _, err := a.CreateTenant(ctx, "acme", authent.TenantSettings{}); authent.CodeOf(err) != authent.CodeTenantExists {
			t.Fatalf("CreateTenant with a taken ID: err = %v", err)
		}
		globex, err := a.CreateTenant(ctx, "globex", authent.TenantSettings{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := a.TenantByDomain(ctx, "acme.example.com"); err != nil || got.ID() != "acme" || got.Settings().Name != "Acme" {
			t.Fatalf("TenantByDomain = %v, %v", got, err)
		}

		subjects := map[string]string{}
		for _, tn := range []*authent.Tenant{acme, globex} {
			if _, err := tn.Users().CreatePassword(ctx, authent.SignUp{Email: "alice@example.com", Password: pw}); err != nil {
				t.Fatalf("CreatePassword(%s): %v", tn.ID(), err)
			}
			subjects[tn.ID()] = signIn(t, tn, "alice@example.com", pw).Subject
		}
		if subjects["acme"] == subjects["globex"] {
			t.Fatal("the same email is the same user in two tenants")
		}

		// TOTP keys are sealed by authent before they reach the database.
		res, err := acme.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw})
		if err != nil {
			t.Fatal(err)
		}
		enrollment, err := acme.BeginTOTP(ctx, res.Session.Token)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment.Secret)
		if err != nil {
			t.Fatal(err)
		}
		e.wantNoSecret(t, "pending", secret)
		code, err := totp.Key{Secret: secret, Algorithm: totp.SHA1, Digits: 6, Period: 30 * time.Second}.Code(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acme.ConfirmTOTP(ctx, enrollment.Pending, code); err != nil {
			t.Fatal(err)
		}
		e.wantNoSecret(t, "totp", secret)
		res, err = acme.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw})
		if err != nil || res.Next != authent.StepSecondFactor {
			t.Fatalf("SignIn after enrollment = %+v, %v", res, err)
		}
		if res, err := globex.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw}); err != nil || res.Next != authent.StepDone {
			t.Fatalf("SignIn of the other tenant = %+v, %v", res, err)
		}

		// A disabled tenant stays stored and can be enabled again.
		st := acme.Settings()
		st.Disabled = true
		if _, err := acme.UpdateSettings(ctx, st); err != nil {
			t.Fatal(err)
		}
		loaded, err := a.Tenant(ctx, "acme")
		if err != nil || !loaded.Settings().Disabled {
			t.Fatalf("Tenant after disabling = %+v, %v", loaded, err)
		}
		if _, err := loaded.SignIn(ctx, authent.Password{Email: "alice@example.com", Password: pw}); authent.CodeOf(err) != authent.CodeTenantDisabled {
			t.Errorf("SignIn of a disabled tenant: err = %v", err)
		}
		st.Disabled = false
		if _, err := loaded.UpdateSettings(ctx, st); err != nil {
			t.Fatalf("UpdateSettings with the same domain: %v", err)
		}
		if err := s.Check(ctx); err != nil {
			t.Errorf("Check: %v", err)
		}
	})
}

// wantNoSecret fails if a row of table contains secret in the clear.
func (e *env) wantNoSecret(t *testing.T, table string, secret []byte) {
	t.Helper()
	col := map[string]string{"pending": "data", "totp": "secret"}[table]
	rows, err := e.db.QueryContext(ctx, strings.ReplaceAll("SELECT "+col+" FROM @"+table, "@", e.prefix))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		n++
		if bytes.Contains(raw, secret) || bytes.Contains(raw, []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))) {
			t.Errorf("%s holds the TOTP key in the clear", table)
		}
	}
	if err := rows.Err(); err != nil || n == 0 {
		t.Fatalf("%s: %d rows, %v", table, n, err)
	}
}

func TestTenantPolicyRoundTrip(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		e := newEnv(t, b)
		config := authent.Config{Store: e.store(t, sqlstore.Config{}), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}}
		a, err := authent.New(config)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := a.CreateTenant(ctx, "policy", authent.TenantSettings{
			Domain: "policy.example.com",
			Policy: &authent.TenantPolicy{PasswordSignUp: new(false), PasswordMinLength: 20, PasswordMaxLength: 64},
		})
		if err != nil {
			t.Fatal(err)
		}
		settings := stored.Settings()
		settings.Policy.AccessTokenTTL = 90 * time.Second
		if _, err := stored.UpdateSettings(ctx, settings); err != nil {
			t.Fatal(err)
		}
		reopened, err := authent.New(config)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := reopened.TenantByDomain(ctx, stored.Settings().Domain)
		if err != nil {
			t.Fatal(err)
		}
		got := loaded.Settings().Policy
		if got == nil || got.PasswordSignUp == nil || *got.PasswordSignUp || got.PasswordMinLength != 20 ||
			got.PasswordMaxLength != 64 || got.AccessTokenTTL != 90*time.Second || got.RefreshEnabled != nil {
			t.Fatalf("reopened policy = %+v", got)
		}
		in := authent.SignUp{Email: "alice@example.com", Password: "short passphrase"}
		if _, err := loaded.Users().CreatePassword(ctx, in); authent.CodeOf(err) != authent.CodePasswordTooShort {
			t.Fatalf("provision under stricter policy = %v", err)
		}
		if _, err := reopened.Default().Users().CreatePassword(ctx, in); err != nil {
			t.Fatalf("provision under inherited policy: %v", err)
		}
	})
}
