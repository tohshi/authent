package authent

import (
	"context"
	"encoding/base32"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthntest"
)

func (f *fixture) createTenant(t *testing.T, id string, s TenantSettings) *Tenant {
	t.Helper()
	tn, err := f.a.CreateTenant(ctx, id, s)
	if err != nil {
		t.Fatalf("CreateTenant(%s): %v", id, err)
	}
	if tn.ID() != id {
		t.Fatalf("CreateTenant(%s) returned tenant %s", id, tn.ID())
	}
	return tn
}

func provisionPasswordSession(t *testing.T, tn *Tenant, email string) (string, *IssuedSession) {
	t.Helper()
	id, err := tn.Users().CreatePassword(ctx, SignUp{Email: email, Password: pw})
	if err != nil {
		t.Fatalf("CreatePassword(%s, %s): %v", tn.ID(), email, err)
	}
	res, err := tn.SignIn(ctx, Password{Email: email, Password: pw})
	if err != nil {
		t.Fatalf("SignIn(%s, %s): %v", tn.ID(), email, err)
	}
	if res.Next != StepDone || res.Session == nil || res.Session.Token == "" {
		t.Fatalf("SignIn(%s, %s) = %+v", tn.ID(), email, res)
	}
	return id, res.Session
}

func TestCreateAndLoadTenant(t *testing.T) {
	f := newFixture(t, nil)
	settings := TenantSettings{
		Name:    "Acme Corp",
		Domain:  "Acme.Example.COM",
		Issuer:  "https://acme.example.com/oidc",
		Origins: []string{"https://acme.example.com"},
		Session: SessionPolicy{IdleTimeout: time.Hour},
	}
	created := f.createTenant(t, "acme", settings)
	want := settings
	want.Domain, want.RPID = "acme.example.com", "acme.example.com"
	if got := created.Settings(); !equalSettings(got, want) {
		t.Errorf("Settings() = %+v, want %+v", got, want)
	}
	if got := f.obs.take(); len(got) != 0 {
		t.Errorf("events = %+v", got)
	}

	for _, load := range []func() (*Tenant, error){
		func() (*Tenant, error) { return f.a.Tenant(ctx, "acme") },
		func() (*Tenant, error) { return f.a.TenantByDomain(ctx, "acme.example.com") },
		func() (*Tenant, error) { return f.a.TenantByDomain(ctx, "ACME.example.com") },
	} {
		tn, err := load()
		if err != nil {
			t.Fatal(err)
		}
		if tn.ID() != "acme" || !equalSettings(tn.Settings(), want) {
			t.Errorf("loaded %s with %+v, want acme with %+v", tn.ID(), tn.Settings(), want)
		}
	}
	if tn, err := f.a.Tenant(ctx, DefaultTenantID); err != nil || tn != f.a.Default() {
		t.Errorf("Tenant(default) = %v, %v, want Default()", tn, err)
	}

	for _, id := range []string{"unknown", "", "Acme", "acme/x", strings.Repeat("a", 65)} {
		_, err := f.a.Tenant(ctx, id)
		wantReject(t, err, ErrNotFound, CodeTenantNotFound)
	}
	for _, d := range []string{"other.example.com", "", "bad host", "example.com"} {
		_, err := f.a.TenantByDomain(ctx, d)
		wantReject(t, err, ErrNotFound, CodeTenantNotFound)
	}

	// A tenant's sessions follow its own policy.
	_, s := provisionPasswordSession(t, created, "alice@example.com")
	f.clock.advance(45 * time.Minute)
	if _, err := created.Session(ctx, s.Token); err != nil {
		t.Errorf("session after 45 idle minutes with a one-hour idle timeout: %v", err)
	}
}

func equalSettings(a, b TenantSettings) bool {
	return a.Name == b.Name && a.Domain == b.Domain && a.Issuer == b.Issuer && slices.Equal(a.Origins, b.Origins) &&
		a.RPID == b.RPID && a.Session == b.Session && a.Disabled == b.Disabled
}

func TestCreateTenantRejections(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Tenant = &TenantSettings{Domain: "example.com"} })
	f.createTenant(t, "acme", TenantSettings{Domain: "acme.example.com"})
	for _, tc := range []struct {
		id   string
		s    TenantSettings
		kind error
		code Code
	}{
		{"acme", TenantSettings{}, ErrConflict, CodeTenantExists},
		{"other", TenantSettings{Domain: "ACME.example.com"}, ErrConflict, CodeDomainInUse},
		{"other", TenantSettings{Domain: "example.com"}, ErrConflict, CodeDomainInUse},
		{DefaultTenantID, TenantSettings{}, ErrInvalidInput, CodeInvalidTenantID},
		{"", TenantSettings{}, ErrInvalidInput, CodeInvalidTenantID},
		{"Acme", TenantSettings{}, ErrInvalidInput, CodeInvalidTenantID},
		{"a.b", TenantSettings{}, ErrInvalidInput, CodeInvalidTenantID},
		{strings.Repeat("a", 65), TenantSettings{}, ErrInvalidInput, CodeInvalidTenantID},
		{"other", TenantSettings{Name: "bad\nname"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Name: strings.Repeat("n", 201)}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Domain: "bad_domain.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Domain: "-bad.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Issuer: "http://example.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Issuer: "https://example.com?x=1"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Issuer: "https://example.com#x"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Issuer: "example.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Origins: []string{"http://example.com"}}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Origins: []string{"https://a.example.com", "https://b.example.org"}}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Origins: []string{"https://example.com"}, RPID: "other.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{RPID: "example.com"}, ErrInvalidInput, CodeInvalidTenantSettings},
		{"other", TenantSettings{Session: SessionPolicy{AbsoluteTimeout: -time.Second}}, ErrInvalidInput, CodeInvalidTenantSettings},
	} {
		_, err := f.a.CreateTenant(ctx, tc.id, tc.s)
		if !errors.Is(err, tc.kind) || CodeOf(err) != tc.code {
			t.Errorf("CreateTenant(%q, %+v): err = %v, want %s", tc.id, tc.s, err, tc.code)
		}
	}
	if _, err := f.a.Tenant(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a rejected tenant was stored: %v", err)
	}

	// Accepted forms are normalized.
	tn := f.createTenant(t, "idn", TenantSettings{Domain: "Bücher.example", Issuer: "http://localhost:8080"})
	if got := tn.Settings().Domain; got != "xn--bcher-kva.example" {
		t.Errorf("Domain = %q", got)
	}
	if _, err := f.a.TenantByDomain(ctx, "bücher.example"); err != nil {
		t.Errorf("TenantByDomain(U-label): %v", err)
	}
}

func TestNewRejectsBadDefaultTenant(t *testing.T) {
	for name, s := range map[string]TenantSettings{
		"bad domain": {Domain: "a b"},
		"bad origin": {Origins: []string{"ftp://example.com"}},
		"bad issuer": {Issuer: "http://example.com"},
	} {
		if _, err := New(Config{Store: NewMemoryStore(), Tenant: &s}); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
	if _, err := New(Config{Store: NewMemoryStore(), TOTP: &TOTPPolicy{}}); err == nil {
		t.Error("New with TOTP but without Secrets succeeded")
	}
}

// TestTenantIsolation checks that users, credentials and sessions of one
// tenant mean nothing in another, even for the same email address.
func TestTenantIsolation(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) { c.Mailer = m })
	a := f.createTenant(t, "tenant-a", TenantSettings{})
	b := f.createTenant(t, "tenant-b", TenantSettings{})

	res, err := a.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepVerifyEmail {
		t.Fatalf("SignUp(a) = %+v, %v", res, err)
	}
	if got := m.sent[len(m.sent)-1]; got.Tenant != "tenant-a" || got.Kind != MailVerifyEmail {
		t.Fatalf("mail = %+v, want a verification of tenant-a", got)
	}
	verify := m.sent[len(m.sent)-1].Token
	err = b.VerifyEmail(ctx, verify)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
	if err := a.VerifyEmail(ctx, verify); err != nil {
		t.Fatalf("VerifyEmail(a): %v", err)
	}
	aliceA, sA := signInTo(t, a)

	// The same address is nobody in b, and a different person once it
	// signs up there.
	_, err = b.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	_, err = b.Session(ctx, sA.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	_, err = f.t.Session(ctx, sA.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	sent := len(m.sent)
	if err := b.RequestPasswordReset(ctx, "alice@example.com"); err != nil || len(m.sent) != sent {
		t.Fatalf("RequestPasswordReset(b) = %v, sent %d mails", err, len(m.sent)-sent)
	}
	err = b.Users().ImportPasswordHash(ctx, aliceA, "$2a$04$abcdefghijklmnopqrstuuSIN8F7vfAIh1e5xSShCgqD7Ttv2hGWS")
	wantReject(t, err, ErrNotFound, CodeUserNotFound)

	if _, err := b.SignUp(ctx, SignUp{Email: "alice@example.com", Password: "another correct horse battery staple"}); err != nil {
		t.Fatalf("SignUp(b) with a's email: %v", err)
	}
	if err := b.VerifyEmail(ctx, m.sent[len(m.sent)-1].Token); err != nil {
		t.Fatal(err)
	}
	res, err = b.SignIn(ctx, Password{Email: "alice@example.com", Password: "another correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	sB, err := b.Session(ctx, res.Session.Token)
	if err != nil || sB.Subject == aliceA || sB.Tenant != "tenant-b" {
		t.Fatalf("Session(b) = %+v, %v", sB, err)
	}
	_, err = a.Session(ctx, res.Session.Token)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
	_, err = a.SignIn(ctx, Password{Email: "alice@example.com", Password: "another correct horse battery staple"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	// Signing out of b with a's token leaves a's session alone.
	if err := b.SignOut(ctx, sA.Token); err != nil {
		t.Fatal(err)
	}
	if s, err := a.Session(ctx, sA.Token); err != nil || s.Subject != aliceA {
		t.Fatalf("Session(a) after SignOut(b) = %+v, %v", s, err)
	}

	// A reset token of a resets nothing in b.
	if err := a.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	_, err = b.ResetPassword(ctx, m.sent[len(m.sent)-1].Token, "a third correct horse battery staple")
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
}

func signInTo(t *testing.T, tn *Tenant) (string, *IssuedSession) {
	t.Helper()
	res, err := tn.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepDone {
		t.Fatalf("SignIn(%s) = %+v, %v", tn.ID(), res, err)
	}
	s, err := tn.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s.Subject, res.Session
}

func TestDisabledTenant(t *testing.T) {
	m := &testMailer{}
	f := newFixture(t, func(c *Config) {
		c.Mailer = m
		c.TOTP = &TOTPPolicy{}
		passkeyConfig(c)
	})
	settings := TenantSettings{Origins: []string{"https://example.com"}}
	tn := f.createTenant(t, "acme", settings)
	if _, err := tn.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := tn.VerifyEmail(ctx, m.sent[0].Token); err != nil {
		t.Fatal(err)
	}
	alice, s := signInTo(t, tn)
	if err := tn.RequestPasswordReset(ctx, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	reset := m.sent[len(m.sent)-1].Token

	settings.Disabled = true
	disabled, err := tn.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	if !disabled.Settings().Disabled || tn.Settings().Disabled {
		t.Fatalf("UpdateSettings changed the old handle or not the new one")
	}
	loaded, err := f.a.Tenant(ctx, "acme")
	if err != nil {
		t.Fatalf("Tenant(disabled): %v", err)
	}
	f.obs.take()
	for name, call := range map[string]func(*Tenant) error{
		"SignUp": func(tn *Tenant) error {
			_, err := tn.SignUp(ctx, SignUp{Email: "bob@example.com", Password: pw})
			return err
		},
		"SignIn": func(tn *Tenant) error {
			_, err := tn.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
			return err
		},
		"Session": func(tn *Tenant) error { _, err := tn.Session(ctx, s.Token); return err },
		"StepUp": func(tn *Tenant) error {
			_, err := tn.StepUp(ctx, s.Token, Password{Email: "alice@example.com", Password: pw})
			return err
		},
		"Continue":                 func(tn *Tenant) error { _, err := tn.Continue(ctx, "pending", TOTPCode("123456")); return err },
		"BeginTOTP":                func(tn *Tenant) error { _, err := tn.BeginTOTP(ctx, s.Token); return err },
		"ConfirmTOTP":              func(tn *Tenant) error { _, err := tn.ConfirmTOTP(ctx, "pending", "123456"); return err },
		"BeginPasskeyRegistration": func(tn *Tenant) error { _, err := tn.BeginPasskeyRegistration(ctx, s.Token); return err },
		"FinishPasskeyRegistration": func(tn *Tenant) error {
			return tn.FinishPasskeyRegistration(ctx, "pending", nil, "")
		},
		"PasskeyOptions":           func(tn *Tenant) error { _, err := tn.PasskeyOptions(ctx, PasskeyOptionsRequest{}); return err },
		"RequestPasswordReset":     func(tn *Tenant) error { return tn.RequestPasswordReset(ctx, "alice@example.com") },
		"RequestEmailVerification": func(tn *Tenant) error { return tn.RequestEmailVerification(ctx, "alice@example.com") },
		"ResetPassword": func(tn *Tenant) error {
			_, err := tn.ResetPassword(ctx, reset, "another correct horse battery staple")
			return err
		},
		"VerifyEmail": func(tn *Tenant) error { return tn.VerifyEmail(ctx, reset) },
	} {
		for _, h := range []*Tenant{disabled, loaded} {
			if err := call(h); !errors.Is(err, ErrForbidden) || CodeOf(err) != CodeTenantDisabled {
				t.Errorf("%s of a disabled tenant: err = %v, want %s", name, err, CodeTenantDisabled)
			}
		}
	}
	for _, e := range f.obs.take() {
		if e.Tenant != "acme" || e.Outcome != OutcomeRejected || e.Code != CodeTenantDisabled {
			t.Errorf("event %+v", e)
		}
	}

	// Enabling the tenant again restores what was there.
	settings.Disabled = false
	enabled, err := disabled.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := enabled.Session(ctx, s.Token); err != nil || got.Subject != alice {
		t.Fatalf("Session after enabling = %+v, %v", got, err)
	}
	if _, err := enabled.ResetPassword(ctx, reset, "another correct horse battery staple"); err != nil {
		t.Fatalf("ResetPassword after enabling: %v", err)
	}
}

type missingTenantStore struct {
	Store
	deleted string
}

func (s *missingTenantStore) UpdateTenant(ctx context.Context, tenant core.Tenant) error {
	if tenant.ID == s.deleted {
		return core.ErrNotFound
	}
	return s.Store.UpdateTenant(ctx, tenant)
}

func TestUpdateSettings(t *testing.T) {
	s := &missingTenantStore{}
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Domain: "example.com"}
		s.Store = c.Store
		c.Store = s
	})
	_, err := f.t.UpdateSettings(ctx, TenantSettings{})
	wantReject(t, err, ErrInvalidInput, CodeDefaultTenant)

	a := f.createTenant(t, "tenant-a", TenantSettings{Domain: "a.example.com"})
	b := f.createTenant(t, "tenant-b", TenantSettings{Domain: "b.example.com"})
	_, err = b.UpdateSettings(ctx, TenantSettings{Domain: "a.example.com"})
	wantReject(t, err, ErrConflict, CodeDomainInUse)
	_, err = b.UpdateSettings(ctx, TenantSettings{Domain: "example.com"})
	wantReject(t, err, ErrConflict, CodeDomainInUse)
	_, err = b.UpdateSettings(ctx, TenantSettings{Domain: "bad domain"})
	wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)

	updated, err := a.UpdateSettings(ctx, TenantSettings{Name: "A", Domain: "new.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got := updated.Settings(); got.Name != "A" || got.Domain != "new.example.com" {
		t.Errorf("Settings() = %+v", got)
	}
	if _, err := f.a.TenantByDomain(ctx, "a.example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("TenantByDomain(old domain): err = %v", err)
	}
	if tn, err := f.a.TenantByDomain(ctx, "new.example.com"); err != nil || tn.ID() != "tenant-a" {
		t.Errorf("TenantByDomain(new domain) = %v, %v", tn, err)
	}
	if tn, err := f.a.TenantByDomain(ctx, "example.com"); err != nil || tn != f.a.Default() {
		t.Errorf("TenantByDomain(default domain) = %v, %v", tn, err)
	}

	// A tenant that is gone from the store cannot be updated.
	s.deleted = b.ID()
	_, err = b.UpdateSettings(ctx, TenantSettings{})
	wantReject(t, err, ErrNotFound, CodeTenantNotFound)
}

func TestStoredSettingsAreChecked(t *testing.T) {
	f := newFixture(t, nil)
	f.createTenant(t, "acme", TenantSettings{})
	c, err := f.store.Tenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	c.Settings = []byte(`{"origins":["ftp://x"]}`)
	if err := f.store.UpdateTenant(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.Tenant(ctx, "acme"); err == nil || CodeOf(err) != "" {
		t.Errorf("Tenant with invalid stored settings: err = %v, want a server error", err)
	}
}

func TestPasskeysPerTenant(t *testing.T) {
	f := newFixture(t, passkeyConfig)
	a := f.createTenant(t, "tenant-a", TenantSettings{Name: "A", Origins: []string{"https://a.example.com"}})
	b := f.createTenant(t, "tenant-b", TenantSettings{Origins: []string{"https://b.example.org"}})
	none := f.createTenant(t, "tenant-c", TenantSettings{})
	if got := a.Settings().RPID; got != "a.example.com" {
		t.Errorf("RPID = %q", got)
	}

	_, s := provisionPasswordSession(t, a, "alice@example.com")
	reg, err := a.BeginPasskeyRegistration(ctx, s.Token)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Options.RP.ID != "a.example.com" || reg.Options.RP.Name != "A" {
		t.Errorf("RP = %+v", reg.Options.RP)
	}
	auth := webauthntest.New(t, "a.example.com", "https://a.example.com")
	if err := a.FinishPasskeyRegistration(ctx, reg.Pending, auth.Create(reg.Options), ""); err != nil {
		t.Fatal(err)
	}

	// b's challenge is for another RP, and b has no such credential.
	opts, err := b.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Options.RPID != "b.example.org" {
		t.Errorf("b's RP ID = %q", opts.Options.RPID)
	}
	_, err = b.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: auth.Get(opts.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	opts, err = a.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// A pending challenge of a is unknown in b.
	_, err = b.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: auth.Get(opts.Options)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	opts, err = a.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignIn(ctx, PasskeyAssertion{Pending: opts.Pending, Response: auth.Get(opts.Options)}); err != nil {
		t.Fatalf("passkey sign-in to a: %v", err)
	}

	_, err = none.PasskeyOptions(ctx, PasskeyOptionsRequest{})
	wantReject(t, err, ErrInvalidInput, CodeMethodDisabled)
}

func TestTOTPPerTenant(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	a := f.createTenant(t, "tenant-a", TenantSettings{Name: "Acme"})
	b := f.createTenant(t, "tenant-b", TenantSettings{})
	aliceA, sA := provisionPasswordSession(t, a, "alice@example.com")
	aliceB, sB := provisionPasswordSession(t, b, "alice@example.com")

	enrollA, err := a.BeginTOTP(ctx, sA.Token)
	if err != nil {
		t.Fatal(err)
	}
	enrollB, err := b.BeginTOTP(ctx, sB.Token)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		uri, issuer string
	}{{enrollA.URI, "Acme"}, {enrollB.URI, "authent"}} {
		u, err := url.Parse(tc.uri)
		if err != nil || u.Query().Get("issuer") != tc.issuer {
			t.Errorf("URI %s: issuer is not %s", tc.uri, tc.issuer)
		}
	}
	// A pending enrollment of a cannot be confirmed in b.
	code := totpCode(t, f, enrollA.Secret)
	_, err = b.ConfirmTOTP(ctx, enrollA.Pending, code)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	if _, err := a.ConfirmTOTP(ctx, enrollA.Pending, code); err != nil {
		t.Fatal(err)
	}

	// The stored key is sealed for its tenant and user: copied to the
	// user of the same email in b, it fails to open instead of letting
	// a's codes sign in there.
	stored, err := f.store.TOTP(ctx, a.ID(), aliceA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored.Secret), enrollA.Secret) {
		t.Error("the TOTP key is stored in the clear")
	}
	if err := f.store.EnrollTOTP(ctx, b.ID(), aliceB, core.TOTP{Secret: stored.Secret}, nil); err != nil {
		t.Fatal(err)
	}
	res, err := b.SignIn(ctx, Password{Email: "alice@example.com", Password: pw})
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("SignIn(b) = %+v, %v", res, err)
	}
	f.clock.advance(30 * time.Second)
	_, err = b.Continue(ctx, res.Pending, TOTPCode(totpCode(t, f, enrollA.Secret)))
	if err == nil || CodeOf(err) != "" {
		t.Errorf("Continue(b) with a's key: err = %v, want a server error", err)
	}
}

func totpCode(t *testing.T, f *fixture, encoded string) string {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.Key{Secret: secret, Algorithm: totp.SHA1, Digits: 6, Period: 30 * time.Second}.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}
