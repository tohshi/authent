package authent

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/socialtest"
	"github.com/tohshi/authent/rebac"
)

// fakeDNS answers TXT queries from a map.
type fakeDNS map[string][]string

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	if name == DomainVerificationPrefix+"broken.example" {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

type ssoFixture struct {
	*socialFixture
	dns  fakeDNS
	orgs *Organizations
	org  *Organization
}

// newSSOFixture returns a tenant with an organization that has verified
// example.com and signs in with the fake provider.
func newSSOFixture(t *testing.T, mailer Mailer, settings OrganizationSettings, edit ...func(*Config)) *ssoFixture {
	t.Helper()
	schema, err := rebac.ParseSchema(orgSchema, nil)
	if err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{}
	sf := newSocialFixture(t, false, func(c *Config) {
		c.ReBAC = schema
		c.Organizations = &OrganizationPolicy{Roles: orgRoles}
		c.Resolver = dns
		c.Mailer = mailer
		for _, e := range edit {
			e(c)
		}
	})
	f := &ssoFixture{socialFixture: sf, dns: dns, orgs: sf.t.Organizations()}
	if f.org, err = f.orgs.Create(ctx, "Acme"); err != nil {
		t.Fatal(err)
	}
	d, err := f.orgs.AddDomain(ctx, f.org.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dns[d.RecordName] = []string{"v=spf1 -all", d.RecordValue}
	if _, err := f.orgs.VerifyDomain(ctx, f.org.ID, "example.com"); err != nil {
		t.Fatal(err)
	}
	if settings.Provider == nil && settings.SAML == nil {
		p := idpProvider(sf.idp, false)
		p.RedirectURL = appOrigin + "/auth/sso/callback"
		settings.Provider = &p
	}
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, settings); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *ssoFixture) sso(t *testing.T, in SSOStart, a socialtest.Account) (*Result, error) {
	t.Helper()
	r, err := f.t.StartSSO(ctx, in)
	if err != nil {
		t.Fatalf("StartSSO: %v", err)
	}
	state, code := f.idp.Authorize(r.URL, a)
	return f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, State: state, Code: code})
}

func (f *ssoFixture) ssoSession(t *testing.T, a socialtest.Account) *Session {
	t.Helper()
	email, _ := a.Email.(string)
	res, err := f.sso(t, SSOStart{Email: email}, a)
	if err != nil || res.Session == nil {
		t.Fatalf("CompleteSSO = %+v, %v", res, err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOrganizationDomains(t *testing.T) {
	f := newSSOFixture(t, nil, OrganizationSettings{})
	orgs := f.orgs
	for _, name := range []string{"", "localhost", "a..example", "-bad.example"} {
		_, err := orgs.AddDomain(ctx, f.org.ID, name)
		wantReject(t, err, ErrInvalidInput, CodeInvalidDomain)
	}
	_, err := orgs.AddDomain(ctx, f.org.ID, "EXAMPLE.com")
	wantReject(t, err, ErrConflict, CodeDomainExists)
	_, err = orgs.AddDomain(ctx, "unknown", "acme.example")
	wantReject(t, err, ErrNotFound, CodeOrganizationNotFound)
	d, err := orgs.AddDomain(ctx, f.org.ID, "Bücher.example")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "xn--bcher-kva.example" || d.RecordName != "_authent-challenge.xn--bcher-kva.example" || d.Verified() ||
		len(d.RecordValue) != len("authent-domain-verification=")+32 {
		t.Errorf("AddDomain = %+v", d)
	}
	_, err = orgs.VerifyDomain(ctx, f.org.ID, d.Name)
	wantReject(t, err, ErrForbidden, CodeDomainVerificationFailed)
	f.dns[d.RecordName] = []string{"authent-domain-verification=wrong"}
	_, err = orgs.VerifyDomain(ctx, f.org.ID, d.Name)
	wantReject(t, err, ErrForbidden, CodeDomainVerificationFailed)
	f.dns[d.RecordName] = []string{d.RecordValue}
	verified, err := orgs.VerifyDomain(ctx, f.org.ID, "bücher.example")
	if err != nil || !verified.VerifiedAt.Equal(f.clock.now()) {
		t.Fatalf("VerifyDomain = %+v, %v", verified, err)
	}
	_, err = orgs.VerifyDomain(ctx, f.org.ID, "other.example")
	wantReject(t, err, ErrNotFound, CodeDomainNotFound)
	if _, err := orgs.AddDomain(ctx, f.org.ID, "broken.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := orgs.VerifyDomain(ctx, f.org.ID, "broken.example"); err == nil || CodeOf(err) != "" {
		t.Errorf("VerifyDomain with a DNS failure = %v, want an error without a code", err)
	}

	// Each organization must verify its own claim.
	globex, err := orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	claim, err := orgs.AddDomain(ctx, globex.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	_, err = orgs.VerifyDomain(ctx, globex.ID, "example.com")
	wantReject(t, err, ErrForbidden, CodeDomainVerificationFailed)
	f.dns[claim.RecordName] = append(f.dns[claim.RecordName], claim.RecordValue)
	if shared, err := orgs.VerifyDomain(ctx, globex.ID, "example.com"); err != nil || !shared.Verified() {
		t.Fatalf("VerifyDomain(shared) = %+v, %v", shared, err)
	}

	list, err := orgs.Domains(ctx, f.org.ID)
	if err != nil || len(list) != 3 || list[0].Name != "broken.example" || !list[1].Verified() || list[1].Name != "example.com" {
		t.Errorf("Domains = %+v, %v", list, err)
	}
	if err := orgs.RemoveDomain(ctx, f.org.ID, "example.com"); err != nil {
		t.Fatal(err)
	}
	wantReject(t, orgs.RemoveDomain(ctx, f.org.ID, "example.com"), ErrNotFound, CodeDomainNotFound)
	if _, err := orgs.VerifyDomain(ctx, globex.ID, "example.com"); err != nil {
		t.Errorf("VerifyDomain after release = %v", err)
	}
}

func TestOrganizationSettings(t *testing.T) {
	f := newSSOFixture(t, nil, OrganizationSettings{JoinRole: "member", RequireMFA: true})
	got, err := f.orgs.Settings(ctx, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider == nil || got.Provider.ClientSecret != f.idp.ClientSecret || got.Provider.ID != "sso" || got.JoinRole != "member" || !got.RequireMFA {
		t.Errorf("Settings = %+v", got)
	}
	gh := GitHub("id", "secret", appOrigin+"/auth/sso/callback")
	for _, tc := range []struct {
		s    OrganizationSettings
		kind error
		code Code
	}{
		{OrganizationSettings{Provider: &gh}, ErrInvalidInput, CodeInvalidOrganizationSettings},
		{OrganizationSettings{Provider: &Provider{Kind: ProviderOIDC, Issuer: "http://idp.example", ClientID: "c", RedirectURL: appOrigin}}, ErrInvalidInput, CodeInvalidOrganizationSettings},
		{OrganizationSettings{RequireProvider: true}, ErrInvalidInput, CodeInvalidOrganizationSettings},
		{OrganizationSettings{JoinRole: "guest"}, ErrInvalidInput, CodeInvalidRole},
	} {
		wantReject(t, f.orgs.UpdateSettings(ctx, f.org.ID, tc.s), tc.kind, tc.code)
	}
	wantReject(t, f.orgs.UpdateSettings(ctx, "unknown", OrganizationSettings{}), ErrNotFound, CodeOrganizationNotFound)
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.orgs.Settings(ctx, f.org.ID); err != nil || got.Provider != nil || got.JoinRole != "" {
		t.Errorf("Settings after clearing = %+v, %v", got, err)
	}
	// Renaming keeps the settings.
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{JoinRole: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := f.orgs.Rename(ctx, f.org.ID, "Acme Inc."); err != nil {
		t.Fatal(err)
	}
	if got, err := f.orgs.Settings(ctx, f.org.ID); err != nil || got.JoinRole != "admin" {
		t.Errorf("Settings after Rename = %+v, %v", got, err)
	}
}

func TestSSO(t *testing.T) {
	f := newSSOFixture(t, nil, OrganizationSettings{JoinRole: "member"})
	_, err := f.t.StartSSO(ctx, SSOStart{Email: "alice@elsewhere.example"})
	wantReject(t, err, ErrNotFound, CodeSSONotConfigured)
	_, err = f.t.StartSSO(ctx, SSOStart{Organization: "unknown"})
	wantReject(t, err, ErrNotFound, CodeSSONotConfigured)
	_, err = f.t.StartSSO(ctx, SSOStart{Email: "not an address"})
	wantReject(t, err, ErrInvalidInput, CodeInvalidEmail)
	globex, err := f.orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.t.StartSSO(ctx, SSOStart{Organization: globex.ID})
	wantReject(t, err, ErrNotFound, CodeSSONotConfigured)

	// A new user in a verified domain is created verified and joins.
	s := f.ssoSession(t, account("idp-alice", "Alice@Example.com", false))
	if !slices.Equal(s.SSO, []string{f.org.ID}) || !slices.Equal(s.AMR, []string{"fed"}) {
		t.Errorf("SSO session = %+v", s)
	}
	alice, err := f.t.Users().Get(ctx, s.Subject)
	if err != nil || alice.Email != "alice@example.com" || !alice.EmailVerified {
		t.Errorf("SSO user = %+v, %v", alice, err)
	}
	if ms, err := f.orgs.Memberships(ctx, s.Subject); err != nil || !slices.Equal(ms, []Membership{{f.org.ID, s.Subject, "member"}}) {
		t.Errorf("Memberships = %+v, %v", ms, err)
	}
	// The link signs the same user in again, also by organization ID.
	res, err := f.sso(t, SSOStart{Organization: f.org.ID}, account("idp-alice", "alice@example.com", false))
	if err != nil || res.Session == nil {
		t.Fatalf("second SSO = %+v, %v", res, err)
	}
	if again, err := f.t.Session(ctx, res.Session.Token); err != nil || again.Subject != s.Subject {
		t.Errorf("second SSO session = %+v, %v", again, err)
	}
	// The provider of an organization does not vouch for other domains.
	res, err = f.sso(t, SSOStart{Email: "bob@example.com"}, account("idp-bob", "bob@elsewhere.example", true))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := f.t.Users().Get(ctx, bob.Subject); err != nil || u.EmailVerified {
		t.Errorf("user outside the verified domain = %+v, %v, want unverified", u, err)
	}
	// ...and cannot take over an existing account of the domain.
	f.createPasswordSession(t, "carol@example.com")
	_, err = f.sso(t, SSOStart{Organization: f.org.ID}, account("idp-carol", "carol@example.com", true))
	wantReject(t, err, ErrConflict, CodeAccountExists)

	// The callback of a social login does not end an SSO flow.
	r, err := f.t.StartSSO(ctx, SSOStart{Organization: f.org.ID})
	if err != nil {
		t.Fatal(err)
	}
	state, code := f.idp.Authorize(r.URL, account("idp-alice", "alice@example.com", true))
	_, err = f.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Code: code})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
}

func TestSSOLinksVerifiedAccounts(t *testing.T) {
	m := &testMailer{}
	f := newSSOFixture(t, m, OrganizationSettings{})
	alice, _ := verifiedSession(t, f.fixture, m, "alice@example.com")
	s := f.ssoSession(t, account("idp-alice", "alice@example.com", false))
	if s.Subject != alice {
		t.Errorf("SSO signed in %s, want the existing user %s", s.Subject, alice)
	}
	// Without a JoinRole, nobody joins.
	if ms, err := f.orgs.Memberships(ctx, alice); err != nil || len(ms) != 0 {
		t.Errorf("Memberships = %+v, %v", ms, err)
	}
	// With a Mailer, an address outside the verified domains needs a link.
	_, err := f.sso(t, SSOStart{Email: "bob@example.com"}, account("idp-bob", "bob@elsewhere.example", true))
	wantReject(t, err, ErrForbidden, CodeLinkRequired)
}

func TestJoinByVerifiedDomain(t *testing.T) {
	m := &testMailer{}
	f := newSSOFixture(t, m, OrganizationSettings{JoinRole: "admin"})
	alice, _ := verifiedSession(t, f.fixture, m, "alice@example.com")
	if ms, err := f.orgs.Memberships(ctx, alice); err != nil || !slices.Equal(ms, []Membership{{f.org.ID, alice, "admin"}}) {
		t.Errorf("Memberships after sign-in = %+v, %v", ms, err)
	}
	// A member keeps a role given since.
	if _, err := f.orgs.SetMember(ctx, f.org.ID, alice, "owner"); err != nil {
		t.Fatal(err)
	}
	signIn(t, f.fixture, "alice@example.com", pw)
	if ms, err := f.orgs.Memberships(ctx, alice); err != nil || ms[0].Role != "owner" {
		t.Errorf("Memberships of an owner after sign-in = %+v, %v", ms, err)
	}
	// A removed member joins again at the next sign-in.
	if _, err := f.orgs.RemoveMember(ctx, f.org.ID, alice); err != nil {
		t.Fatal(err)
	}
	signIn(t, f.fixture, "alice@example.com", pw)
	if ms, err := f.orgs.Memberships(ctx, alice); err != nil || len(ms) != 1 || ms[0].Role != "admin" {
		t.Errorf("Memberships of a removed member after sign-in = %+v, %v", ms, err)
	}
	bob, _ := verifiedSession(t, f.fixture, m, "bob@other.example")
	if ms, err := f.orgs.Memberships(ctx, bob); err != nil || len(ms) != 0 {
		t.Errorf("Memberships outside the domain = %+v, %v", ms, err)
	}
	// An address that is not verified does not join.
	if _, err := f.t.Users().CreatePassword(ctx, SignUp{Email: "carol@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	f2 := newSSOFixture(t, nil, OrganizationSettings{JoinRole: "member"})
	carol, _ := f2.createPasswordSession(t, "carol@example.com")
	if ms, err := f2.orgs.Memberships(ctx, carol); err != nil || len(ms) != 0 {
		t.Errorf("Memberships of an unverified address = %+v, %v", ms, err)
	}
}

func TestOrganizationPolicy(t *testing.T) {
	f := newSSOFixture(t, nil, OrganizationSettings{JoinRole: "member", RequireProvider: true})
	doc := rebac.Obj("doc", "plan")
	org := rebac.Obj(OrganizationType, f.org.ID)
	if _, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: doc, Relation: "org", Subject: rebac.Sub(OrganizationType, f.org.ID)}}, nil); err != nil {
		t.Fatal(err)
	}
	ssoSession := f.ssoSession(t, account("idp-alice", "alice@example.com", true))
	for _, obj := range []rebac.Object{org, doc} {
		if ok, err := f.t.Check(ctx, ssoSession, "view", obj); obj == org && (!ok || err != nil) {
			t.Errorf("Check(%v) through the provider = %v, %v", obj, ok, err)
		}
		if ok, err := f.t.Check(ctx, ssoSession, "viewer", obj); obj == doc && (!ok || err != nil) {
			t.Errorf("Check(%v) through the provider = %v, %v", obj, ok, err)
		}
	}
	// The same member with a password session is refused, and told why.
	if err := f.t.Users().ImportPasswordHash(ctx, ssoSession.Subject, mustHash(t, f.fixture)); err != nil {
		t.Fatal(err)
	}
	pwSession, err := f.t.Session(ctx, signIn(t, f.fixture, "alice@example.com", pw).Token)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := f.t.Check(ctx, pwSession, "view", org)
	wantReject(t, err, ErrForbidden, CodeSSORequired)
	var pe *OrganizationPolicyError
	if ok || !errors.As(err, &pe) || pe.Organization != f.org.ID {
		t.Errorf("Check on the organization = %v, %v", ok, err)
	}
	ok, err = f.t.Check(ctx, pwSession, "viewer", doc)
	wantReject(t, err, ErrForbidden, CodeSSORequired)
	if ok {
		t.Error("Check of the organization's document allowed a password session")
	}
	// Access that does not depend on the organization still works.
	rev, err := f.t.Relationships().Write(ctx, []rebac.Tuple{{Object: doc, Relation: "viewer", Subject: rebac.Sub("user", pwSession.Subject)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.t.Check(ctx, pwSession, "viewer", doc, rebac.AtLeast(rev)); !ok || err != nil {
		t.Errorf("Check of a direct grant = %v, %v", ok, err)
	}
	// A check that the organization would not allow anyway is a denial.
	if ok, err := f.t.Check(ctx, pwSession, "manage", org); ok || err == nil {
		t.Errorf("Check(manage) = %v, %v", ok, err)
	}
	if ok, err := f.t.Check(ctx, pwSession, "viewer", rebac.Obj("doc", "other")); ok || err != nil {
		t.Errorf("Check of an unrelated document = %v, %v", ok, err)
	}

	// RequireMFA asks for two factors, whatever signed the user in.
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{Provider: mustSettings(t, f).Provider, RequireMFA: true}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Check(ctx, ssoSession, "view", org)
	wantReject(t, err, ErrForbidden, CodeMFARequired)
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.t.Check(ctx, pwSession, "view", org); !ok || err != nil {
		t.Errorf("Check without a policy = %v, %v", ok, err)
	}
}

func mustSettings(t *testing.T, f *ssoFixture) *OrganizationSettings {
	t.Helper()
	s, err := f.orgs.Settings(ctx, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustHash(t *testing.T, f *fixture) string {
	t.Helper()
	h, err := f.a.hasher.Hash(ctx, pw)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestSSOWithSecondFactor(t *testing.T) {
	f := newSSOFixture(t, nil, OrganizationSettings{RequireProvider: true, RequireMFA: true},
		func(c *Config) { c.TOTP = &TOTPPolicy{} })
	alice := account("idp-alice", "alice@example.com", true)
	first := f.ssoSession(t, alice)
	res, err := f.sso(t, SSOStart{Email: "alice@example.com"}, alice)
	if err != nil {
		t.Fatal(err)
	}
	key := enrollTOTP(t, f.fixture, res.Session.Token)
	// Legacy domain routing provisions members after the second factor.
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{Provider: mustSettings(t, f).Provider, JoinRole: "member",
		RequireProvider: true, RequireMFA: true}); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Minute)
	res, err = f.sso(t, SSOStart{Email: "alice@example.com"}, alice)
	if err != nil || res.Next != StepSecondFactor {
		t.Fatalf("CompleteSSO with TOTP = %+v, %v", res, err)
	}
	if ms, err := f.orgs.Memberships(ctx, first.Subject); err != nil || len(ms) != 0 {
		t.Errorf("Memberships before the second factor = %+v, %v", ms, err)
	}
	code, err := key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.t.Continue(ctx, res.Pending, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.SSO, []string{f.org.ID}) || s.ACR != acrMFA {
		t.Errorf("session after the second factor = %+v", s)
	}
	if ok, err := f.t.Check(ctx, s, "view", rebac.Obj(OrganizationType, f.org.ID)); !ok || err != nil {
		t.Errorf("Check with SSO and MFA = %v, %v", ok, err)
	}
}
