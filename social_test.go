package authent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/socialtest"
	"github.com/tohshi/authent/internal/totp"
	"github.com/tohshi/authent/internal/webauthntest"
)

const appOrigin = "https://app.example"

type socialFixture struct {
	*fixture
	idp, gh *socialtest.Server
	mailer  *testMailer
}

// idpProvider returns the provider of the fake OpenID Provider.
func idpProvider(idp *socialtest.Server, trust bool) Provider {
	return Provider{
		ID: "idp", Kind: ProviderOIDC, Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
		RedirectURL: appOrigin + "/auth/social/idp/callback", TrustEmail: trust,
	}
}

func newSocialFixture(t *testing.T, trust bool, edit func(*Config)) *socialFixture {
	t.Helper()
	idp, gh := socialtest.NewOIDC(t), socialtest.NewGitHub(t)
	sf := &socialFixture{idp: idp, gh: gh}
	sf.fixture = newFixture(t, func(c *Config) {
		c.HTTPClient = idp.Client()
		c.githubWeb, c.githubAPI = gh.URL, gh.URL
		c.Tenant = &TenantSettings{
			Origins: []string{appOrigin},
			Providers: []Provider{
				idpProvider(idp, trust),
				GitHub(gh.ClientID, gh.ClientSecret, appOrigin+"/auth/social/github/callback"),
			},
		}
		if edit != nil {
			edit(c)
		}
		if m, ok := c.Mailer.(*testMailer); ok {
			sf.mailer = m
		}
	})
	idp.Now, gh.Now = sf.clock.now, sf.clock.now
	return sf
}

func (sf *socialFixture) server(provider string) *socialtest.Server {
	if provider == "github" {
		return sf.gh
	}
	return sf.idp
}

// social runs a flow of tn with provider, in which a approves.
func (sf *socialFixture) social(t *testing.T, tn *Tenant, provider string, a socialtest.Account, in SocialStart) (*Result, error) {
	t.Helper()
	r, err := tn.StartSocial(ctx, provider, in)
	if err != nil {
		t.Fatalf("StartSocial(%s): %v", provider, err)
	}
	if want := sf.clock.now().Add(socialTTL); !r.ExpiresAt.Equal(want) || len(r.Pending) != 43 {
		t.Fatalf("StartSocial = %+v", r)
	}
	state, code := sf.server(provider).Authorize(r.URL, a)
	return tn.CompleteSocial(ctx, SocialCallback{Provider: provider, Pending: r.Pending, State: state, Code: code, SessionToken: in.SessionToken})
}

// signIn runs a sign-in of the default tenant and returns the subject of
// its session.
func (sf *socialFixture) signIn(t *testing.T, provider string, a socialtest.Account) (string, *Session) {
	t.Helper()
	res, err := sf.social(t, sf.t, provider, a, SocialStart{})
	if err != nil {
		t.Fatalf("social sign-in with %s: %v", provider, err)
	}
	if res.Next != StepDone || res.Session == nil {
		t.Fatalf("social sign-in with %s = %+v", provider, res)
	}
	s, err := sf.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s.Subject, s
}

func account(sub, email string, verified bool) socialtest.Account {
	return socialtest.Account{Subject: sub, Email: email, EmailVerified: verified}
}

func TestSocialSignUpAndSignIn(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	sub, s := sf.signIn(t, "idp", account("idp-alice", "Alice@Example.com", true))
	if !slices.Equal(s.AMR, []string{"fed"}) || s.ACR != "urn:authent:acr:single" {
		t.Errorf("session = %+v", s)
	}
	id, err := sf.store.Identity(ctx, DefaultTenantID, sub)
	if err != nil || id.Email != "alice@example.com" || !id.EmailVerified {
		t.Errorf("new user = %+v, %v, want verified alice@example.com", id, err)
	}
	if _, _, err := sf.store.PasswordByEmail(ctx, DefaultTenantID, "alice@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("new social user has a password: %v", err)
	}
	links, err := sf.t.Users().Links(ctx, sub)
	if err != nil || len(links) != 1 || links[0].Issuer != sf.idp.URL || links[0].Subject != "idp-alice" || !links[0].CreatedAt.Equal(sf.clock.now()) {
		t.Errorf("Links = %+v, %v", links, err)
	}
	if got := sf.obs.take(); len(got) < 1 || got[0] != (Event{Tenant: DefaultTenantID, Op: OpCompleteSocial, Outcome: OutcomeSuccess, Subject: sub}) {
		t.Errorf("events = %+v", got)
	}

	// The account signs in again by its link, whatever its email is now.
	again, _ := sf.signIn(t, "idp", account("idp-alice", "renamed@example.com", false))
	if again != sub {
		t.Errorf("second sign-in: subject %s, want %s", again, sub)
	}
	// Another account with the same subject at another provider is
	// another user.
	gh := socialtest.Account{GitHubID: 7, Email: "carol@example.com", EmailVerified: true}
	other, _ := sf.signIn(t, "github", gh)
	if other == sub {
		t.Error("GitHub account signed in as the OIDC user")
	}
	links, err = sf.t.Users().Links(ctx, other)
	if err != nil || len(links) != 1 || links[0].Issuer != GitHubIssuer || links[0].Subject != "7" {
		t.Errorf("GitHub links = %+v, %v", links, err)
	}
	if _, err := sf.t.Users().Links(ctx, core.NewUUIDv7()); CodeOf(err) != CodeUserNotFound {
		t.Errorf("Links(unknown): %v", err)
	}
}

func TestSocialReturnTo(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	for _, rt := range []string{"/settings?tab=1#x", appOrigin + "/done", "HTTPS://APP.EXAMPLE/x"} {
		res, err := sf.social(t, sf.t, "idp", account("idp-alice", "alice@example.com", true), SocialStart{ReturnTo: rt})
		if err != nil || res.ReturnTo != rt {
			t.Errorf("ReturnTo %q: %+v, %v", rt, res, err)
		}
	}
	for _, rt := range []string{
		"//evil.example/", "/\\evil.example", "/\t/evil.example", "https://evil.example/", "https://app.example.evil.example/",
		"http://app.example/", "javascript:alert(1)", "settings", "https://user@app.example/", "/" + strings.Repeat("a", 2048),
	} {
		if _, err := sf.t.StartSocial(ctx, "idp", SocialStart{ReturnTo: rt}); CodeOf(err) != CodeInvalidReturnTo || !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ReturnTo %q: err = %v, want invalid_return_to", rt, err)
		}
	}
}

func TestSocialAccountExists(t *testing.T) {
	for _, tc := range []struct {
		name          string
		trust         bool
		claimVerified any
		userVerified  bool
		links         bool
	}{
		{"trusted", true, true, true, true},
		{"untrusted provider", false, true, true, false},
		{"unverified claim", true, false, true, false},
		{"string claim", true, "true", true, false},
		{"unverified user", true, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sf := newSocialFixture(t, tc.trust, nil)
			existing, err := sf.store.CreateIdentity(ctx, DefaultTenantID, core.NewIdentity{Email: "alice@example.com", EmailVerified: tc.userVerified}, "", core.Hooks{})
			if err != nil {
				t.Fatal(err)
			}
			a := socialtest.Account{Subject: "idp-alice", Email: "ALICE@example.com", EmailVerified: tc.claimVerified}
			res, err := sf.social(t, sf.t, "idp", a, SocialStart{})
			if !tc.links {
				wantReject(t, err, ErrConflict, CodeAccountExists)
				if _, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, "idp-alice"); !errors.Is(err, core.ErrNotFound) {
					t.Errorf("account was linked: %v", err)
				}
				return
			}
			if err != nil || res.Next != StepDone {
				t.Fatalf("CompleteSocial = %+v, %v", res, err)
			}
			s, err := sf.t.Session(ctx, res.Session.Token)
			if err != nil || s.Subject != existing.ID {
				t.Errorf("session = %+v, %v, want user %s", s, err, existing.ID)
			}
		})
	}

	sf := newSocialFixture(t, true, nil)
	disabled, err := sf.store.CreateIdentity(ctx, DefaultTenantID, core.NewIdentity{Email: "dave@example.com", EmailVerified: true}, "", core.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.t.Users().SetDisabled(ctx, disabled.ID, true); err != nil {
		t.Fatal(err)
	}
	_, err = sf.social(t, sf.t, "idp", account("idp-dave", "dave@example.com", true), SocialStart{})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
	if got := sf.obs.take(); len(got) != 2 || got[0].Op != OpSetUserDisabled || got[1].Code != CodeAccountDisabled {
		t.Errorf("events = %+v", got)
	}
	// A linked account of a disabled user does not sign in either.
	sub, _ := sf.signIn(t, "idp", account("idp-erin", "erin@example.com", true))
	if err := sf.t.Users().SetDisabled(ctx, sub, true); err != nil {
		t.Fatal(err)
	}
	_, err = sf.social(t, sf.t, "idp", account("idp-erin", "erin@example.com", true), SocialStart{})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	for name, email := range map[string]any{"no email": nil, "invalid email": "not an address", "number": 7} {
		_, err := sf.social(t, sf.t, "idp", socialtest.Account{Subject: "idp-" + name, Email: email, EmailVerified: true}, SocialStart{})
		if CodeOf(err) != CodeInvalidEmail {
			t.Errorf("%s: err = %v, want invalid_email", name, err)
		}
	}
}

func TestSocialWithMailer(t *testing.T) {
	sf := newSocialFixture(t, false, func(c *Config) { c.Mailer = &testMailer{} })
	if _, err := sf.t.SignUp(ctx, SignUp{Email: "alice@example.com", Password: pw}); err != nil {
		t.Fatal(err)
	}
	sent := len(sf.mailer.sent)
	// An address that the provider does not vouch for gets the same
	// rejection whether or not it has a user, and no mail.
	for _, email := range []string{"alice@example.com", "bob@example.com"} {
		_, err := sf.social(t, sf.t, "idp", account("idp-"+email, email, true), SocialStart{})
		wantReject(t, err, ErrForbidden, CodeLinkRequired)
		if _, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, "idp-"+email); !errors.Is(err, core.ErrNotFound) {
			t.Errorf("%s: account was linked: %v", email, err)
		}
	}
	if _, err := sf.store.IdentityByEmail(ctx, DefaultTenantID, "bob@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("a user was created: %v", err)
	}
	if len(sf.mailer.sent) != sent {
		t.Error("a mail was sent")
	}
	// Linked from a session, the account signs in once the address is
	// verified.
	alice, err := sf.store.IdentityByEmail(ctx, DefaultTenantID, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := sf.store.AddLink(ctx, DefaultTenantID, alice.ID, core.Link{Issuer: sf.idp.URL, Subject: "idp-alice"}); err != nil {
		t.Fatal(err)
	}
	_, err = sf.social(t, sf.t, "idp", account("idp-alice", "alice@example.com", true), SocialStart{})
	wantReject(t, err, ErrUnauthenticated, CodeEmailNotVerified)

	// A trusted provider vouches for addresses itself.
	gh := socialtest.Account{GitHubID: 9, Email: "carol@example.com", EmailVerified: true}
	sf.signIn(t, "github", gh)
	gh.EmailVerified = false
	gh.GitHubID, gh.Email = 10, "dave@example.com"
	_, err = sf.social(t, sf.t, "github", gh, SocialStart{})
	wantReject(t, err, ErrForbidden, CodeLinkRequired)
}

// TestSocialPreHijack checks that whoever registered an address with an
// account of their own, while there was no Mailer to prove addresses,
// loses the account once the owner proves the address.
func TestSocialPreHijack(t *testing.T) {
	for _, proof := range []MailKind{MailVerifyEmail, MailPasswordReset} {
		t.Run(string(proof), func(t *testing.T) {
			sf := newSocialFixture(t, false, nil)
			attacker := account("attacker", "victim@example.com", true)
			sf.signIn(t, "idp", attacker)

			m := &testMailer{}
			c := Config{Store: sf.store, Password: &PasswordPolicy{Blocklist: []string{"test only blocked password"}}, Mailer: m, HTTPClient: sf.idp.Client(), argon2: cheap, now: sf.clock.now, Tenant: &TenantSettings{Providers: []Provider{idpProvider(sf.idp, false)}}}
			a, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			tn := a.Default()
			if proof == MailVerifyEmail {
				err = tn.RequestEmailVerification(ctx, "victim@example.com")
			} else {
				err = tn.RequestPasswordReset(ctx, "victim@example.com")
			}
			if err != nil || len(m.sent) != 1 {
				t.Fatalf("request: %v, %d mails", err, len(m.sent))
			}
			if proof == MailVerifyEmail {
				err = tn.VerifyEmail(ctx, m.sent[0].Token)
			} else {
				_, err = tn.ResetPassword(ctx, m.sent[0].Token, "the victim's new password")
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = sf.social(t, tn, "idp", attacker, SocialStart{})
			wantReject(t, err, ErrForbidden, CodeLinkRequired)
		})
	}
}

// TestSocialDeletedUser checks that the link of a deleted user does not
// keep its account from signing up again.
func TestSocialDeletedUser(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	old, _ := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	sf.store.mu.Lock()
	delete(sf.store.identities, tenantKey{DefaultTenantID, old})
	delete(sf.store.emails, tenantKey{DefaultTenantID, "alice@example.com"})
	sf.store.mu.Unlock()
	if sub, _ := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true)); sub == old {
		t.Error("signed in as the deleted user")
	}
}

func TestSocialSecondFactor(t *testing.T) {
	sf := newSocialFixture(t, true, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	_, s := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	issued, err := sf.social(t, sf.t, "idp", account("idp-alice", "alice@example.com", true), SocialStart{})
	if err != nil {
		t.Fatal(err)
	}
	key := enrollTOTP(t, sf.fixture, issued.Session.Token)
	sf.clock.advance(time.Minute)
	res, err := sf.social(t, sf.t, "idp", account("idp-alice", "alice@example.com", true), SocialStart{ReturnTo: "/back"})
	if err != nil || res.Next != StepSecondFactor || res.Session != nil || res.ReturnTo != "/back" || !slices.Contains(res.Factors, FactorTOTP) {
		t.Fatalf("sign-in with TOTP enrolled: %+v, %v", res, err)
	}
	code, err := key.Code(sf.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	done, err := sf.t.Continue(ctx, res.Pending, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	if done.ReturnTo != "/back" {
		t.Errorf("ReturnTo after Continue = %q, want /back", done.ReturnTo)
	}
	got, err := sf.t.Session(ctx, done.Session.Token)
	if err != nil || got.Subject != s.Subject || !slices.Equal(got.AMR, []string{"fed", "otp"}) || got.ACR != "urn:authent:acr:mfa" {
		t.Errorf("session after Continue = %+v, %v", got, err)
	}
}

func TestSocialPasskeyResumesAuthorization(t *testing.T) {
	sf := newSocialFixture(t, true, func(c *Config) {
		c.Passkey = &PasskeyPolicy{}
		c.Tenant.Issuer = appOrigin
		c.Tenant.LoginURL = "/login"
		c.Tenant.ConsentURL = "/consent"
	})
	alice := account("idp-alice", "alice@example.com", true)
	start, err := sf.social(t, sf.t, "idp", alice, SocialStart{})
	if err != nil || start.Session == nil {
		t.Fatalf("social sign-in: %+v, %v", start, err)
	}
	reg, err := sf.t.BeginPasskeyRegistration(ctx, start.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	device := webauthntest.New(t, "app.example", appOrigin)
	if err := sf.t.FinishPasskeyRegistration(ctx, reg.Pending, device.Create(reg.Options), ""); err != nil {
		t.Fatal(err)
	}
	client := OAuthClient{
		ID: "app", Secret: "example-client-secret-for-testing",
		RedirectURIs: []string{"https://client.example/callback"}, Scopes: []string{"openid"},
	}
	if err := sf.t.Clients().Set(ctx, client); err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte("a verifier used in a deterministic test only"))
	login, err := sf.t.Authorize(ctx, "", url.Values{
		"client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]},
		"response_type": {"code"}, "scope": {"openid"}, "acr_values": {"urn:authent:acr:mfa"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginURL, err := url.Parse(login.URL)
	if err != nil || loginURL.Path != "/login" || loginURL.Query().Get("interaction") == "" {
		t.Fatalf("login redirect = %q, %v", login.URL, err)
	}
	interaction := loginURL.Query().Get("interaction")
	mfa, err := sf.social(t, sf.t, "idp", alice, SocialStart{Interaction: interaction})
	if err != nil || mfa.Next != StepSecondFactor {
		t.Fatalf("social MFA: %+v, %v", mfa, err)
	}
	opts, err := sf.t.PasskeyOptions(ctx, PasskeyOptionsRequest{Pending: mfa.Pending})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sf.t.Continue(ctx, mfa.Pending, PasskeyAssertion{Pending: opts.Pending, Response: device.Get(opts.Options)})
	returnTo := "/authorize?interaction=" + interaction
	if err != nil || result.Next != StepDone || result.ReturnTo != returnTo {
		t.Fatalf("Continue = %+v, %v, want a session and return URL %q", result, err, returnTo)
	}
	s, err := sf.t.Session(ctx, result.Session.Token)
	if err != nil || !slices.Equal(s.AMR, []string{"fed", "hwk"}) {
		t.Fatalf("session = %+v, %v, want both factors", s, err)
	}
	consent, err := sf.t.ResumeAuthorization(ctx, interaction, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	consentURL, err := url.Parse(consent.URL)
	if err != nil || consentURL.Path != "/consent" || consentURL.Query().Get("interaction") == "" {
		t.Fatalf("consent redirect = %q, %v", consent.URL, err)
	}
}

func TestSocialLink(t *testing.T) {
	sf := newSocialFixture(t, false, nil)
	alice, aliceSession := sf.createPasswordSession(t, "alice@example.com")
	bob, bobSession := sf.createPasswordSession(t, "bob@example.com")
	link := func(token string, a socialtest.Account) (*Result, error) {
		return sf.social(t, sf.t, "idp", a, SocialStart{SessionToken: token, ReturnTo: "/settings"})
	}
	res, err := link(aliceSession.Token, account("idp-alice", "work@corp.example", false))
	if err != nil || res.Next != StepLinked || res.Session != nil || res.ReturnTo != "/settings" {
		t.Fatalf("link = %+v, %v", res, err)
	}
	if sub, _ := sf.signIn(t, "idp", account("idp-alice", "work@corp.example", false)); sub != alice {
		t.Errorf("linked account signed in as %s, want %s", sub, alice)
	}
	// Linking again is idempotent; linking to another user fails.
	if res, err := link(aliceSession.Token, account("idp-alice", "", false)); err != nil || res.Next != StepLinked {
		t.Errorf("second link = %+v, %v", res, err)
	}
	_, err = link(bobSession.Token, account("idp-alice", "", false))
	wantReject(t, err, ErrConflict, CodeAccountLinked)

	// The callback must come with the session of the user who started.
	for name, tc := range map[string]struct {
		token string
		code  Code
	}{"no session": {"", CodeUnauthenticated}, "other user": {aliceSession.Token, CodeInvalidPending}} {
		r, err := sf.t.StartSocial(ctx, "idp", SocialStart{SessionToken: bobSession.Token})
		if err != nil {
			t.Fatal(err)
		}
		state, code := sf.idp.Authorize(r.URL, account("idp-bob", "", false))
		_, err = sf.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Code: code, SessionToken: tc.token})
		if CodeOf(err) != tc.code || !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want %s", name, err, tc.code)
		}
	}
	if _, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, "idp-bob"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("account was linked: %v", err)
	}

	// Linking needs a recent session.
	sf.clock.advance(reauthWindow + time.Second)
	if _, err := sf.t.Session(ctx, bobSession.Token); err != nil {
		t.Fatal(err)
	}
	_, err = sf.t.StartSocial(ctx, "idp", SocialStart{SessionToken: bobSession.Token})
	wantReject(t, err, ErrForbidden, CodeReauthenticationRequired)

	if err := sf.t.Users().Unlink(ctx, bob, sf.idp.URL, "idp-alice"); CodeOf(err) != CodeLinkNotFound {
		t.Errorf("Unlink(bob, alice's account): %v", err)
	}
	if err := sf.t.Users().Unlink(ctx, alice, sf.idp.URL, "idp-alice"); err != nil {
		t.Fatal(err)
	}
	// Unlinked, the account is a stranger whose address has no account.
	if sub, _ := sf.signIn(t, "idp", account("idp-alice", "work@corp.example", false)); sub == alice {
		t.Error("unlinked account signed in as alice")
	}
}

func TestSocialCallbackRejections(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	alice := account("idp-alice", "alice@example.com", true)
	start := func() (*Redirect, string, string) {
		t.Helper()
		r, err := sf.t.StartSocial(ctx, "idp", SocialStart{})
		if err != nil {
			t.Fatal(err)
		}
		state, code := sf.idp.Authorize(r.URL, alice)
		return r, state, code
	}
	r, state, code := start()
	// "replayed" follows "wrong state", which used the flow up: a failed
	// callback ends the flow too.
	for _, tc := range []struct {
		name string
		cb   SocialCallback
	}{
		{"wrong state", SocialCallback{Provider: "idp", Pending: r.Pending, State: state + "x", Code: code}},
		{"replayed", SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Code: code}},
		{"unknown", SocialCallback{Provider: "idp", Pending: strings.Repeat("A", 43), State: state, Code: code}},
		{"malformed", SocialCallback{Provider: "idp", Pending: "short", State: state, Code: code}},
	} {
		_, err := sf.t.CompleteSocial(ctx, tc.cb)
		if CodeOf(err) != CodeInvalidPending || !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v, want invalid_pending", tc.name, err)
		}
	}

	// The callback of one provider does not end the flow of another.
	r, state, code = start()
	_, err := sf.t.CompleteSocial(ctx, SocialCallback{Provider: "github", Pending: r.Pending, State: state, Code: code})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	r, state, _ = start()
	_, err = sf.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Error: "access_denied"})
	wantReject(t, err, ErrUnauthenticated, CodeProviderDenied)
	r, _, _ = start()
	_, err = sf.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: "forged", Error: "access_denied"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	r, state, code = start()
	sf.clock.advance(socialTTL + time.Second)
	_, err = sf.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Code: code})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// A code the provider rejects is a rejected sign-in; a broken client
	// configuration is a server error.
	gh := socialtest.Account{GitHubID: 1, Email: "a@example.com", EmailVerified: true}
	for _, tc := range []struct {
		srv      *socialtest.Server
		provider string
		code     string
		rejected bool
	}{
		{sf.idp, "idp", "invalid_grant", true},
		{sf.idp, "idp", "invalid_client", false},
		{sf.gh, "github", "bad_verification_code", true},
		{sf.gh, "github", "incorrect_client_credentials", false},
		{sf.gh, "github", "redirect_uri_mismatch", false},
	} {
		tc.srv.SetTokenError(tc.code)
		_, err := sf.social(t, sf.t, tc.provider, socialtest.Account{Subject: "s", GitHubID: gh.GitHubID, Email: gh.Email, EmailVerified: true}, SocialStart{})
		tc.srv.SetTokenError("")
		if tc.rejected {
			wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
		} else if err == nil || CodeOf(err) != "" || errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s %s: err = %v, want a server error", tc.provider, tc.code, err)
		}
	}

	for name, mutate := range map[string]func(*jwt.Claims){
		"audience": func(c *jwt.Claims) { c.Audience = jwt.Audience{"other"} },
		"nonce":    func(c *jwt.Claims) { c.Extra["nonce"] = "other" },
		"expired":  func(c *jwt.Claims) { c.ExpiresAt.Time = c.IssuedAt.Add(-time.Hour) },
		"subject":  func(c *jwt.Claims) { c.Subject = strings.Repeat("s", 256) },
	} {
		sf.idp.MutateIDTokens(mutate)
		_, err := sf.social(t, sf.t, "idp", alice, SocialStart{})
		if CodeOf(err) != CodeInvalidCredentials {
			t.Errorf("%s: err = %v, want invalid_credentials", name, err)
		}
	}
	sf.idp.MutateIDTokens(nil)
	if got, err := sf.store.IdentityByEmail(ctx, DefaultTenantID, "alice@example.com"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("rejected callbacks created %+v, %v", got, err)
	}

	if _, err := sf.t.StartSocial(ctx, "unknown", SocialStart{}); CodeOf(err) != CodeProviderNotFound || !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown provider: %v", err)
	}
}

func TestSocialTenants(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	acme := sf.createTenant(t, "acme", TenantSettings{
		Origins:   []string{"https://acme.example"},
		Providers: []Provider{idpProvider(sf.idp, true)},
	})
	// A flow of one tenant is unknown in another.
	r, err := sf.t.StartSocial(ctx, "idp", SocialStart{})
	if err != nil {
		t.Fatal(err)
	}
	state, code := sf.idp.Authorize(r.URL, account("idp-alice", "alice@example.com", true))
	_, err = acme.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, State: state, Code: code})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// The same account is a different user in each tenant.
	def, _ := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	res, err := sf.social(t, acme, "idp", account("idp-alice", "alice@example.com", true), SocialStart{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := acme.Session(ctx, res.Session.Token)
	if err != nil || s.Subject == def {
		t.Errorf("acme session = %+v, %v", s, err)
	}
	if _, err := sf.store.IdentityByLink(ctx, "acme", sf.idp.URL, "idp-alice"); err != nil {
		t.Error(err)
	}
	if _, err := acme.StartSocial(ctx, "github", SocialStart{}); CodeOf(err) != CodeProviderNotFound {
		t.Errorf("acme has no GitHub: %v", err)
	}

	// Discovery is shared by flows; the clients of each tenant are not.
	if n := sf.idp.Requests("/.well-known/openid-configuration"); n != 2 {
		t.Errorf("discovery requests = %d, want 2", n)
	}
	sf.clock.advance(connectorTTL)
	sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	if n := sf.idp.Requests("/.well-known/openid-configuration"); n != 3 {
		t.Errorf("discovery requests after expiry = %d, want 3", n)
	}
}

func TestSocialUserInfo(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	sub, _ := sf.signIn(t, "idp", socialtest.Account{Subject: "idp-alice", UserInfo: map[string]any{"email": "alice@example.com", "email_verified": true}})
	id, err := sf.store.Identity(ctx, DefaultTenantID, sub)
	if err != nil || id.Email != "alice@example.com" || !id.EmailVerified {
		t.Errorf("user = %+v, %v", id, err)
	}
	if sf.idp.Requests("/userinfo") != 1 {
		t.Errorf("userinfo requests = %d", sf.idp.Requests("/userinfo"))
	}
	sf.signIn(t, "idp", account("idp-bob", "bob@example.com", true))
	if sf.idp.Requests("/userinfo") != 1 {
		t.Error("UserInfo was fetched for an ID token with an email")
	}
}

func TestSocialGitHub(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	sub, s := sf.signIn(t, "github", socialtest.Account{GitHubID: 42, Email: "Octo@Example.com", EmailVerified: true})
	if !slices.Equal(s.AMR, []string{"fed"}) {
		t.Errorf("AMR = %v", s.AMR)
	}
	id, err := sf.store.IdentityByLink(ctx, DefaultTenantID, GitHubIssuer, "42")
	if err != nil || id.ID != sub || id.Email != "octo@example.com" || !id.EmailVerified {
		t.Errorf("GitHub user = %+v, %v", id, err)
	}
	unverified, _ := sf.signIn(t, "github", socialtest.Account{GitHubID: 43, Email: "unverified@example.com", EmailVerified: false})
	if id, err := sf.store.Identity(ctx, DefaultTenantID, unverified); err != nil || id.EmailVerified {
		t.Errorf("user with unverified GitHub email = %+v, %v", id, err)
	}
	_, err = sf.social(t, sf.t, "github", socialtest.Account{GitHubID: 44}, SocialStart{})
	wantReject(t, err, ErrInvalidInput, CodeInvalidEmail)
}

func TestProviderSettings(t *testing.T) {
	sf := newSocialFixture(t, true, nil)
	google := Google("google-id", "google secret", "https://acme.example/cb")
	settings := TenantSettings{Providers: []Provider{google, GitHub("gh-id", "gh secret", "https://acme.example/gh")}}
	created := sf.createTenant(t, "acme", settings)
	if got := created.Settings().Providers; !slices.EqualFunc(got, settings.Providers, equalProvider) {
		t.Errorf("Providers = %+v", got)
	}
	raw, err := sf.store.Tenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw.Settings, []byte("google secret")) || bytes.Contains(raw.Settings, []byte("gh secret")) {
		t.Errorf("stored settings hold a secret: %s", raw.Settings)
	}
	loaded, err := sf.a.Tenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Settings().Providers; !slices.EqualFunc(got, settings.Providers, equalProvider) {
		t.Errorf("loaded Providers = %+v", got)
	}

	// A sealed secret moved to another provider does not open.
	moved := strings.Replace(string(raw.Settings), `"issuer":"`+GoogleIssuer+`"`, `"issuer":"https://evil.example"`, 1)
	if moved == string(raw.Settings) {
		t.Fatalf("issuer not found in %s", raw.Settings)
	}
	raw.Settings = []byte(moved)
	if err := sf.store.UpdateTenant(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := sf.a.Tenant(ctx, "acme"); err == nil || CodeOf(err) != "" {
		t.Errorf("tenant with a moved secret: %v", err)
	}

	noSecrets, err := New(Config{Store: NewMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noSecrets.CreateTenant(ctx, "acme", settings); err == nil || CodeOf(err) != "" {
		t.Errorf("CreateTenant without Secrets: %v", err)
	}
	public := idpProvider(sf.idp, false)
	public.ClientSecret = ""
	if _, err := noSecrets.CreateTenant(ctx, "acme", TenantSettings{Providers: []Provider{public}}); err != nil {
		t.Errorf("CreateTenant with a public client without Secrets: %v", err)
	}

	for name, edit := range map[string]func(*Provider){
		"no ID":            func(p *Provider) { p.ID = "" },
		"uppercase ID":     func(p *Provider) { p.ID = "Google" },
		"long ID":          func(p *Provider) { p.ID = strings.Repeat("g", 33) },
		"unknown kind":     func(p *Provider) { p.Kind = "saml" },
		"no issuer":        func(p *Provider) { p.Issuer = "" },
		"http issuer":      func(p *Provider) { p.Issuer = "http://accounts.example" },
		"issuer query":     func(p *Provider) { p.Issuer += "?x=1" },
		"no client ID":     func(p *Provider) { p.ClientID = "" },
		"no redirect":      func(p *Provider) { p.RedirectURL = "" },
		"http redirect":    func(p *Provider) { p.RedirectURL = "http://acme.example/cb" },
		"redirect hash":    func(p *Provider) { p.RedirectURL += "#x" },
		"bad scope":        func(p *Provider) { p.Scopes = []string{"a b"} },
		"GitHub issuer":    func(p *Provider) { *p = GitHub("id", "s", "https://acme.example/cb"); p.Issuer = GoogleIssuer },
		"GitHub no secret": func(p *Provider) { *p = GitHub("id", "", "https://acme.example/cb") },
	} {
		p := google
		edit(&p)
		if _, err := sf.a.CreateTenant(ctx, "bad", TenantSettings{Providers: []Provider{p}}); CodeOf(err) != CodeInvalidTenantSettings {
			t.Errorf("%s: err = %v, want invalid_tenant_settings", name, err)
		}
	}
	if _, err := sf.a.CreateTenant(ctx, "bad", TenantSettings{Providers: []Provider{google, google}}); CodeOf(err) != CodeInvalidTenantSettings {
		t.Errorf("duplicate provider: %v", err)
	}
	loopback := google
	loopback.RedirectURL = "http://localhost:8080/cb"
	if _, err := sf.a.CreateTenant(ctx, "loopback", TenantSettings{Providers: []Provider{loopback}}); err != nil {
		t.Errorf("loopback redirect: %v", err)
	}
}

func equalProvider(a, b Provider) bool {
	return a.ID == b.ID && a.Kind == b.Kind && a.Issuer == b.Issuer && a.ClientID == b.ClientID && a.ClientSecret == b.ClientSecret &&
		a.RedirectURL == b.RedirectURL && slices.Equal(a.Scopes, b.Scopes) && a.TrustEmail == b.TrustEmail
}

// enrollTOTP enrolls a TOTP key for the user of token and returns it.
func enrollTOTP(t *testing.T, f *fixture, token string) totp.Key {
	t.Helper()
	enrollment, err := f.t.BeginTOTP(ctx, token)
	if err != nil {
		t.Fatal(err)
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
	if _, err := f.t.ConfirmTOTP(ctx, enrollment.Pending, code); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSocialAutoLinkWaitsForSecondFactor(t *testing.T) {
	sf := newSocialFixture(t, true, func(c *Config) { c.TOTP = &TOTPPolicy{} })
	_, s := sf.signIn(t, "idp", account("idp-alice", "alice@example.com", true))
	issued, err := sf.social(t, sf.t, "idp", account("idp-alice", "alice@example.com", true), SocialStart{})
	if err != nil {
		t.Fatal(err)
	}
	key := enrollTOTP(t, sf.fixture, issued.Session.Token)
	sf.clock.advance(time.Minute)

	// Another account that vouches for the address waits for the second
	// factor before it is linked.
	for _, sub := range []string{"idp-abandoned", "idp-second"} {
		res, err := sf.social(t, sf.t, "idp", account(sub, "alice@example.com", true), SocialStart{})
		if err != nil || res.Next != StepSecondFactor {
			t.Fatalf("%s: CompleteSocial = %+v, %v", sub, res, err)
		}
		if _, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, sub); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("%s: linked before the second factor: %v", sub, err)
		}
		if sub == "idp-abandoned" {
			if _, err := sf.t.Continue(ctx, res.Pending, TOTPCode("000000")); CodeOf(err) != CodeInvalidSecondFactor {
				t.Fatalf("wrong code: %v", err)
			}
			continue
		}
		code, err := key.Code(sf.clock.now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sf.t.Continue(ctx, res.Pending, TOTPCode(code)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, "idp-abandoned"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("abandoned sign-in was linked: %v", err)
	}
	got, err := sf.store.IdentityByLink(ctx, DefaultTenantID, sf.idp.URL, "idp-second")
	if err != nil || got.ID != s.Subject {
		t.Errorf("link after the second factor = %+v, %v, want user %s", got, err, s.Subject)
	}
}
