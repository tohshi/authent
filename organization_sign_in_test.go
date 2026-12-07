package authent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/socialtest"
	"github.com/tohshi/authent/internal/totp"
)

func (f *ssoFixture) shareDomain(t *testing.T) *Organization {
	t.Helper()
	other, err := f.orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	claim, err := f.orgs.AddDomain(ctx, other.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	f.dns[claim.RecordName] = append(f.dns[claim.RecordName], claim.RecordValue)
	if _, err := f.orgs.VerifyDomain(ctx, other.ID, claim.Name); err != nil {
		t.Fatal(err)
	}
	return other
}

func assertOrganizationSignIn(t *testing.T, tenant *Tenant, res *Result, org, subject string, sso []string) *Session {
	t.Helper()
	if res == nil || res.Next != StepDone || res.Organization != org || res.Session == nil {
		t.Fatalf("sign-in = %+v, want session for %s", res, org)
	}
	s, err := tenant.Session(ctx, res.Session.Token)
	if err != nil || s.Organization != org || s.Subject != subject || !slices.Equal(s.SSO, sso) {
		t.Fatalf("session = %+v, %v, want organization %s, subject %s, SSO %v", s, err, org, subject, sso)
	}
	return s
}

func TestSharedDomainSSORoutesAndBindsOrganization(t *testing.T) {
	mail := &testMailer{}
	f := newSSOFixture(t, mail, OrganizationSettings{JoinRole: "member", RequireProvider: true})
	email := "alice@example.com"
	old, err := f.t.StartSSO(ctx, SSOStart{Email: email})
	if err != nil {
		t.Fatal(err)
	}
	other := f.shareDomain(t)
	secondIDP := socialtest.NewOIDC(t)
	secondIDP.Now = f.clock.now
	provider := idpProvider(secondIDP, false)
	provider.RedirectURL = appOrigin + "/auth/sso/callback"
	if err := f.orgs.UpdateSettings(ctx, other.ID, OrganizationSettings{Provider: &provider, JoinRole: "member", RequireProvider: true}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.StartSSO(ctx, SSOStart{Email: email})
	wantReject(t, err, ErrInvalidInput, CodeSSOOrganizationRequired)
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: old.Pending})
	wantReject(t, err, ErrInvalidInput, CodeSSOOrganizationRequired)

	alice, _ := verifiedSession(t, f.fixture, mail, email)
	if memberships, err := f.orgs.Memberships(ctx, alice); err != nil || len(memberships) != 0 {
		t.Fatalf("unscoped password sign-in provisioned a membership: %v, %v", memberships, err)
	}
	if _, err := f.orgs.SetMember(ctx, f.org.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	start := func(org string, idp *socialtest.Server) *Redirect {
		t.Helper()
		r, err := f.t.StartSSO(ctx, SSOStart{Organization: org, Email: email, ReturnTo: "/home"})
		if err != nil || !strings.HasPrefix(r.URL, idp.URL+"/authorize?") {
			t.Fatalf("StartSSO(%s) = %+v, %v, want %s", org, r, err, idp.URL)
		}
		return r
	}
	callback := func(r *Redirect, idp *socialtest.Server) SocialCallback {
		state, code := idp.Authorize(r.URL, account("alice-at-idp", email, false))
		return SocialCallback{Pending: r.Pending, State: state, Code: code}
	}
	acme := start(f.org.ID, f.idp)
	globex := start(other.ID, secondIDP)
	cb := callback(acme, f.idp)
	cb.Pending = globex.Pending
	_, err = f.t.CompleteSSO(ctx, cb)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	res, err := f.t.CompleteSSO(ctx, callback(acme, f.idp))
	if err != nil || res.ReturnTo != "/home" {
		t.Fatalf("Acme callback = %+v, %v", res, err)
	}
	assertOrganizationSignIn(t, f.t, res, f.org.ID, alice, []string{f.org.ID})
	_, err = f.t.CompleteSSO(ctx, callback(start(other.ID, secondIDP), secondIDP))
	wantReject(t, err, ErrForbidden, CodeOrganizationMembershipRequired)

	if _, err := f.orgs.SetMember(ctx, other.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	res, err = f.t.CompleteSSO(ctx, callback(start(other.ID, secondIDP), secondIDP))
	if err != nil {
		t.Fatal(err)
	}
	assertOrganizationSignIn(t, f.t, res, other.ID, alice, []string{other.ID})
	_, err = f.t.SignInPassword(ctx, Password{Email: email, Password: pw}, PasswordSignInOptions{Organization: other.ID})
	wantReject(t, err, ErrForbidden, CodeSSORequired)
}

func TestOrganizationPasswordInvitationAndChallenge(t *testing.T) {
	mail := &testMailer{}
	f := newSSOFixture(t, mail, OrganizationSettings{}, func(c *Config) {
		c.SignInChallenge = challengePolicy()
	})
	other := f.shareDomain(t)
	if _, err := f.t.SignUp(ctx, SignUp(challengePassword)); err != nil {
		t.Fatal(err)
	}
	if err := f.t.VerifyEmail(ctx, lastMail(t, mail, MailVerifyEmail).Token); err != nil {
		t.Fatal(err)
	}
	alice, err := f.t.a.core.IdentityByEmail(ctx, f.t.id, challengePassword.Email)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.t.SignInPassword(ctx, challengePassword, PasswordSignInOptions{Organization: other.ID})
	wantReject(t, err, ErrForbidden, CodeOrganizationMembershipRequired)
	inv, err := f.orgs.Invite(ctx, other.ID, Invite{Email: challengePassword.Email, Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	opts := PasswordSignInOptions{InvitationToken: lastMail(t, mail, MailInvitation).Token}
	_, err = f.t.SignInPassword(ctx, challengePassword, PasswordSignInOptions{Organization: f.org.ID, InvitationToken: opts.InvitationToken})
	wantReject(t, err, ErrForbidden, CodeInvitationMismatch)

	pending, proof := startChallenge(t, f.t, opts)
	if pending.Organization != other.ID {
		t.Fatalf("challenge organization = %q, want %q", pending.Organization, other.ID)
	}
	if err := f.orgs.RevokeInvitation(ctx, other.ID, inv.ID); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Continue(ctx, pending.Pending, proof)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)

	if _, err := f.orgs.Invite(ctx, other.ID, Invite{Email: challengePassword.Email, Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	opts.InvitationToken = lastMail(t, mail, MailInvitation).Token
	pending, proof = startChallenge(t, f.t, opts)
	proof.Browser.Organization = f.org.ID
	res, err := f.t.Continue(ctx, pending.Pending, proof)
	if err != nil {
		t.Fatal(err)
	}
	assertOrganizationSignIn(t, f.t, res, other.ID, alice.ID, nil)
	roles, err := f.orgs.Memberships(ctx, alice.ID)
	if err != nil || !slices.Equal(roles, []Membership{{Organization: other.ID, User: alice.ID, Role: "admin"}}) {
		t.Fatalf("memberships = %v, %v", roles, err)
	}
	_, err = f.t.SignInPassword(ctx, challengePassword, opts)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
}

func TestOrganizationMFAEnrollmentAndContinuation(t *testing.T) {
	mail := &testMailer{}
	f := newSSOFixture(t, mail, OrganizationSettings{}, func(c *Config) {
		c.TOTP = &TOTPPolicy{}
	})
	other := f.shareDomain(t)
	alice, _ := verifiedSession(t, f.fixture, mail, challengePassword.Email)
	if _, err := f.orgs.SetMember(ctx, other.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	if err := f.orgs.UpdateSettings(ctx, other.ID, OrganizationSettings{RequireMFA: true}); err != nil {
		t.Fatal(err)
	}
	opts := PasswordSignInOptions{Organization: other.ID}
	res, err := f.t.SignInPassword(ctx, challengePassword, opts)
	if err != nil || res.Next != StepEnrollFactor || res.Session != nil || res.Organization != other.ID {
		t.Fatalf("sign-in before enrollment = %+v, %v", res, err)
	}
	enrollment, err := f.t.BeginMFATOTP(ctx, lastMail(t, mail, MailMFAEnrollment).Token)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := totp.ParseURI(enrollment.URI)
	if err != nil {
		t.Fatal(err)
	}
	code, err := uri.Key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := f.t.ConfirmTOTP(ctx, enrollment.Pending, code)
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.t.SignInPassword(ctx, challengePassword, opts)
	if err != nil || res.Next != StepSecondFactor || res.Session != nil || res.Organization != other.ID {
		t.Fatalf("sign-in after enrollment = %+v, %v", res, err)
	}
	if _, err := f.orgs.RemoveMember(ctx, other.ID, alice); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.Continue(ctx, res.Pending, RecoveryCode(recovery[0]))
	wantReject(t, err, ErrForbidden, CodeOrganizationMembershipRequired)

	if _, err := f.orgs.SetMember(ctx, other.ID, alice, "member"); err != nil {
		t.Fatal(err)
	}
	res, err = f.t.SignInPassword(ctx, challengePassword, opts)
	if err != nil {
		t.Fatal(err)
	}
	f.clock.advance(time.Minute)
	code, err = uri.Key.Code(f.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	res, err = f.t.Continue(ctx, res.Pending, TOTPCode(code))
	if err != nil {
		t.Fatal(err)
	}
	if s := assertOrganizationSignIn(t, f.t, res, other.ID, alice, nil); s.ACR != acrMFA {
		t.Fatalf("session ACR = %q, want %q", s.ACR, acrMFA)
	}
}

func TestOrganizationSSOInvitation(t *testing.T) {
	mail := &testMailer{}
	f := newSSOFixture(t, mail, OrganizationSettings{RequireProvider: true})
	f.shareDomain(t)
	email := "alice@example.com"
	if _, err := f.orgs.Invite(ctx, f.org.ID, Invite{Email: email, Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	in := SSOStart{InvitationToken: lastMail(t, mail, MailInvitation).Token}
	_, err := f.sso(t, in, account("bob", "bob@example.com", true))
	wantReject(t, err, ErrForbidden, CodeInvitationMismatch)
	res, err := f.sso(t, in, account("alice", email, true))
	if err != nil || res.Session == nil {
		t.Fatalf("invited sign-in = %+v, %v", res, err)
	}
	user, err := f.t.a.core.IdentityByEmail(ctx, f.t.id, email)
	if err != nil {
		t.Fatal(err)
	}
	assertOrganizationSignIn(t, f.t, res, f.org.ID, user.ID, []string{f.org.ID})
	roles, err := f.orgs.Memberships(ctx, user.ID)
	if err != nil || !slices.Equal(roles, []Membership{{Organization: f.org.ID, User: user.ID, Role: "admin"}}) {
		t.Fatalf("memberships = %v, %v", roles, err)
	}
	_, err = f.t.StartSSO(ctx, in)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidFlowToken)
}
