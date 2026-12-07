package authent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/tohshi/authent/internal/samltest"
)

type samlFixture struct {
	*ssoFixture
	saml *samltest.IdP
}

// newSAMLFixture returns a tenant with an organization that has verified
// example.com and signs in with a fake SAML identity provider.
func newSAMLFixture(t *testing.T, mailer Mailer, settings OrganizationSettings) *samlFixture {
	t.Helper()
	idp := samltest.New(t)
	f := &samlFixture{ssoFixture: newSSOFixture(t, mailer, OrganizationSettings{}), saml: idp}
	idp.Now = f.clock.now
	if settings.SAML == nil {
		settings.SAML = samlSettings(idp, f.org.ID)
	}
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, settings); err != nil {
		t.Fatal(err)
	}
	return f
}

func samlSettings(idp *samltest.IdP, org string) *SAMLProvider {
	return &SAMLProvider{
		EntityID: idp.EntityID, SSOURL: idp.SSOURL, Certificates: []*x509.Certificate{idp.Cert},
		SPEntityID: appOrigin + "/saml/" + org, ACSURL: appOrigin + "/auth/sso/saml/acs",
	}
}

func samlAccount(nameID, email string) samltest.Account {
	a := samltest.Account{NameID: nameID}
	if email != "" {
		a.Attributes = map[string][]string{"email": {email}}
	}
	return a
}

func (f *samlFixture) sso(t *testing.T, in SSOStart, a samltest.Account) (*Result, error) {
	t.Helper()
	r, err := f.t.StartSSO(ctx, in)
	if err != nil {
		t.Fatalf("StartSSO: %v", err)
	}
	return f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: f.saml.Respond(t, r.URL, a)})
}

func (f *samlFixture) session(t *testing.T, in SSOStart, a samltest.Account) *Session {
	t.Helper()
	res, err := f.sso(t, in, a)
	if err != nil || res.Session == nil {
		t.Fatalf("CompleteSSO = %+v, %v", res, err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSAML(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{JoinRole: "member"})
	r, err := f.t.StartSSO(ctx, SSOStart{Email: "alice@example.com", ReturnTo: "/home"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.URL, f.saml.SSOURL+"?SAMLRequest=") || len(r.Pending) != 43 {
		t.Errorf("StartSSO = %+v", r)
	}
	req := samltest.ParseRequest(t, r.URL)
	if req.ACS != appOrigin+"/auth/sso/saml/acs" || req.Issuer != appOrigin+"/saml/"+f.org.ID {
		t.Errorf("request = %+v", req)
	}

	// A new user in a verified domain is created verified and joins.
	res, err := f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: f.saml.Response(t, req, samlAccount("00u1", "Alice@Example.com"))})
	if err != nil || res.Session == nil || res.ReturnTo != "/home" {
		t.Fatalf("CompleteSSO = %+v, %v", res, err)
	}
	s, err := f.t.Session(ctx, res.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.SSO, []string{f.org.ID}) || !slices.Equal(s.AMR, []string{"fed"}) {
		t.Errorf("session = %+v", s)
	}
	alice, err := f.t.Users().Get(ctx, s.Subject)
	if err != nil || alice.Email != "alice@example.com" || !alice.EmailVerified {
		t.Errorf("user = %+v, %v", alice, err)
	}
	if ms, err := f.orgs.Memberships(ctx, s.Subject); err != nil || !slices.Equal(ms, []Membership{{f.org.ID, s.Subject, "member"}}) {
		t.Errorf("Memberships = %+v, %v", ms, err)
	}
	links, err := f.t.Users().Links(ctx, s.Subject)
	if err != nil || len(links) != 1 || links[0].Issuer != "saml:"+f.org.ID+":"+f.saml.EntityID || links[0].Subject != "00u1" {
		t.Errorf("Links = %+v, %v", links, err)
	}

	// The link signs the same user in again, whatever the address.
	if again := f.session(t, SSOStart{Organization: f.org.ID}, samlAccount("00u1", "renamed@example.com")); again.Subject != s.Subject {
		t.Errorf("second sign-in = %s, want %s", again.Subject, s.Subject)
	}
	// A NameID in the emailAddress format is the address without an
	// attribute, and a signed response does as well as a signed assertion.
	bob := f.session(t, SSOStart{Email: "bob@example.com"}, samltest.Account{
		NameID: "bob@example.com", NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", SignResponse: true,
	})
	if u, err := f.t.Users().Get(ctx, bob.Subject); err != nil || u.Email != "bob@example.com" || !u.EmailVerified {
		t.Errorf("user = %+v, %v", u, err)
	}

	// The provider does not vouch for other domains, and cannot take over
	// an existing account of the domain whose address is not verified.
	other := f.session(t, SSOStart{Email: "dave@example.com"}, samlAccount("00u3", "dave@elsewhere.example"))
	if u, err := f.t.Users().Get(ctx, other.Subject); err != nil || u.EmailVerified {
		t.Errorf("user outside the verified domain = %+v, %v, want unverified", u, err)
	}
	f.createPasswordSession(t, "carol@example.com")
	_, err = f.sso(t, SSOStart{Organization: f.org.ID}, samlAccount("00u4", "carol@example.com"))
	wantReject(t, err, ErrConflict, CodeAccountExists)
	// Several addresses are none.
	_, err = f.sso(t, SSOStart{Organization: f.org.ID}, samltest.Account{NameID: "00u5", Attributes: map[string][]string{"email": {"e@example.com", "f@example.com"}}})
	wantReject(t, err, ErrInvalidInput, CodeInvalidEmail)
	// A transient NameID cannot be linked.
	_, err = f.sso(t, SSOStart{Organization: f.org.ID}, samltest.Account{
		NameID: "_t1", NameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", Attributes: map[string][]string{"email": {"t@example.com"}},
	})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
}

func TestSAMLRejects(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{})
	start := func() (*Redirect, samltest.Request) {
		r, err := f.t.StartSSO(ctx, SSOStart{Email: "alice@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return r, samltest.ParseRequest(t, r.URL)
	}
	alice := samlAccount("00u1", "alice@example.com")

	r, req := start()
	_, err := f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: f.saml.Response(t, req, samltest.Account{Status: "urn:oasis:names:tc:SAML:2.0:status:Requester"})})
	wantReject(t, err, ErrUnauthenticated, CodeProviderDenied)

	// A response to another request, as an attacker would post to a
	// victim's browser.
	r, _ = start()
	_, other := start()
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: f.saml.Response(t, other, alice)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// The flow is single-use.
	r, req = start()
	response := f.saml.Response(t, req, alice)
	if _, err := f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: response}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: response})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// A key that the organization does not trust.
	stranger := samltest.New(t)
	stranger.EntityID, stranger.Now = f.saml.EntityID, f.clock.now
	r, req = start()
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: stranger.Response(t, req, alice)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	// A response with a changed NameID.
	r, req = start()
	resp := f.saml.Response(t, req, alice)
	raw, _ := base64.StdEncoding.DecodeString(resp)
	tampered := base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), ">00u1<", ">00u2<", 1)))
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: tampered})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	// An expired response.
	r, req = start()
	resp = f.saml.Response(t, req, alice)
	f.clock.advance(9 * 60e9)
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: resp})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)

	// An OAuth callback does not end a SAML flow, nor a SAMLResponse an
	// OpenID one.
	r, _ = start()
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, State: "s", Code: "c"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	r, _ = start()
	_, err = f.t.CompleteSocial(ctx, SocialCallback{Provider: "idp", Pending: r.Pending, SAMLResponse: "x"})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
	oidc := newSSOFixture(t, nil, OrganizationSettings{})
	r, err = oidc.t.StartSSO(ctx, SSOStart{Organization: oidc.org.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, err = oidc.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: response})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)

	// A flow whose organization switched to an OpenID Provider meanwhile.
	r, req = start()
	p := idpProvider(f.idp, false)
	p.RedirectURL = appOrigin + "/auth/sso/callback"
	if err := f.orgs.UpdateSettings(ctx, f.org.ID, OrganizationSettings{Provider: &p}); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.CompleteSSO(ctx, SocialCallback{Pending: r.Pending, SAMLResponse: f.saml.Response(t, req, alice)})
	wantReject(t, err, ErrUnauthenticated, CodeInvalidPending)
}

// TestSAMLReplay checks that an assertion is used once even for the same
// request.
func TestSAMLReplay(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{})
	r, err := f.t.StartSSO(ctx, SSOStart{Organization: f.org.ID})
	if err != nil {
		t.Fatal(err)
	}
	req := samltest.ParseRequest(t, r.URL)
	response := f.saml.Response(t, req, samlAccount("00u1", "alice@example.com"))
	s, err := f.orgs.Settings(ctx, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.t.finishSAML(ctx, f.org.ID, *s.SAML, req.ID, response); err != nil {
		t.Fatal(err)
	}
	_, err = f.t.finishSAML(ctx, f.org.ID, *s.SAML, req.ID, response)
	wantReject(t, err, ErrUnauthenticated, CodeInvalidCredentials)
}

// TestSAMLOrganizationsAreSeparate checks that an organization that
// configures the entity ID and key of another organization's identity
// provider can neither sign in the users linked through it nor pose as
// its service provider.
func TestSAMLOrganizationsAreSeparate(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{})
	alice := f.session(t, SSOStart{Email: "alice@example.com"}, samlAccount("00u1", "alice@example.com"))
	evil, err := f.orgs.Create(ctx, "Evil")
	if err != nil {
		t.Fatal(err)
	}
	// The service provider entity ID is the identity provider's audience.
	err = f.orgs.UpdateSettings(ctx, evil.ID, OrganizationSettings{SAML: samlSettings(f.saml, f.org.ID)})
	wantReject(t, err, ErrInvalidInput, CodeInvalidOrganizationSettings)

	if err := f.orgs.UpdateSettings(ctx, evil.ID, OrganizationSettings{SAML: samlSettings(f.saml, evil.ID)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.orgs.SetMember(ctx, evil.ID, alice.Subject, "member"); err != nil {
		t.Fatal(err)
	}
	_, err = f.sso(t, SSOStart{Organization: evil.ID}, samlAccount("00u1", "mallory@evil.example"))
	wantReject(t, err, ErrForbidden, CodeOrganizationMembershipRequired)
	_, err = f.sso(t, SSOStart{Organization: evil.ID}, samlAccount("00u2", "alice@example.com"))
	wantReject(t, err, ErrConflict, CodeAccountExists)
}

func TestSAMLPolicy(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{JoinRole: "member", RequireProvider: true})
	s := f.session(t, SSOStart{Email: "alice@example.com"}, samlAccount("00u1", "alice@example.com"))
	if !slices.Contains(s.SSO, f.org.ID) {
		t.Errorf("session = %+v", s)
	}
}

func TestSAMLSettings(t *testing.T) {
	f := newSAMLFixture(t, nil, OrganizationSettings{})
	got, err := f.orgs.Settings(ctx, f.org.ID)
	if err != nil || got.SAML == nil || got.Provider != nil || !got.SAML.Certificates[0].Equal(f.saml.Cert) ||
		got.SAML.EntityID != f.saml.EntityID || got.SAML.ACSURL != appOrigin+"/auth/sso/saml/acs" {
		t.Fatalf("Settings = %+v, %v", got, err)
	}
	md, err := f.orgs.SAMLMetadata(ctx, f.org.ID)
	if err != nil || !strings.Contains(string(md), `entityID="`+appOrigin+`/saml/`+f.org.ID+`"`) ||
		!strings.Contains(string(md), `Location="`+appOrigin+`/auth/sso/saml/acs"`) {
		t.Errorf("SAMLMetadata = %s, %v", md, err)
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(e func(*SAMLProvider)) OrganizationSettings {
		p := samlSettings(f.saml, f.org.ID)
		e(p)
		return OrganizationSettings{SAML: p}
	}
	oidc := idpProvider(f.idp, false)
	oidc.RedirectURL = appOrigin + "/auth/sso/callback"
	for name, s := range map[string]OrganizationSettings{
		"both":           {Provider: &oidc, SAML: samlSettings(f.saml, f.org.ID)},
		"SP entity ID":   edit(func(p *SAMLProvider) { p.SPEntityID = appOrigin + "/saml" }),
		"no certificate": edit(func(p *SAMLProvider) { p.Certificates = nil }),
		"weak key":       edit(func(p *SAMLProvider) { p.Certificates = []*x509.Certificate{samltest.Certificate(t, weak)} }),
		"http ACS":       edit(func(p *SAMLProvider) { p.ACSURL = "http://app.example/acs" }),
		"SSO fragment":   edit(func(p *SAMLProvider) { p.SSOURL += "#x" }),
		"no entity ID":   edit(func(p *SAMLProvider) { p.EntityID = "" }),
		"long entity ID": edit(func(p *SAMLProvider) { p.SPEntityID = "urn:" + strings.Repeat("x", 400) + f.org.ID }),
		"padded":         edit(func(p *SAMLProvider) { p.EntityID += " " }),
	} {
		err := f.orgs.UpdateSettings(ctx, f.org.ID, s)
		if CodeOf(err) != CodeInvalidOrganizationSettings {
			t.Errorf("%s: UpdateSettings = %v", name, err)
		}
	}

	globex, err := f.orgs.Create(ctx, "Globex")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.orgs.SAMLMetadata(ctx, globex.ID)
	wantReject(t, err, ErrNotFound, CodeSSONotConfigured)
}

func TestParseSAMLMetadata(t *testing.T) {
	idp := samltest.New(t)
	cert := base64.StdEncoding.EncodeToString(idp.Cert.Raw)
	md := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + idp.EntityID + `">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + cert + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + idp.SSOURL + `"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`
	p, err := ParseSAMLMetadata([]byte(md))
	if err != nil {
		t.Fatal(err)
	}
	if p.EntityID != idp.EntityID || p.SSOURL != idp.SSOURL || len(p.Certificates) != 1 || !p.Certificates[0].Equal(idp.Cert) {
		t.Errorf("ParseSAMLMetadata = %+v", p)
	}
	for _, bad := range []string{
		`<!DOCTYPE x [<!ENTITY a "b">]><x/>`,
		strings.Replace(md, cert, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "X"})), 1),
	} {
		_, err := ParseSAMLMetadata([]byte(bad))
		wantReject(t, err, ErrInvalidInput, CodeInvalidOrganizationSettings)
	}
}
