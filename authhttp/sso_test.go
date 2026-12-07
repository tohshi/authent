package authhttp_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/samltest"
	"github.com/tohshi/authent/internal/socialtest"
	"github.com/tohshi/authent/rebac"
)

type txtRecords map[string]string

func (r txtRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := r[name]; ok {
		return []string{v}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

var ssoConfirmationValue = regexp.MustCompile(`name="confirmation" value="([^"]+)"`)

func confirmSSO(t *testing.T, c *client, params url.Values) response {
	t.Helper()
	page := c.do("GET", "/sso/start?"+params.Encode(), "")
	page.want(t, http.StatusOK, "")
	if page.Header().Get("Location") != "" || strings.Contains(page.Header().Get("Set-Cookie"), authhttp.SocialCookieName) {
		t.Fatalf("confirmation page started a flow: %v", page.Header())
	}
	match := ssoConfirmationValue.FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("confirmation form is missing its token")
	}
	contentType := func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }
	c.do("POST", "/sso/start", params.Encode(), contentType).want(t, http.StatusForbidden, authent.CodeForbidden)
	params.Set("confirmation", match[1])
	return c.do("POST", "/sso/start", params.Encode(), contentType)
}

func TestSSOBrowserFlow(t *testing.T) {
	ctx := t.Context()
	idp := socialtest.NewOIDC(t)
	schema, err := rebac.ParseSchema("type user\ntype organization { relation member: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	dns := txtRecords{}
	secrets, err := authent.AESGCM(authent.Key{ID: "test", Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}}, HTTPClient: idp.Client(), Secrets: secrets,
		ReBAC: schema, Organizations: &authent.OrganizationPolicy{Roles: []string{"member"}}, Resolver: dns,
		Tenant: &authent.TenantSettings{Domain: "app.example", Origins: []string{"https://app.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	orgs := a.Default().Organizations()
	org, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	d, err := orgs.AddDomain(ctx, org.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dns[d.RecordName] = d.RecordValue
	if _, err := orgs.VerifyDomain(ctx, org.ID, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := orgs.UpdateSettings(ctx, org.ID, authent.OrganizationSettings{
		Provider: &authent.Provider{Kind: authent.ProviderOIDC, Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
			RedirectURL: "https://app.example/sso/callback"},
		JoinRole: "member",
	}); err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}

	c.do("POST", "/sso/start", `{"email":"bob@elsewhere.example"}`).want(t, http.StatusNotFound, authent.CodeSSONotConfigured)
	res := c.do("POST", "/sso/start", `{"email":"alice@example.com"}`)
	res.want(t, http.StatusOK, "")
	if u, _ := res.body["url"].(string); !strings.HasPrefix(u, idp.URL) {
		t.Errorf("url = %v", res.body["url"])
	}

	res = confirmSSO(t, c, url.Values{"email": {"alice@example.com"}, "return_to": {"/home"}})
	authURL := res.location(t)
	if authURL.Query().Get("redirect_uri") != "https://app.example/sso/callback" {
		t.Errorf("authorization URL = %s", authURL)
	}
	state, code := idp.Authorize(authURL.String(), alice())
	res = c.do("GET", "/sso/callback?"+url.Values{"state": {state}, "code": {code}}.Encode(), "")
	if got := res.location(t).String(); got != "/home" {
		t.Errorf("redirect to %s, want /home", got)
	}
	res = c.do("GET", "/session", "")
	res.want(t, http.StatusOK, "")
	if sso, _ := res.body["sso"].([]any); len(sso) != 1 || sso[0] != org.ID {
		t.Errorf("session = %v", res.body)
	}
	// The explicit organization is returned after a browser redirect.
	res = confirmSSO(t, c, url.Values{"organization": {org.ID}, "return_to": {"/home"}})
	state, code = idp.Authorize(res.location(t).String(), alice())
	res = c.do("GET", "/sso/callback?"+url.Values{"state": {state}, "code": {code}}.Encode(), "")
	if got := res.location(t).String(); got != "/home" {
		t.Errorf("scoped SSO redirect = %q, want /home", got)
	}
	res = c.do("GET", "/session", "")
	res.want(t, http.StatusOK, "")
	if res.body["organization"] != org.ID {
		t.Fatalf("scoped SSO session = %v", res.body)
	}

	// The JSON endpoint scopes password sign-in through the same organization.
	const password = "correct horse battery staple for HTTP tests"
	user, err := a.Default().Users().CreatePassword(ctx, authent.SignUp{Email: "password@example.com", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"email":"password@example.com","password":%q,"organization":%q}`, password, org.ID)
	c.do("POST", "/sign-in", body).want(t, http.StatusForbidden, authent.CodeOrganizationMembershipRequired)
	if _, err := orgs.SetMember(ctx, org.ID, user, "member"); err != nil {
		t.Fatal(err)
	}
	res = c.do("POST", "/sign-in", body)
	res.want(t, http.StatusOK, "")
	if res.body["organization"] != org.ID {
		t.Fatalf("scoped password result = %v", res.body)
	}
	c.do("GET", "/sso/start?invitation_token=secret", "").want(t, http.StatusBadRequest, authent.CodeInvalidRequest)

	// The callback of a social login cannot complete it.
	res = confirmSSO(t, c, url.Values{"organization": {org.ID}})
	state, code = idp.Authorize(res.location(t).String(), alice())
	c.do("GET", "/social/idp/callback?"+url.Values{"state": {state}, "code": {code}}.Encode(), "").
		want(t, http.StatusUnauthorized, authent.CodeInvalidPending)
}

func TestSAMLBrowserFlow(t *testing.T) {
	ctx := t.Context()
	idp := samltest.New(t)
	schema, err := rebac.ParseSchema("type user\ntype organization { relation member: [user] }", nil)
	if err != nil {
		t.Fatal(err)
	}
	dns := txtRecords{}
	a, err := authent.New(authent.Config{
		Store: authent.NewMemoryStore(), Password: &authent.PasswordPolicy{Blocklist: []string{"test only blocked password"}},
		ReBAC: schema, Organizations: &authent.OrganizationPolicy{Roles: []string{"member"}}, Resolver: dns,
		Tenant: &authent.TenantSettings{Domain: "app.example", Origins: []string{"https://app.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	orgs := a.Default().Organizations()
	org, err := orgs.Create(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	d, err := orgs.AddDomain(ctx, org.ID, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	dns[d.RecordName] = d.RecordValue
	if _, err := orgs.VerifyDomain(ctx, org.ID, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := orgs.UpdateSettings(ctx, org.ID, authent.OrganizationSettings{
		SAML: &authent.SAMLProvider{
			EntityID: idp.EntityID, SSOURL: idp.SSOURL, Certificates: []*x509.Certificate{idp.Cert},
			SPEntityID: "https://app.example/saml/" + org.ID, ACSURL: "https://app.example/sso/saml/acs",
		},
		JoinRole: "member",
	}); err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, h: authhttp.New(a, authhttp.Options{})}

	res := c.do("GET", "/sso/saml/metadata?organization="+org.ID, "")
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/samlmetadata+xml" ||
		!strings.Contains(res.Body.String(), `Location="https://app.example/sso/saml/acs"`) {
		t.Errorf("metadata = %d %s", res.Code, res.Body)
	}
	c.do("GET", "/sso/saml/metadata?organization=unknown", "").want(t, http.StatusNotFound, authent.CodeOrganizationNotFound)

	res = confirmSSO(t, c, url.Values{"email": {"alice@example.com"}, "return_to": {"/home"}})
	authURL := res.location(t)
	var flow *http.Cookie
	for _, cookie := range res.Result().Cookies() {
		if cookie.Name == authhttp.SocialCookieName+".default" {
			flow = cookie
		}
	}
	if flow == nil || flow.SameSite != http.SameSiteNoneMode || !flow.Secure || !flow.HttpOnly {
		t.Errorf("flow cookie = %+v, want Secure, HttpOnly and SameSite=None", flow)
	}
	// The identity provider posts the response from its own site.
	acs := func(form url.Values) response {
		return c.do("POST", "/sso/saml/acs", form.Encode(), func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "https://idp.example.net")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		})
	}
	response := idp.Respond(t, authURL.String(), samltest.Account{NameID: "00u1", Attributes: map[string][]string{"email": {"alice@example.com"}}})
	res = acs(url.Values{"SAMLResponse": {response}, "RelayState": {"ignored"}})
	if got := res.location(t).String(); got != "/home" {
		t.Errorf("redirect to %s, want /home", got)
	}
	res = c.do("GET", "/session", "")
	res.want(t, http.StatusOK, "")
	if sso, _ := res.body["sso"].([]any); len(sso) != 1 || sso[0] != org.ID {
		t.Errorf("session = %v", res.body)
	}

	// The flow is bound to the browser that started it.
	other := &client{t: t, h: c.h}
	res = confirmSSO(t, other, url.Values{"organization": {org.ID}})
	response = idp.Respond(t, res.location(t).String(), samltest.Account{NameID: "00u2"})
	acs(url.Values{"SAMLResponse": {response}}).want(t, http.StatusUnauthorized, authent.CodeInvalidPending)
	acs(url.Values{}).want(t, http.StatusBadRequest, authent.CodeInvalidRequest)
	acs(url.Values{"SAMLResponse": {strings.Repeat("A", 1<<20)}}).want(t, http.StatusRequestEntityTooLarge, authhttp.CodeRequestTooLarge)
}
