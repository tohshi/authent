// Package saml_test exercises Authent with an independent SAML service provider.
package saml_test

import (
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"golang.org/x/net/html"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/authhttp"
	"github.com/tohshi/authent/internal/samltest"
)

const (
	idpSSO      = "https://login.example.com/saml/idp/sso"
	idpMetadata = "https://login.example.com/saml/idp/metadata"
	serviceID   = "urn:example:service"
	serviceACS  = "https://service.example.com/saml/acs?application=example&mode=sso"
	relayState  = `opaque-"<&-state`
	userEmail   = "alice@example.com"
	password    = "test-only password for saml"
)

func TestSAMLIdPWithCrewjamServiceProvider(t *testing.T) {
	oldKey, newKey := samltest.New(t), samltest.New(t)
	config := authent.Config{
		Store:    authent.NewMemoryStore(),
		Password: &authent.PasswordPolicy{Blocklist: []string{"disallowed password"}},
		Tenant: &authent.TenantSettings{
			Domain: "login.example.com",
			SAMLServiceProviders: []authent.SAMLServiceProvider{{
				EntityID: serviceID, ACSURL: serviceACS, NameIDFormat: authent.SAMLNameIDEmail,
				Attributes: map[string]authent.SAMLAttributeSource{"email": authent.SAMLAttributeEmail, "uid": authent.SAMLAttributeSubject},
			}},
		},
	}
	handler := samlHandler(t, &config, oldKey, newKey)
	metadata := readMetadata(t, handler)
	sp := &saml.ServiceProvider{
		EntityID: serviceID, AcsURL: *mustURL(t, serviceACS), IDPMetadata: metadata,
		AuthnNameIDFormat:    saml.EmailAddressNameIDFormat,
		RejectSHA1Signatures: true,
	}

	a, err := authent.New(config)
	if err != nil {
		t.Fatal(err)
	}
	id, err := a.Default().Users().Provision(t.Context(), authent.ProvisionUser{
		Email: userEmail, EmailVerified: true, Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "https://login.example.com/sign-in",
		strings.NewReader(`{"email":"`+userEmail+`","password":"`+password+`"}`))
	r.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(login, r)
	if login.Code != http.StatusOK || len(login.Result().Cookies()) != 1 {
		t.Fatalf("sign-in status = %d, body = %s", login.Code, login.Body)
	}
	session := login.Result().Cookies()[0]

	for _, phase := range []struct {
		name    string
		handler http.Handler
	}{
		{"staged", handler},
		{"activated", samlHandler(t, &config, newKey, oldKey)},
	} {
		t.Run(phase.name, func(t *testing.T) {
			requestID, response := finishSSO(t, phase.handler, sp, session)
			assertion, err := sp.ParseResponse(acsRequest(t, response), []string{requestID})
			if err != nil {
				if invalid, ok := errors.AsType[*saml.InvalidResponseError](err); ok {
					t.Fatalf("crewjam ACS refused the response: %v", invalid.PrivateErr)
				}
				t.Fatal(err)
			}
			if assertion.Subject.NameID.Value != userEmail || assertion.Subject.NameID.Format != authent.SAMLNameIDEmail {
				t.Fatalf("NameID = %+v", assertion.Subject.NameID)
			}
			if got := assertion.Subject.SubjectConfirmations[0].SubjectConfirmationData; got.InResponseTo != requestID || got.Recipient != serviceACS {
				t.Fatalf("unexpected bearer confirmation: %+v", got)
			}
			got := make(map[string]string)
			for _, statement := range assertion.AttributeStatements {
				for _, attribute := range statement.Attributes {
					got[attribute.Name] = attribute.Values[0].Value
				}
			}
			if got["email"] != userEmail || got["uid"] != id || response.Get("RelayState") != relayState {
				t.Fatalf("attributes = %v, RelayState = %q", got, response.Get("RelayState"))
			}
			if _, err := sp.ParseResponse(acsRequest(t, response), []string{"different-request"}); err == nil {
				t.Fatal("crewjam accepted a response for a different request")
			}
			if phase.name == "activated" {
				oldOnly := *sp
				oldOnly.IDPMetadata = readMetadata(t, samlHandler(t, &config, oldKey, nil))
				if _, err := oldOnly.ParseResponse(acsRequest(t, response), []string{requestID}); err == nil {
					t.Fatal("crewjam accepted the rotated signature with only the old key trusted")
				}
			}
		})
	}
}

func samlHandler(t *testing.T, config *authent.Config, active, additional *samltest.IdP) *authhttp.Handler {
	t.Helper()
	settings := authent.SAMLIdentityProvider{EntityID: "urn:example:login", SSOURL: idpSSO, Signer: active.Key, Certificate: active.Cert.Raw}
	if additional != nil {
		settings.AdditionalCertificates = [][]byte{additional.Cert.Raw}
	}
	config.SAMLIdentityProviders = map[string]authent.SAMLIdentityProvider{authent.DefaultTenantID: settings}
	a, err := authent.New(*config)
	if err != nil {
		t.Fatal(err)
	}
	return authhttp.New(a, authhttp.Options{})
}

func readMetadata(t *testing.T, handler http.Handler) *saml.EntityDescriptor {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, idpMetadata, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("metadata status = %d: %s", w.Code, w.Body)
	}
	var metadata saml.EntityDescriptor
	if err := xml.Unmarshal(w.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	return &metadata
}

func finishSSO(t *testing.T, handler http.Handler, sp *saml.ServiceProvider, session *http.Cookie) (string, url.Values) {
	t.Helper()
	request, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := request.Redirect(relayState, sp)
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, redirect.String(), nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), serviceID) || len(page.Result().Cookies()) != 1 {
		t.Fatalf("confirmation status = %d: %s", page.Code, page.Body)
	}
	_, confirmation := readForm(t, page.Body.String())
	proof := page.Result().Cookies()[0]
	if !proof.Secure || !proof.HttpOnly || proof.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected confirmation cookie attributes: %+v", proof)
	}
	submit := func(target string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(confirmation.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(session)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := submit(redirect.String(), nil); w.Code != http.StatusForbidden {
		t.Fatalf("confirmation without browser cookie = %d", w.Code)
	}
	changed := *redirect
	query := changed.Query()
	query.Set("RelayState", "changed")
	changed.RawQuery = query.Encode()
	if w := submit(changed.String(), proof); w.Code != http.StatusForbidden {
		t.Fatalf("confirmation for a changed query = %d", w.Code)
	}

	w := submit(redirect.String(), proof)
	if w.Code != http.StatusOK {
		t.Fatalf("SSO status = %d: %s", w.Code, w.Body)
	}
	action, response := readForm(t, w.Body.String())
	if action != serviceACS || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ACS action = %q, cache control = %q", action, w.Header().Get("Cache-Control"))
	}
	if w := submit(redirect.String(), proof); w.Code != http.StatusBadRequest {
		t.Fatalf("replayed request status = %d", w.Code)
	}
	return request.ID, response
}

func acsRequest(t *testing.T, values url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, serviceACS, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	return r
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func readForm(t *testing.T, raw string) (string, url.Values) {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var action string
	values := make(url.Values)
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "form":
			action = htmlAttr(node, "action")
		case "input":
			values.Set(htmlAttr(node, "name"), htmlAttr(node, "value"))
		}
	}
	return action, values
}

func htmlAttr(node *html.Node, name string) string {
	for _, a := range node.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}
