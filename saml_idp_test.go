package authent

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/saml"
	"github.com/tohshi/authent/internal/samltest"
	"github.com/tohshi/authent/store"
)

const (
	outboundSP  = "urn:example:downstream"
	outboundACS = "https://sp.example.com/saml/acs"
)

func samlIdPFixture(t *testing.T) (*fixture, *samltest.IdP) {
	t.Helper()
	key := samltest.New(t)
	return newFixture(t, func(c *Config) {
		c.TOTP = &TOTPPolicy{}
		c.SAMLIdentityProviders = map[string]SAMLIdentityProvider{
			"alpha": {EntityID: key.EntityID, SSOURL: key.SSOURL, Signer: key.Key, Certificate: key.Cert.Raw},
			"beta":  {EntityID: "urn:example:beta", SSOURL: key.SSOURL + "/beta", Signer: key.Key, Certificate: key.Cert.Raw},
		}
	}), key
}

func outboundRequest(t *testing.T, idp *samltest.IdP, now time.Time, sp saml.SP) url.Values {
	t.Helper()
	u, _, err := sp.AuthnRequest(idp.SSOURL, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

func TestSAMLIdPEnforcesTenantAndSessionPolicy(t *testing.T) {
	f, idp := samlIdPFixture(t)
	sp := SAMLServiceProvider{
		EntityID: outboundSP, ACSURL: outboundACS, Attributes: map[string]SAMLAttributeSource{"uid": SAMLAttributeSubject},
	}
	a := f.createTenant(t, "alpha", TenantSettings{SAMLServiceProviders: []SAMLServiceProvider{sp}})
	b := f.createTenant(t, "beta", TenantSettings{})
	_, aSession := provisionPasswordSession(t, a, "alice@example.com")
	_, bSession := provisionPasswordSession(t, b, "alice@example.com")
	a, err := f.a.Tenant(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	// The persisted registration survives a reload and Settings cannot change it.
	settings := a.Settings()
	delete(settings.SAMLServiceProviders[0].Attributes, "uid")
	if a.Settings().SAMLServiceProviders[0].Attributes["uid"] != SAMLAttributeSubject {
		t.Fatal("Settings exposed the live mapping")
	}
	query := outboundRequest(t, idp, f.clock.now(), saml.SP{EntityID: outboundSP, ACSURL: outboundACS})
	for _, token := range []string{"", bSession.Token} {
		response, err := a.CompleteSAMLSignIn(ctx, token, query)
		wantReject(t, err, ErrUnauthenticated, CodeInvalidSession)
		if response != nil {
			t.Fatal("response issued without a valid tenant session")
		}
	}
	// Use beta's own destination to exercise registration isolation.
	betaIdP := *idp
	betaIdP.SSOURL += "/beta"
	betaQuery := outboundRequest(t, &betaIdP, f.clock.now(), saml.SP{EntityID: outboundSP, ACSURL: outboundACS})
	if _, err := b.CompleteSAMLSignIn(ctx, bSession.Token, betaQuery); CodeOf(err) != CodeInvalidRequest {
		t.Fatalf("unregistered SP in beta = %v", err)
	}
	settings = a.Settings()
	settings.Policy = &TenantPolicy{RequireMFA: new(true)}
	a, err = a.UpdateSettings(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := a.CompleteSAMLSignIn(ctx, aSession.Token, query); response != nil || CodeOf(err) != CodeInvalidSession {
		t.Fatalf("old password session after enabling MFA: response issued = %t, error = %v", response != nil, err)
	}
}

func TestSAMLIdPRejectsInvalidRequests(t *testing.T) {
	f, idp := samlIdPFixture(t)
	a := f.createTenant(t, "alpha", TenantSettings{SAMLServiceProviders: []SAMLServiceProvider{{EntityID: outboundSP, ACSURL: outboundACS}}})
	sp := saml.SP{EntityID: outboundSP, ACSURL: outboundACS}
	now := f.clock.now()
	valid := outboundRequest(t, idp, now, sp)
	badDestination := *idp
	badDestination.SSOURL += "/different"
	for name, query := range map[string]url.Values{
		"unknown SP":           outboundRequest(t, idp, now, saml.SP{EntityID: "urn:example:other", ACSURL: sp.ACSURL}),
		"wrong ACS":            outboundRequest(t, idp, now, saml.SP{EntityID: sp.EntityID, ACSURL: sp.ACSURL + "/different"}),
		"wrong destination":    outboundRequest(t, &badDestination, now, sp),
		"expired":              outboundRequest(t, idp, now.Add(-samlRequestLifetime), sp),
		"future":               outboundRequest(t, idp, now.Add(samlRequestFuture+time.Second), sp),
		"duplicate request":    {"SAMLRequest": {valid.Get("SAMLRequest"), valid.Get("SAMLRequest")}},
		"duplicate RelayState": {"SAMLRequest": valid["SAMLRequest"], "RelayState": {"a", "b"}},
		"bad RelayState":       {"SAMLRequest": valid["SAMLRequest"], "RelayState": {strings.Repeat("x", 81)}},
		"signed":               {"SAMLRequest": valid["SAMLRequest"], "Signature": {"something"}},
		"malformed":            {"SAMLRequest": {"o"}},
		"oversized":            {"SAMLRequest": {strings.Repeat("x", 17<<10)}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := a.SAMLSignInServiceProvider(query)
			wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
		})
	}

	for name, xml := range map[string]string{
		"wrong binding":        `ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"`,
		"force authentication": `ForceAuthn="true"`,
		"passive":              `IsPassive="true"`,
		"other ACS index":      `AssertionConsumerServiceIndex="1"`,
		"index and ACS":        `AssertionConsumerServiceIndex="0" AssertionConsumerServiceURL="` + outboundACS + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := `<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" ID="_id" Version="2.0" IssueInstant="` +
				now.UTC().Format(time.RFC3339) + `" ` + xml + `><s:Issuer>` + outboundSP + `</s:Issuer></p:AuthnRequest>`
			var compressed bytes.Buffer
			w, err := flate.NewWriter(&compressed, flate.DefaultCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(doc)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			_, err = a.SAMLSignInServiceProvider(url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(compressed.Bytes())}})
			wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
		})
	}
}

func TestSAMLIdPConcurrentReplayAndAttributeRelease(t *testing.T) {
	f, idp := samlIdPFixture(t)
	config := []SAMLServiceProvider{
		{EntityID: outboundSP, ACSURL: outboundACS, Attributes: map[string]SAMLAttributeSource{
			"uid": SAMLAttributeSubject, "mail": SAMLAttributeEmail,
		}},
		{EntityID: "urn:example:email", ACSURL: outboundACS, NameIDFormat: SAMLNameIDEmail},
	}
	a := f.createTenant(t, "alpha", TenantSettings{SAMLServiceProviders: config})
	user, session := provisionPasswordSession(t, a, "alice@example.com")
	_, err := a.CompleteSAMLSignIn(ctx, session.Token, outboundRequest(t, idp, f.clock.now(), saml.SP{EntityID: config[1].EntityID, ACSURL: outboundACS}))
	wantReject(t, err, ErrForbidden, CodeForbidden)
	sp := saml.SP{EntityID: outboundSP, ACSURL: outboundACS}
	query := outboundRequest(t, idp, f.clock.now(), sp)
	parsed, err := saml.ParseAuthnRequest(query)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	const attempts = 5
	results := make(chan *SAMLSignInResponse, attempts)
	for range attempts {
		wg.Go(func() {
			r, err := a.CompleteSAMLSignIn(ctx, session.Token, query)
			if err != nil {
				wantReject(t, err, ErrInvalidInput, CodeInvalidRequest)
			}
			results <- r
		})
	}
	wg.Wait()
	close(results)
	var successful int
	for r := range results {
		if r == nil {
			continue
		}
		successful++
		assertion, err := (saml.Response{SP: sp, IdP: idp.EntityID, RequestID: parsed.ID,
			Now: f.clock.now(), Keys: []crypto.PublicKey{idp.Cert.PublicKey}}).Verify(r.SAMLResponse)
		if err != nil {
			t.Fatal(err)
		}
		if assertion.NameID == user || assertion.NameIDFormat != SAMLNameIDPersistent ||
			len(assertion.Attributes["mail"]) != 0 || strings.Join(assertion.Attributes["uid"], "") != user {
			t.Fatalf("unexpected assertion: %+v", assertion)
		}
	}
	if successful != 1 {
		t.Fatalf("issued %d responses for the same request", successful)
	}
	a.a.pending = brokenSAMLPending{a.a.pending}
	r, err := a.CompleteSAMLSignIn(ctx, session.Token, outboundRequest(t, idp, f.clock.now(), sp))
	if r != nil || !errors.Is(err, errSAMLPending) {
		t.Fatalf("store failure: response issued = %t, error = %v", r != nil, err)
	}
}

var errSAMLPending = errors.New("test replay store failed")

type brokenSAMLPending struct{ store.PendingStore }

func (brokenSAMLPending) PutPending(context.Context, string, string, store.Pending) error {
	return errSAMLPending
}

func TestSAMLIdPRejectsInvalidConfiguration(t *testing.T) {
	active, other := samltest.New(t), samltest.New(t)
	idp := SAMLIdentityProvider{EntityID: active.EntityID, SSOURL: active.SSOURL, Signer: active.Key, Certificate: active.Cert.Raw}
	for name, edit := range map[string]func(*SAMLIdentityProvider){
		"mismatched signer": func(p *SAMLIdentityProvider) { p.Signer = other.Key },
		"duplicate certificate": func(p *SAMLIdentityProvider) {
			p.AdditionalCertificates = [][]byte{p.Certificate}
		},
		"unsafe SSO URL": func(p *SAMLIdentityProvider) { p.SSOURL = "http://login.example.com/sso" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := idp
			edit(&bad)
			if _, err := New(Config{
				Store: NewMemoryStore(), SAMLIdentityProviders: map[string]SAMLIdentityProvider{DefaultTenantID: bad},
			}); err == nil {
				t.Fatal("invalid IdP configuration accepted")
			}
		})
	}
	f, _ := samlIdPFixture(t)
	sp := SAMLServiceProvider{EntityID: outboundSP, ACSURL: outboundACS}
	for name, providers := range map[string][]SAMLServiceProvider{
		"duplicate entity ID":      {sp, sp},
		"invalid ACS":              {{EntityID: outboundSP, ACSURL: "https://sp.example.com/acs#fragment"}},
		"unsupported NameID":       {{EntityID: outboundSP, ACSURL: outboundACS, NameIDFormat: saml.FormatTransient}},
		"unknown attribute source": {{EntityID: outboundSP, ACSURL: outboundACS, Attributes: map[string]SAMLAttributeSource{"role": "role"}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.a.CreateTenant(ctx, "bad-config", TenantSettings{SAMLServiceProviders: providers})
			wantReject(t, err, ErrInvalidInput, CodeInvalidTenantSettings)
		})
	}
}
