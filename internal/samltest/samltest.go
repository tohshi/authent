// Package samltest is a fake SAML identity provider for tests. Respond
// answers an authentication request as the identity provider would after
// the user signed in, with a response signed by its key.
package samltest

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"html"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/saml"
)

// IdP is a fake identity provider.
type IdP struct {
	EntityID string
	SSOURL   string
	Key      *rsa.PrivateKey
	Cert     *x509.Certificate
	// Now is the clock of issued assertions.
	Now func() time.Time
}

// New returns an identity provider with a new RSA key.
func New(t testing.TB) *IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &IdP{
		EntityID: "https://idp.example.net/saml", SSOURL: "https://idp.example.net/sso",
		Key: key, Cert: Certificate(t, key), Now: time.Now,
	}
}

// Certificate returns a self-signed certificate of key.
func Certificate(t testing.TB, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "samltest"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(0, 0).Add(100 * 365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Account is the user that the identity provider signed in.
type Account struct {
	NameID string
	// NameIDFormat defaults to the persistent format.
	NameIDFormat string
	Attributes   map[string][]string
	// Status, if set, is the status code of a failed response.
	Status string
	// SignResponse signs the response instead of the assertion.
	SignResponse bool
	// Edit, if set, changes the response before it is signed.
	Edit func(string) string
}

// Request is the part of an authentication request that a response
// needs.
type Request struct {
	ID          string `xml:"ID,attr"`
	ACS         string `xml:"AssertionConsumerServiceURL,attr"`
	Destination string `xml:"Destination,attr"`
	Issuer      string `xml:"Issuer"`
}

// ParseRequest reads the authentication request in the redirect URL u.
func ParseRequest(t testing.TB, u string) Request {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(parsed.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var r Request
	if err := xml.Unmarshal(doc, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// Respond returns the SAMLResponse with which the identity provider
// answers the authentication request in the redirect URL u for a.
func (p *IdP) Respond(t testing.TB, u string, a Account) string {
	t.Helper()
	req := ParseRequest(t, u)
	if !strings.HasPrefix(u, p.SSOURL+"?") || req.Destination != p.SSOURL {
		t.Fatalf("request %s is not for %s", u, p.SSOURL)
	}
	return p.Response(t, req, a)
}

// Response returns the SAMLResponse of the identity provider to req for
// a.
func (p *IdP) Response(t testing.TB, req Request, a Account) string {
	t.Helper()
	now := p.Now().UTC()
	at := func(d time.Duration) string { return now.Add(d).Format("2006-01-02T15:04:05Z") }
	e := html.EscapeString
	format := a.NameIDFormat
	if format == "" {
		format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	}
	status := a.Status
	if status == "" {
		status = "urn:oasis:names:tc:SAML:2.0:status:Success"
	}
	var attrs strings.Builder
	for name, values := range a.Attributes {
		attrs.WriteString(`<saml:Attribute Name="` + e(name) + `">`)
		for _, v := range values {
			attrs.WriteString(`<saml:AttributeValue>` + e(v) + `</saml:AttributeValue>`)
		}
		attrs.WriteString(`</saml:Attribute>`)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	aid := "_a" + base64.RawURLEncoding.EncodeToString(id)
	assertion := ""
	if a.Status == "" {
		assertion = `<saml:Assertion ID="` + aid + `" Version="2.0" IssueInstant="` + at(0) + `">` +
			`<saml:Issuer>` + e(p.EntityID) + `</saml:Issuer>` +
			`<saml:Subject><saml:NameID Format="` + e(format) + `">` + e(a.NameID) + `</saml:NameID>` +
			`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
			`<saml:SubjectConfirmationData InResponseTo="` + e(req.ID) + `" NotOnOrAfter="` + at(5*time.Minute) +
			`" Recipient="` + e(req.ACS) + `"/></saml:SubjectConfirmation></saml:Subject>` +
			`<saml:Conditions NotBefore="` + at(-time.Minute) + `" NotOnOrAfter="` + at(5*time.Minute) + `">` +
			`<saml:AudienceRestriction><saml:Audience>` + e(req.Issuer) + `</saml:Audience></saml:AudienceRestriction>` +
			`</saml:Conditions>` +
			`<saml:AuthnStatement AuthnInstant="` + at(0) + `"><saml:AuthnContext><saml:AuthnContextClassRef>` +
			`urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>` +
			`</saml:AuthnContext></saml:AuthnStatement>`
		if attrs.Len() > 0 {
			assertion += `<saml:AttributeStatement>` + attrs.String() + `</saml:AttributeStatement>`
		}
		assertion += `</saml:Assertion>`
	}
	doc := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="_r` + aid[2:] + `" Version="2.0" IssueInstant="` + at(0) + `" Destination="` + e(req.ACS) +
		`" InResponseTo="` + e(req.ID) + `"><saml:Issuer>` + e(p.EntityID) + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + e(status) + `"/></samlp:Status>` + assertion + `</samlp:Response>`
	if a.Edit != nil {
		doc = a.Edit(doc)
	}
	signed := []byte(doc)
	if a.Status == "" {
		target := aid
		if a.SignResponse {
			target = "_r" + aid[2:]
		}
		var err error
		if signed, err = saml.Sign(signed, target, p.Key); err != nil {
			t.Fatal(err)
		}
	}
	return base64.StdEncoding.EncodeToString(signed)
}
