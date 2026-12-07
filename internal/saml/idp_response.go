package saml

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"sort"
	"time"
)

// IdP is the issuer and Redirect endpoint of an identity provider.
type IdP struct {
	EntityID string
	SSOURL   string
}

// Metadata publishes the trusted signing certificates, active or staged.
func (idp IdP) Metadata(certificates [][]byte) []byte {
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<md:EntityDescriptor xmlns:md="` + nsMetadata + `" xmlns:ds="` + nsDSig + `" entityID="`)
	escape(&b, idp.EntityID)
	b.WriteString(`" cacheDuration="PT5M"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="` + nsProtocol + `">`)
	for _, der := range certificates {
		b.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`)
		b.WriteString(base64.StdEncoding.EncodeToString(der))
		b.WriteString(`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	b.WriteString(`<md:SingleSignOnService Binding="` + bindingRedir + `" Location="`)
	escape(&b, idp.SSOURL)
	b.WriteString(`"></md:SingleSignOnService></md:IDPSSODescriptor></md:EntityDescriptor>`)
	return b.Bytes()
}

// SignIn is an authenticated, authorized subject to assert for one SP.
type SignIn struct {
	NameID, NameIDFormat, SessionID string
	AuthTime, SessionExpires        time.Time
	Attributes                      map[string]string
}

// Response returns the base64 form value for a response with a signed
// bearer assertion, bound to the registered SP and its request.
func (idp IdP) Response(sp SP, requestID string, subject SignIn, now, expires time.Time, key crypto.Signer) (string, error) {
	assertionID := "_" + rand.Text()
	instant := now.UTC().Format(timeFormat)
	notOnOrAfter := expires.UTC().Format(timeFormat)
	var b bytes.Buffer
	b.WriteString(`<samlp:Response xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion +
		`" Version="2.0" IssueInstant="` + instant + `" ID="_` + rand.Text() + `" InResponseTo="`)
	escape(&b, requestID)
	b.WriteString(`" Destination="`)
	escape(&b, sp.ACSURL)
	b.WriteString(`"><saml:Issuer>`)
	escape(&b, idp.EntityID)
	b.WriteString(`</saml:Issuer><samlp:Status><samlp:StatusCode Value="` + statusSuccess +
		`"></samlp:StatusCode></samlp:Status><saml:Assertion Version="2.0" ID="` + assertionID +
		`" IssueInstant="` + instant + `"><saml:Issuer>`)
	escape(&b, idp.EntityID)
	b.WriteString(`</saml:Issuer><saml:Subject><saml:NameID Format="`)
	escape(&b, subject.NameIDFormat)
	b.WriteString(`">`)
	escape(&b, subject.NameID)
	b.WriteString(`</saml:NameID><saml:SubjectConfirmation Method="` + cmBearer +
		`"><saml:SubjectConfirmationData InResponseTo="`)
	escape(&b, requestID)
	b.WriteString(`" Recipient="`)
	escape(&b, sp.ACSURL)
	b.WriteString(`" NotOnOrAfter="` + notOnOrAfter + `"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + instant + `" NotOnOrAfter="` + notOnOrAfter +
		`"><saml:AudienceRestriction><saml:Audience>`)
	escape(&b, sp.EntityID)
	b.WriteString(`</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="` +
		subject.AuthTime.UTC().Format(timeFormat) + `" SessionNotOnOrAfter="` +
		subject.SessionExpires.UTC().Format(timeFormat) + `" SessionIndex="`)
	escape(&b, subject.SessionID)
	b.WriteString(`"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef>` +
		`</saml:AuthnContext></saml:AuthnStatement>`)
	writeAttributes(&b, subject.Attributes)
	b.WriteString(`</saml:Assertion></samlp:Response>`)

	signed, err := Sign(b.Bytes(), assertionID, key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signed), nil
}

func writeAttributes(b *bytes.Buffer, attributes map[string]string) {
	if len(attributes) == 0 {
		return
	}
	names := make([]string, 0, len(attributes))
	for name := range attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	b.WriteString(`<saml:AttributeStatement>`)
	for _, name := range names {
		b.WriteString(`<saml:Attribute Name="`)
		escape(b, name)
		b.WriteString(`"><saml:AttributeValue>`)
		escape(b, attributes[name])
		b.WriteString(`</saml:AttributeValue></saml:Attribute>`)
	}
	b.WriteString(`</saml:AttributeStatement>`)
}
