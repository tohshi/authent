package saml

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/url"
	"time"
)

// SAML namespaces, bindings and formats.
const (
	nsAssertion   = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsProtocol    = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMetadata    = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsXSI         = "http://www.w3.org/2001/XMLSchema-instance"
	nsEnc         = "http://www.w3.org/2001/04/xmlenc#"
	bindingPOST   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingRedir  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	statusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	cmBearer      = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	formatEntity  = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"

	// FormatEmail is the NameID format of an email address.
	FormatEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	// FormatTransient is the NameID format of an identifier that changes
	// with every sign-in.
	FormatTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
)

// SP is a service provider.
type SP struct {
	// EntityID identifies the service provider: the audience of the
	// assertions it accepts.
	EntityID string
	// ACSURL is the URL of its assertion consumer service, where the
	// identity provider posts responses.
	ACSURL string
}

// AuthnRequest returns the URL that sends a user to the single sign-on
// service ssoURL of an identity provider with a new authentication
// request of sp, by the HTTP-Redirect binding, and the ID of the request,
// which the response must name. The request is not signed.
func (sp SP) AuthnRequest(ssoURL string, now time.Time) (string, string, error) {
	u, err := url.Parse(ssoURL)
	if err != nil {
		return "", "", err
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	// An ID is an xs:ID, which cannot start with a digit.
	id := "_" + hex.EncodeToString(raw)
	var b bytes.Buffer
	b.WriteString(`<samlp:AuthnRequest xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `" ID="` + id +
		`" Version="2.0" IssueInstant="` + now.UTC().Format(timeFormat) + `" Destination="`)
	escape(&b, ssoURL)
	b.WriteString(`" AssertionConsumerServiceURL="`)
	escape(&b, sp.ACSURL)
	b.WriteString(`" ProtocolBinding="` + bindingPOST + `"><saml:Issuer>`)
	escape(&b, sp.EntityID)
	b.WriteString(`</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`)

	var z bytes.Buffer
	w, err := flate.NewWriter(&z, flate.BestCompression)
	if err != nil {
		return "", "", err
	}
	if _, err := w.Write(b.Bytes()); err != nil {
		return "", "", err
	}
	if err := w.Close(); err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(z.Bytes()))
	u.RawQuery = q.Encode()
	return u.String(), id, nil
}

// timeFormat is the xs:dateTime of SAML, in UTC.
const timeFormat = "2006-01-02T15:04:05Z"

func escape(b *bytes.Buffer, s string) {
	if err := xml.EscapeText(b, []byte(s)); err != nil {
		panic(fmt.Sprintf("saml: escaping into a buffer: %v", err))
	}
}
