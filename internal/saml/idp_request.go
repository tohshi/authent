package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	// FormatPersistent is the NameID format for a stable identifier.
	FormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	// FormatUnspecified leaves the interpretation of the identifier to the SP.
	FormatUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"

	maxRedirectRequest = 16 << 10
	maxAuthnRequestXML = 32 << 10
)

// AuthnRequest is an unsigned SP-initiated request received by HTTP-Redirect.
type AuthnRequest struct {
	ID, Issuer, Destination, ACSURL, ACSIndex, NameIDFormat, RelayState string
	IssueInstant                                                        time.Time
}

// ParseAuthnRequest accepts only the Redirect parameters and XML fields that
// the IdP understands. The caller checks these against the SP's registration.
func ParseAuthnRequest(query url.Values) (AuthnRequest, error) {
	bad := errors.New("saml: invalid Redirect authentication request")
	encoded := query.Get("SAMLRequest")
	if encoded == "" || len(encoded) > maxRedirectRequest {
		return AuthnRequest{}, bad
	}
	for name, values := range query {
		if len(values) != 1 || name != "SAMLRequest" && name != "RelayState" {
			return AuthnRequest{}, bad
		}
	}
	relay := query.Get("RelayState")
	if len(relay) > 80 || strings.ContainsFunc(relay, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return AuthnRequest{}, bad
	}
	compressed, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return AuthnRequest{}, bad
	}
	source := bytes.NewReader(compressed)
	reader := flate.NewReader(source)
	data, err := io.ReadAll(io.LimitReader(reader, maxAuthnRequestXML+1))
	_ = reader.Close()
	if err != nil || len(data) > maxAuthnRequestXML || source.Len() != 0 {
		return AuthnRequest{}, bad
	}
	root, err := parse(data)
	if err != nil || !root.is(nsProtocol, "AuthnRequest") || !whitespaceAroundElements(root) {
		return AuthnRequest{}, bad
	}
	request := AuthnRequest{RelayState: relay}
	for _, a := range root.Attrs {
		if a.Space != "" {
			return AuthnRequest{}, bad
		}
		switch a.Local {
		case "ID":
			request.ID = a.Value
		case "Version":
			if a.Value != "2.0" {
				return AuthnRequest{}, bad
			}
		case "IssueInstant":
			request.IssueInstant, err = parseTime(a.Value)
			if err != nil {
				return AuthnRequest{}, bad
			}
		case "Destination":
			if a.Value == "" {
				return AuthnRequest{}, bad
			}
			request.Destination = a.Value
		case "AssertionConsumerServiceURL":
			if a.Value == "" {
				return AuthnRequest{}, bad
			}
			request.ACSURL = a.Value
		case "AssertionConsumerServiceIndex":
			if a.Value != "0" {
				return AuthnRequest{}, bad
			}
			request.ACSIndex = a.Value
		case "ProtocolBinding":
			if a.Value != bindingPOST {
				return AuthnRequest{}, bad
			}
		case "ForceAuthn", "IsPassive":
			if a.Value != "false" && a.Value != "0" {
				return AuthnRequest{}, bad
			}
		case "ProviderName":
			// Display only. Use the registered SP's identity instead.
		default:
			return AuthnRequest{}, bad
		}
	}
	_, version := root.attr("Version")
	_, binding := root.attr("ProtocolBinding")
	if !version || request.IssueInstant.IsZero() || !validRequestID(request.ID) ||
		request.ACSIndex != "" && (request.ACSURL != "" || binding) {
		return AuthnRequest{}, bad
	}
	if !request.readIssuerAndPolicy(root.elements()) {
		return AuthnRequest{}, bad
	}
	return request, nil
}

func whitespaceAroundElements(e *element) bool {
	for _, child := range e.Children {
		if value, ok := child.(text); ok && strings.Trim(string(value), " \t\r\n") != "" {
			return false
		}
	}
	return true
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for i, r := range id {
		if r != '_' && !unicode.IsLetter(r) && (i == 0 || !unicode.IsDigit(r) && r != '-' && r != '.') {
			return false
		}
	}
	return true
}

func (r *AuthnRequest) readIssuerAndPolicy(children []*element) bool {
	if len(children) == 0 || len(children) > 2 || !children[0].is(nsAssertion, "Issuer") {
		return false
	}
	issuer := children[0]
	for _, a := range issuer.Attrs {
		if a.Space != "" || a.Local != "Format" || a.Value != formatEntity {
			return false
		}
	}
	var err error
	r.Issuer, err = issuer.text()
	if err != nil || r.Issuer == "" {
		return false
	}
	if len(children) == 1 {
		return true
	}
	policy := children[1]
	if !policy.is(nsProtocol, "NameIDPolicy") {
		return false
	}
	content, err := policy.text()
	if err != nil || strings.Trim(content, " \t\r\n") != "" {
		return false
	}
	for _, a := range policy.Attrs {
		if a.Space != "" {
			return false
		}
		switch a.Local {
		case "Format":
			if a.Value == "" {
				return false
			}
			r.NameIDFormat = a.Value
		case "AllowCreate":
			if a.Value != "true" && a.Value != "1" && a.Value != "false" && a.Value != "0" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
