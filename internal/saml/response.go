// Package saml is the service provider side of SAML 2.0 Web Browser
// single sign-on: authentication requests by the HTTP-Redirect binding,
// and responses by the HTTP-POST binding, verified under a strict profile
// with exclusive canonicalization and an algorithm allow-list. It uses
// only the standard library.
package saml

import (
	"crypto"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Response is what a response needs to match.
type Response struct {
	SP
	// IdP is the entity ID of the identity provider.
	IdP string
	// Keys are the public keys of the identity provider. Any of them may
	// sign.
	Keys []crypto.PublicKey
	// RequestID is the ID of the request that the response answers.
	RequestID string
	// Now and Skew are the time of the check and the clock skew allowed
	// with the identity provider.
	Now  time.Time
	Skew time.Duration
}

// Assertion is what a verified assertion says about the user.
type Assertion struct {
	// ID identifies the assertion, for replay detection.
	ID string
	// NameID and NameIDFormat are the subject of the assertion.
	NameID, NameIDFormat string
	// Attributes are the values of the attributes, by name. Values that
	// are not text are left out.
	Attributes map[string][]string
	// Expires is when the assertion is no longer valid.
	Expires time.Time
}

// ErrDenied is a response in which the identity provider reports that
// it did not authenticate the user.
var ErrDenied = errors.New("saml: the identity provider did not authenticate the user")

// ErrInResponseTo is a response to another request.
var ErrInResponseTo = errors.New("saml: the response is not for this request")

// Verify verifies the base64 encoded response, the SAMLResponse
// parameter of the HTTP-POST binding, and returns its assertion.
//
// The response must answer RequestID, come from the IdP, and carry
// exactly one assertion, which is not encrypted. The response, the
// assertion or both must be signed with one of the Keys, and every
// signature must verify. The assertion must be for the SP as audience
// and bearer recipient, answer RequestID, and be valid now, within
// Skew.
func (r Response) Verify(encoded string) (*Assertion, error) {
	// The HTTP-POST binding may wrap base64 at 76 columns with CRLF.
	const maxEncoded = (MaxDocumentSize + 2) / 3 * 4
	const maxWrapped = maxEncoded + 2*((maxEncoded+75)/76)
	if len(encoded) > maxWrapped {
		return nil, errors.New("saml: the response is too large")
	}
	raw, err := decodeBase64(encoded)
	if err != nil {
		return nil, errors.New("saml: the response is not base64")
	}
	root, err := parse(raw)
	if err != nil {
		return nil, fmt.Errorf("saml: parsing the response: %w", err)
	}
	a, err := r.verify(root)
	if err != nil && !errors.Is(err, ErrDenied) && !errors.Is(err, ErrInResponseTo) {
		err = fmt.Errorf("saml: %w", err)
	}
	return a, err
}

func (r Response) verify(root *element) (*Assertion, error) {
	if !root.is(nsProtocol, "Response") {
		return nil, errors.New("the document is not a Response")
	}
	if v, _ := root.attr("Version"); v != "2.0" {
		return nil, fmt.Errorf("unsupported version %q", v)
	}
	// One assertion, in the one place where it is read, and nothing
	// encrypted, which could hide another.
	var assertions int
	if err := walk(root, func(e *element) error {
		switch {
		case e.is(nsAssertion, "Assertion"):
			assertions++
		case e.Space == nsEnc || e.is(nsAssertion, "EncryptedAssertion") || e.is(nsAssertion, "EncryptedID") ||
			e.is(nsAssertion, "EncryptedAttribute"):
			return errors.New("encrypted content is not supported")
		case e.is(nsProtocol, "Response") && e != root:
			return errors.New("nested Response")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if irt, _ := root.attr("InResponseTo"); irt != r.RequestID {
		return nil, ErrInResponseTo
	}
	dest, hasDest := root.attr("Destination")
	if hasDest && dest != r.ACSURL {
		return nil, fmt.Errorf("the destination %q is not the ACS URL", dest)
	}
	if err := r.optionalIssuer(root); err != nil {
		return nil, err
	}
	if err := status(root); err != nil {
		return nil, err
	}

	responseSigned, err := r.signed(root)
	if err != nil {
		return nil, fmt.Errorf("response signature: %w", err)
	}
	if responseSigned && !hasDest {
		// SAML Bindings §3.5.5.2.
		return nil, errors.New("a signed response has no destination")
	}
	list := root.children(nsAssertion, "Assertion")
	if len(list) != 1 || assertions != 1 {
		return nil, errors.New("the response does not have exactly one assertion")
	}
	assertion := list[0]
	assertionSigned, err := r.signed(assertion)
	if err != nil {
		return nil, fmt.Errorf("assertion signature: %w", err)
	}
	if !responseSigned && !assertionSigned {
		return nil, errors.New("neither the response nor the assertion is signed")
	}
	return r.assertion(assertion)
}

func (r Response) signed(e *element) (bool, error) {
	switch err := verify(e, r.Keys); {
	case errors.Is(err, errUnsigned):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// optionalIssuer checks the Issuer of a response, which may leave it
// out.
func (r Response) optionalIssuer(e *element) error {
	switch list := e.children(nsAssertion, "Issuer"); len(list) {
	case 0:
		return nil
	case 1:
		return r.issuer(list[0])
	default:
		return errors.New("several issuers")
	}
}

func (r Response) issuer(e *element) error {
	if f, ok := e.attr("Format"); ok && f != formatEntity {
		return fmt.Errorf("unsupported issuer format %q", f)
	}
	if v, err := e.text(); err != nil || strings.TrimSpace(v) != r.IdP {
		return fmt.Errorf("the issuer is not %q", r.IdP)
	}
	return nil
}

// status returns ErrDenied unless the response reports success.
func status(root *element) error {
	st := root.children(nsProtocol, "Status")
	if len(st) != 1 {
		return errors.New("the response does not have one Status")
	}
	codes := st[0].children(nsProtocol, "StatusCode")
	if len(codes) != 1 {
		return errors.New("the response does not have one StatusCode")
	}
	if v, _ := codes[0].attr("Value"); v != statusSuccess {
		return fmt.Errorf("%w: %s", ErrDenied, v)
	}
	return nil
}

func (r Response) assertion(a *element) (*Assertion, error) {
	if v, _ := a.attr("Version"); v != "2.0" {
		return nil, fmt.Errorf("unsupported assertion version %q", v)
	}
	out := &Assertion{Attributes: map[string][]string{}}
	out.ID, _ = a.attr("ID")
	if out.ID == "" {
		return nil, errors.New("the assertion has no ID")
	}
	issued, err := r.time(a, "IssueInstant", true)
	if err != nil {
		return nil, err
	}
	if issued.After(r.Now.Add(r.Skew)) {
		return nil, errors.New("the assertion was issued in the future")
	}
	children := a.elements()
	if len(children) == 0 || !children[0].is(nsAssertion, "Issuer") {
		return nil, errors.New("the assertion does not start with an Issuer")
	}
	if err := r.issuer(children[0]); err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, c := range children {
		if c.Space == nsAssertion {
			counts[c.Local]++
		}
	}
	if counts["Issuer"] != 1 || counts["Subject"] != 1 || counts["Conditions"] != 1 || counts["AuthnStatement"] == 0 {
		return nil, errors.New("the assertion needs one Issuer, Subject and Conditions, and an AuthnStatement")
	}
	for _, c := range children {
		var err error
		var expires time.Time
		switch {
		case c.is(nsAssertion, "Subject"):
			expires, err = r.subject(c, out)
		case c.is(nsAssertion, "Conditions"):
			expires, err = r.conditions(c)
		case c.is(nsAssertion, "AuthnStatement"):
			err = r.authnStatement(c)
		case c.is(nsAssertion, "AttributeStatement"):
			err = attributes(c, out.Attributes)
		}
		if err != nil {
			return nil, err
		}
		if expires.After(out.Expires) {
			out.Expires = expires
		}
	}
	return out, nil
}

// subject reads the NameID and checks that a bearer confirmation is for
// this response. It returns when the confirmation expires.
func (r Response) subject(s *element, out *Assertion) (time.Time, error) {
	var name *element
	var confirmations []*element
	for _, c := range s.elements() {
		switch {
		case c.is(nsAssertion, "NameID") && name == nil:
			name = c
		case c.is(nsAssertion, "SubjectConfirmation"):
			confirmations = append(confirmations, c)
		default:
			return time.Time{}, fmt.Errorf("unsupported element %s in Subject", c.Local)
		}
	}
	if name == nil {
		return time.Time{}, errors.New("the subject has no NameID")
	}
	nameID, err := name.text()
	if out.NameID = strings.TrimSpace(nameID); err != nil || out.NameID == "" {
		return time.Time{}, errors.New("the NameID is empty")
	}
	out.NameIDFormat, _ = name.attr("Format")
	var reasons []error
	for _, c := range confirmations {
		expires, err := r.bearer(c)
		if err == nil {
			return expires, nil
		}
		reasons = append(reasons, err)
	}
	return time.Time{}, fmt.Errorf("no bearer confirmation is valid: %w", errors.Join(reasons...))
}

// bearer checks a subject confirmation (SAML Profiles §4.1.4.2).
func (r Response) bearer(c *element) (time.Time, error) {
	if m, _ := c.attr("Method"); m != cmBearer {
		return time.Time{}, fmt.Errorf("method %q is not bearer", m)
	}
	data := c.children(nsAssertion, "SubjectConfirmationData")
	if len(data) != 1 {
		return time.Time{}, errors.New("no SubjectConfirmationData")
	}
	d := data[0]
	if v, _ := d.attr("Recipient"); v != r.ACSURL {
		return time.Time{}, fmt.Errorf("recipient %q is not the ACS URL", v)
	}
	if v, _ := d.attr("InResponseTo"); v != r.RequestID {
		return time.Time{}, errors.New("the confirmation is for another request")
	}
	if _, ok := d.attr("NotBefore"); ok {
		return time.Time{}, errors.New("a bearer confirmation has NotBefore")
	}
	expires, err := r.time(d, "NotOnOrAfter", true)
	if err != nil {
		return time.Time{}, err
	}
	if !r.Now.Add(-r.Skew).Before(expires) {
		return time.Time{}, errors.New("the confirmation expired")
	}
	return expires, nil
}

// conditions checks the validity period and audience of the assertion,
// and returns when it expires.
func (r Response) conditions(c *element) (time.Time, error) {
	nb, err := r.time(c, "NotBefore", false)
	if err != nil {
		return time.Time{}, err
	}
	if !nb.IsZero() && nb.After(r.Now.Add(r.Skew)) {
		return time.Time{}, errors.New("the assertion is not valid yet")
	}
	expires, err := r.time(c, "NotOnOrAfter", false)
	if err != nil {
		return time.Time{}, err
	}
	if !expires.IsZero() && !r.Now.Add(-r.Skew).Before(expires) {
		return time.Time{}, errors.New("the assertion expired")
	}
	restricted := false
	for _, e := range c.elements() {
		switch {
		case e.is(nsAssertion, "AudienceRestriction"):
			// Each restriction must hold; any audience of one satisfies it.
			ok := false
			for _, aud := range e.elements() {
				if !aud.is(nsAssertion, "Audience") {
					return time.Time{}, fmt.Errorf("unexpected element %s in AudienceRestriction", aud.Local)
				}
				if v, err := aud.text(); err == nil && strings.TrimSpace(v) == r.EntityID {
					ok = true
				}
			}
			if !ok {
				return time.Time{}, errors.New("the service provider is not an audience")
			}
			restricted = true
		case e.is(nsAssertion, "OneTimeUse"), e.is(nsAssertion, "ProxyRestriction"):
			// Every assertion is used once; authent does not proxy.
		default:
			// A condition that is not understood makes the assertion
			// indeterminate (SAML Core §2.5.1).
			return time.Time{}, fmt.Errorf("unsupported condition %s", e.Local)
		}
	}
	if !restricted {
		return time.Time{}, errors.New("the assertion has no audience restriction")
	}
	return expires, nil
}

func (r Response) authnStatement(s *element) error {
	end, err := r.time(s, "SessionNotOnOrAfter", false)
	if err != nil {
		return err
	}
	if !end.IsZero() && !r.Now.Add(-r.Skew).Before(end) {
		return errors.New("the session at the identity provider ended")
	}
	return nil
}

// attributes adds the text values of the attributes of s to m.
func attributes(s *element, m map[string][]string) error {
	for _, a := range s.elements() {
		if !a.is(nsAssertion, "Attribute") {
			// EncryptedAttribute is rejected before.
			continue
		}
		name, _ := a.attr("Name")
		if name == "" {
			return errors.New("an attribute has no name")
		}
		for _, v := range a.children(nsAssertion, "AttributeValue") {
			if nilled, _ := attrNS(v, nsXSI, "nil"); nilled == "true" || nilled == "1" {
				continue
			}
			s, err := v.text()
			if err != nil {
				continue
			}
			m[name] = append(m[name], s)
		}
	}
	return nil
}

func attrNS(e *element, space, local string) (string, bool) {
	for _, a := range e.Attrs {
		if a.Space == space && a.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

// time parses the xs:dateTime attribute name of e.
func (r Response) time(e *element, name string, required bool) (time.Time, error) {
	v, ok := e.attr(name)
	if !ok {
		if required {
			return time.Time{}, fmt.Errorf("%s has no %s", e.Local, name)
		}
		return time.Time{}, nil
	}
	t, err := parseTime(v)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s of %s", name, e.Local)
	}
	return t, nil
}

// parseTime parses an xs:dateTime in UTC, the only zone SAML allows,
// with or without the "Z".
func parseTime(v string) (time.Time, error) {
	if !strings.HasSuffix(v, "Z") {
		v += "Z"
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || t.IsZero() {
		return time.Time{}, errors.New("invalid time")
	}
	return t, nil
}

// walk calls f for e and every element under it, in document order, and
// stops at the first error.
func walk(e *element, f func(*element) error) error {
	if err := f(e); err != nil {
		return err
	}
	for _, c := range e.elements() {
		if err := walk(c, f); err != nil {
			return err
		}
	}
	return nil
}
