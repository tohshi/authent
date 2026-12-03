package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const (
	testIdP = "https://idp.example.com/metadata"
	testSP  = "https://sp.example.com/saml"
	testACS = "https://sp.example.com/auth/sso/saml/acs"
	testReq = "_request1"
)

func testResponse(keys ...crypto.PublicKey) Response {
	return Response{
		SP:  SP{EntityID: testSP, ACSURL: testACS},
		IdP: testIdP, Keys: keys, RequestID: testReq, Now: testNow, Skew: 2 * time.Minute,
	}
}

func certKey(t *testing.T, name string) crypto.PublicKey {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert.PublicKey
}

func vector(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func enc(doc string) string { return base64.StdEncoding.EncodeToString([]byte(doc)) }

// TestVectors verifies responses that signxml signed with libxml2's
// canonicalization.
func TestVectors(t *testing.T) {
	rsaKey, ecKey := certKey(t, "idp-rsa.pem"), certKey(t, "idp-ec.pem")
	for _, tc := range []struct {
		file string
		key  crypto.PublicKey
		want Assertion
	}{
		{"assertion-signed.xml", rsaKey, Assertion{ID: "_assertion1", NameID: "alice@example.com"}},
		{"response-signed.xml", rsaKey, Assertion{ID: "_assertion1", NameID: "alice@example.com"}},
		{"both-signed.xml", rsaKey, Assertion{ID: "_assertion1", NameID: "alice@example.com"}},
		{"ecdsa.xml", ecKey, Assertion{ID: "_assertion1", NameID: "alice@example.com"}},
		{"c14n.xml", rsaKey, Assertion{ID: "_assertion1", NameID: "bob@example.com", Attributes: map[string][]string{
			"mail":   {"alice@example.com"},
			"groups": {`R&D <core> "q"`, "a<b & c"},
			"note":   {"line1\r\nline2\tend"},
		}}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			doc := vector(t, tc.file)
			a, err := testResponse(tc.key).Verify(enc(doc))
			if err != nil {
				t.Fatal(err)
			}
			want := tc.want
			want.NameIDFormat = FormatEmail
			want.Expires = testNow.Add(5 * time.Minute)
			if want.Attributes == nil {
				want.Attributes = map[string][]string{}
			}
			if !reflect.DeepEqual(*a, want) {
				t.Errorf("Verify =\n%+v, want\n%+v", *a, want)
			}

			// Another key, and any change to signed content, fail.
			other, _ := rsa.GenerateKey(rand.Reader, 2048)
			if _, err := testResponse(other.Public()).Verify(enc(doc)); err == nil {
				t.Error("Verify with another key succeeded")
			}
			for _, edit := range [][2]string{
				{">alice@example.com<", ">mallory@example.com<"},
				{">bob@", ">rob@"},
				{"<saml:Audience>" + testSP, "<saml:Audience>" + testSP + "/"},
				{`NotOnOrAfter="2026-12-01T00:05:00Z"`, `NotOnOrAfter="2026-12-01T01:05:00Z"`},
				{"R&amp;D", "R&amp;E"},
			} {
				if !strings.Contains(doc, edit[0]) {
					continue
				}
				changed := strings.Replace(doc, edit[0], edit[1], 1)
				if _, err := testResponse(tc.key).Verify(enc(changed)); err == nil {
					t.Errorf("Verify after %q succeeded", edit)
				}
			}
		})
	}
}

// fields are the parts of a response that build fills in.
type fields struct {
	Destination, ResponseIssuer, InResponseTo, Status string
	AssertionID, Issuer, NameID, NameIDFormat         string
	Method, Recipient, ConfirmationRequest, Expires   string
	ConfirmationExtra, NotBefore, NotOnOrAfter        string
	Audience, Conditions, Statements, Extensions      string
	SignResponse, SignAssertion                       bool
}

func defaults() fields {
	return fields{
		Destination: ` Destination="` + testACS + `"`, ResponseIssuer: "<saml:Issuer>" + testIdP + "</saml:Issuer>",
		InResponseTo: testReq, Status: "urn:oasis:names:tc:SAML:2.0:status:Success",
		AssertionID: "_a1", Issuer: testIdP, NameID: "alice@example.com", NameIDFormat: FormatEmail,
		Method: cmBearer, Recipient: testACS, ConfirmationRequest: testReq, Expires: "2026-12-01T00:05:00Z",
		NotBefore: "2026-11-30T23:55:00Z", NotOnOrAfter: "2026-12-01T00:05:00Z", Audience: testSP,
		Statements:    `<saml:AuthnStatement AuthnInstant="2026-11-30T23:59:30Z"/>`,
		SignAssertion: true,
	}
}

func build(t *testing.T, key crypto.Signer, f fields) string {
	t.Helper()
	assertion := `<saml:Assertion ID="` + f.AssertionID + `" Version="2.0" IssueInstant="2026-11-30T23:59:30Z">` +
		`<saml:Issuer>` + f.Issuer + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID Format="` + f.NameIDFormat + `">` + f.NameID + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="` + f.Method + `"><saml:SubjectConfirmationData InResponseTo="` +
		f.ConfirmationRequest + `" NotOnOrAfter="` + f.Expires + `" Recipient="` + f.Recipient + `"` + f.ConfirmationExtra + `/>` +
		`</saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + f.NotBefore + `" NotOnOrAfter="` + f.NotOnOrAfter + `">` +
		`<saml:AudienceRestriction><saml:Audience>` + f.Audience + `</saml:Audience></saml:AudienceRestriction>` +
		f.Conditions + `</saml:Conditions>` + f.Statements + `</saml:Assertion>`
	if f.SignAssertion {
		signed, err := Sign([]byte(`<saml:Wrapper xmlns:saml="`+nsAssertion+`">`+assertion+`</saml:Wrapper>`), f.AssertionID, key)
		if err != nil {
			t.Fatal(err)
		}
		s := string(signed)
		assertion = s[strings.Index(s, "<saml:Assertion"):strings.LastIndex(s, "</saml:Wrapper>")]
	}
	doc := `<samlp:Response xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `" ID="_r1" Version="2.0"` +
		` IssueInstant="2026-11-30T23:59:30Z"` + f.Destination + ` InResponseTo="` + f.InResponseTo + `">` +
		f.ResponseIssuer + f.Extensions +
		`<samlp:Status><samlp:StatusCode Value="` + f.Status + `"/></samlp:Status>` + assertion + `</samlp:Response>`
	if f.SignResponse {
		signed, err := Sign([]byte(doc), "_r1", key)
		if err != nil {
			t.Fatal(err)
		}
		doc = string(signed)
	}
	return doc
}

func TestVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := testResponse(ecKey.Public(), key.Public())
	ok := func(name string, edit func(*fields)) {
		t.Helper()
		f := defaults()
		edit(&f)
		if _, err := r.Verify(enc(build(t, key, f))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := func(name string, want error, edit func(*fields)) {
		t.Helper()
		f := defaults()
		edit(&f)
		_, err := r.Verify(enc(build(t, key, f)))
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Errorf("%s: Verify = %v, want %v", name, err, want)
		}
	}
	ok("signed assertion", func(*fields) {})
	ok("signed response", func(f *fields) { f.SignAssertion, f.SignResponse = false, true })
	ok("both signed", func(f *fields) { f.SignResponse = true })
	ok("no response issuer or destination", func(f *fields) { f.ResponseIssuer, f.Destination = "", "" })
	ok("clock skew", func(f *fields) {
		f.NotBefore, f.Expires, f.NotOnOrAfter = "2026-12-01T00:01:00Z", "2026-11-30T23:59:00Z", "2026-11-30T23:59:00Z"
	})
	ok("several audiences", func(f *fields) { f.Audience = "urn:other</saml:Audience><saml:Audience>" + testSP })
	ok("OneTimeUse", func(f *fields) { f.Conditions = "<saml:OneTimeUse/>" })
	ok("ECDSA key", func(f *fields) {})

	bad("unsigned", nil, func(f *fields) { f.SignAssertion = false })
	bad("status", ErrDenied, func(f *fields) { f.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder" })
	bad("response for another request", ErrInResponseTo, func(f *fields) { f.InResponseTo = "_other" })
	bad("confirmation for another request", nil, func(f *fields) { f.ConfirmationRequest = "_other" })
	bad("destination", nil, func(f *fields) { f.Destination = ` Destination="https://evil.example/acs"` })
	bad("signed response without destination", nil, func(f *fields) { f.Destination, f.SignResponse = "", true })
	bad("response issuer", nil, func(f *fields) { f.ResponseIssuer = "<saml:Issuer>https://evil.example</saml:Issuer>" })
	bad("assertion issuer", nil, func(f *fields) { f.Issuer = "https://evil.example" })
	bad("audience", nil, func(f *fields) { f.Audience = "https://evil.example" })
	bad("second audience restriction", nil, func(f *fields) {
		f.Conditions = "<saml:AudienceRestriction><saml:Audience>urn:other</saml:Audience></saml:AudienceRestriction>"
	})
	bad("unknown condition", nil, func(f *fields) { f.Conditions = "<saml:Condition/>" })
	bad("recipient", nil, func(f *fields) { f.Recipient = "https://evil.example/acs" })
	bad("method", nil, func(f *fields) { f.Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" })
	bad("bearer NotBefore", nil, func(f *fields) { f.ConfirmationExtra = ` NotBefore="2026-11-30T23:55:00Z"` })
	bad("confirmation expired", nil, func(f *fields) { f.Expires = "2026-11-30T23:57:59Z" })
	bad("expired", nil, func(f *fields) { f.NotOnOrAfter = "2026-11-30T23:57:59Z" })
	bad("not yet valid", nil, func(f *fields) { f.NotBefore = "2026-12-01T00:02:01Z" })
	bad("time zone", nil, func(f *fields) { f.NotOnOrAfter = "2026-12-01T09:05:00+09:00" })
	bad("no AuthnStatement", nil, func(f *fields) { f.Statements = "" })
	bad("session ended", nil, func(f *fields) {
		f.Statements = `<saml:AuthnStatement AuthnInstant="2026-11-30T23:00:00Z" SessionNotOnOrAfter="2026-11-30T23:30:00Z"/>`
	})
	bad("encrypted attribute", nil, func(f *fields) {
		f.Statements += `<saml:AttributeStatement><saml:EncryptedAttribute/></saml:AttributeStatement>`
	})
	bad("encrypted assertion", nil, func(f *fields) {
		f.Extensions = `<saml:EncryptedAssertion/>`
	})
	bad("assertion in extensions", nil, func(f *fields) {
		f.Extensions = `<samlp:Extensions><saml:Assertion ID="_x" Version="2.0"/></samlp:Extensions>`
	})
	bad("second NameID", nil, func(f *fields) { f.NameID += `</saml:NameID><saml:NameID>bob@example.com` })
	bad("empty NameID", nil, func(f *fields) { f.NameID = "" })
}

// TestWrapping tries XML signature wrapping attacks on a response whose
// assertion is signed and on one whose response is signed.
func TestWrapping(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	r := testResponse(key.Public())
	f := defaults()
	signedAssertion := build(t, key, f)
	f.SignAssertion, f.SignResponse = false, true
	signedResponse := build(t, key, f)
	for _, doc := range []string{signedAssertion, signedResponse} {
		if _, err := r.Verify(enc(doc)); err != nil {
			t.Fatal(err)
		}
	}
	assertion := func(doc string) string {
		return doc[strings.Index(doc, "<saml:Assertion") : strings.Index(doc, "</saml:Assertion>")+len("</saml:Assertion>")]
	}
	evil := strings.ReplaceAll(assertion(signedAssertion), "alice@", "mallory@")
	sig := func(doc string) string {
		start := strings.Index(doc, `<ds:Signature`)
		return doc[start : strings.Index(doc, "</ds:Signature>")+len("</ds:Signature>")]
	}
	unsignedEvil := strings.Replace(evil, sig(evil), "", 1)
	evilID := strings.Replace(unsignedEvil, `ID="_a1"`, `ID="_evil"`, 1)

	for name, doc := range map[string]string{
		// The evil assertion first, the signed one after it.
		"two assertions": strings.Replace(signedAssertion, "<saml:Assertion", evilID+"<saml:Assertion", 1),
		// The signed assertion hidden in extensions.
		"assertion in extensions": strings.Replace(
			strings.Replace(signedAssertion, assertion(signedAssertion), evilID, 1),
			"<samlp:Status>", "<samlp:Extensions>"+assertion(signedAssertion)+"</samlp:Extensions><samlp:Status>", 1),
		// The signed assertion inside the evil one's signature.
		"assertion in signature object": strings.Replace(signedAssertion, assertion(signedAssertion),
			strings.Replace(evilID, "</saml:Issuer>", "</saml:Issuer>"+
				strings.Replace(sig(signedAssertion), "</ds:Signature>",
					"<ds:Object>"+assertion(signedAssertion)+"</ds:Object></ds:Signature>", 1), 1), 1),
		// The evil assertion carries the signature of the real one.
		"moved signature": strings.Replace(signedAssertion, assertion(signedAssertion),
			strings.Replace(evilID, "</saml:Issuer>", "</saml:Issuer>"+sig(signedAssertion), 1), 1),
		// A response around the signed response.
		"wrapped response": `<samlp:Response xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion +
			`" ID="_wrapper" Version="2.0" InResponseTo="` + testReq + `" Destination="` + testACS + `">` +
			`<samlp:Status><samlp:StatusCode Value="` + statusSuccess + `"/></samlp:Status>` +
			strings.Replace(sig(signedResponse), "</ds:Signature>",
				"<ds:Object>"+signedResponse+"</ds:Object></ds:Signature>", 1) +
			evilID + `</samlp:Response>`,
		// The signed response's assertion replaced.
		"replaced assertion": strings.Replace(signedResponse, assertion(signedResponse),
			strings.Replace(unsignedEvil, "<saml:Assertion", `<saml:Assertion xmlns:saml="`+nsAssertion+`"`, 1), 1),
		// An Object in the signature, which XML Signature allows.
		"signature object": strings.Replace(signedAssertion, "</ds:Signature>", "<ds:Object>x</ds:Object></ds:Signature>", 1),
		// Another element with the ID of the signed assertion.
		"duplicate ID": strings.Replace(signedAssertion, "<samlp:Status>",
			`<samlp:Extensions><saml:Other ID="_a1"/></samlp:Extensions><samlp:Status>`, 1),
	} {
		a, err := r.Verify(enc(doc))
		if err == nil {
			t.Errorf("%s: Verify = %+v, want an error", name, a)
		}
	}
}

// TestCommentInNameID checks that a comment cannot truncate a signed
// NameID: it is read whole, as it was signed.
func TestCommentInNameID(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := defaults()
	f.NameID = "alice@example.com.evil.example"
	doc := strings.Replace(build(t, key, f), "alice@example.com.evil.example", "alice@example.com<!---->.evil.example", 1)
	a, err := testResponse(key.Public()).Verify(enc(doc))
	if err != nil {
		t.Fatal(err)
	}
	if a.NameID != "alice@example.com.evil.example" {
		t.Errorf("NameID = %q", a.NameID)
	}
}

func TestParseRejects(t *testing.T) {
	deep := strings.Repeat("<a>", maxDepth+1) + strings.Repeat("</a>", maxDepth+1)
	namespaces := "<r>" + strings.Repeat(`<a xmlns:p="u"/>`, maxNamespaces+1) + "</r>"
	for name, doc := range map[string]string{
		"doctype":           `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
		"entity":            `<a>&x;</a>`,
		"processing":        `<a><?php x?></a>`,
		"late declaration":  `<a/><?xml version="1.0"?>`,
		"undeclared prefix": `<p:a/>`,
		"undeclared attr":   `<a p:b="1"/>`,
		"mismatched":        `<a></b>`,
		"prefix mismatch":   `<p:a xmlns:p="u" xmlns:q="u"></q:a>`,
		"two roots":         `<a/><b/>`,
		"text outside":      `<a/>x`,
		"duplicate":         `<a b="1" b="2"/>`,
		"duplicate ns attr": `<a xmlns:p="u" xmlns:q="u" p:b="1" q:b="2"/>`,
		"duplicate ID":      `<a ID="x"><b ID="x"/></a>`,
		"colons":            `<a:b:c xmlns:a="u"/>`,
		"empty prefix decl": `<a xmlns:p=""/>`,
		"deep":              deep,
		"namespaces":        namespaces,
		"large":             "<a>" + strings.Repeat("x", MaxDocumentSize) + "</a>",
		"latin1":            `<?xml version="1.0" encoding="ISO-8859-1"?><a/>`,
		"bad utf8":          "<a>\xff</a>",
		"control":           "<a>\x01</a>",
		"empty":             ``,
		"unclosed":          `<a>`,
	} {
		if _, err := parse([]byte(doc)); err == nil {
			t.Errorf("%s: parse succeeded", name)
		}
	}
}

func TestCanonicalize(t *testing.T) {
	for _, tc := range []struct {
		doc, path string
		inclusive []string
		want      string
	}{
		// Exclusive XML Canonicalization §2.2.
		{
			doc: `<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org"><n1:elem2 xmlns:n1="http://example.net" xml:lang="en">` +
				`<n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2></n0:local>`,
			path: "elem2",
			want: `<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`,
		},
		{
			doc: `<n2:pdu xmlns:n1="http://example.com" xmlns:n2="http://foo.example" xml:lang="fr" xml:space="retain">` +
				`<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2></n2:pdu>`,
			path: "elem2",
			want: `<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`,
		},
		// An inclusive prefix in scope is rendered at the apex.
		{
			doc:       `<a xmlns:xs="urn:xs" xmlns:p="urn:p"><b xsi:type="xs:string" xmlns:xsi="urn:xsi"><c/></b></a>`,
			path:      "b",
			inclusive: []string{"xs", "missing"},
			want:      `<b xmlns:xs="urn:xs" xmlns:xsi="urn:xsi" xsi:type="xs:string"><c></c></b>`,
		},
		// Default namespaces, and their undeclaration.
		{
			doc:  `<a xmlns="urn:d"><b><c xmlns=""><d xmlns="urn:d"/></c></b></a>`,
			path: "b",
			want: `<b xmlns="urn:d"><c xmlns=""><d xmlns="urn:d"></d></c></b>`,
		},
		{
			doc:  `<a xmlns:p="urn:p"><p:b><c xmlns=""/></p:b></a>`,
			path: "b",
			want: `<p:b xmlns:p="urn:p"><c></c></p:b>`,
		},
		// Attribute order and escaping, and text escaping.
		{
			doc:  "<a z=\"1\" xmlns:q=\"urn:b\" xmlns:p=\"urn:a\" q:y=\"&quot;&amp;&lt;>&#9;&#10;&#13;\" p:y=\"2\" b=\"x\">&amp;&lt;&gt;\"'&#13;<![CDATA[<&>]]></a>",
			path: "a",
			want: "<a xmlns:p=\"urn:a\" xmlns:q=\"urn:b\" b=\"x\" z=\"1\" p:y=\"2\" q:y=\"&quot;&amp;&lt;>&#x9;&#xA;&#xD;\">&amp;&lt;&gt;\"'&#xD;&lt;&amp;&gt;</a>",
		},
	} {
		root, err := parse([]byte(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		var target *element
		_ = walk(root, func(e *element) error {
			if e.Local == tc.path && target == nil {
				target = e
			}
			return nil
		})
		got, err := canonicalize(target, nil, tc.inclusive)
		if err != nil || string(got) != tc.want {
			t.Errorf("canonicalize(%s) =\n%s\nwant\n%s", tc.doc, got, tc.want)
		}
	}
}

// TestCanonicalSizeBound checks that a declaration repeated on many
// elements cannot make canonicalization exhaust memory: here it would
// write 800 MB.
func TestCanonicalSizeBound(t *testing.T) {
	doc := `<r xmlns:q="urn:` + strings.Repeat("u", 400<<10) + `">` + strings.Repeat("<q:x/>", 2000) + `</r>`
	root, err := parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := canonicalize(root, nil, nil); err == nil {
		t.Error("canonicalize succeeded")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("canonicalize took %v", d)
	}

	// SignedInfo is canonicalized before its signature is checked, so
	// nothing may hide in it.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signed := build(t, key, defaults())
	padded := strings.Replace(signed, `<ds:CanonicalizationMethod Algorithm="`+algExcC14N+`"></ds:CanonicalizationMethod>`,
		`<ds:CanonicalizationMethod Algorithm="`+algExcC14N+`"><ec:InclusiveNamespaces xmlns:ec="`+nsExcC14N+`" PrefixList="">`+
			`<ds:x/></ec:InclusiveNamespaces></ds:CanonicalizationMethod>`, 1)
	if padded == signed {
		t.Fatal("no CanonicalizationMethod to pad")
	}
	if _, err := testResponse(key.Public()).Verify(enc(padded)); err == nil || !strings.Contains(err.Error(), "unexpected element") {
		t.Errorf("Verify with a padded InclusiveNamespaces = %v", err)
	}
}

func TestAuthnRequest(t *testing.T) {
	sp := SP{EntityID: "https://sp.example.com/saml?a=1&b=2", ACSURL: testACS}
	u, id, err := sp.AuthnRequest("https://idp.example.com/sso?tenant=acme", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 41 || id[0] != '_' {
		t.Errorf("id = %q", id)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	if parsed.Host != "idp.example.com" || q.Get("tenant") != "acme" {
		t.Errorf("URL = %s", u)
	}
	raw, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	xml, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parse(xml)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := root.children(nsAssertion, "Issuer")[0].text()
	got := map[string]string{"issuer": issuer}
	for _, name := range []string{"ID", "Version", "IssueInstant", "Destination", "AssertionConsumerServiceURL", "ProtocolBinding"} {
		got[name], _ = root.attr(name)
	}
	want := map[string]string{
		"issuer": sp.EntityID, "ID": id, "Version": "2.0", "IssueInstant": "2026-12-01T00:00:00Z",
		"Destination": "https://idp.example.com/sso?tenant=acme", "AssertionConsumerServiceURL": testACS, "ProtocolBinding": bindingPOST,
	}
	if !root.is(nsProtocol, "AuthnRequest") || !reflect.DeepEqual(got, want) {
		t.Errorf("AuthnRequest = %v", got)
	}
}

func TestMetadata(t *testing.T) {
	sp := SP{EntityID: `https://sp.example.com/saml?a=1&b="2"`, ACSURL: testACS}
	root, err := parse(sp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := root.attr("entityID"); id != sp.EntityID {
		t.Errorf("entityID = %q", id)
	}
	acs := root.children(nsMetadata, "SPSSODescriptor")[0].children(nsMetadata, "AssertionConsumerService")[0]
	if loc, _ := acs.attr("Location"); loc != testACS {
		t.Errorf("Location = %q", loc)
	}

	block, _ := pem.Decode([]byte(vector(t, "idp-rsa.pem")))
	cert := base64.StdEncoding.EncodeToString(block.Bytes)
	idp := `<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + testIdP + `">
  <IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>
` + cert + `
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + cert + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso/post"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso/redirect"/>
  </IDPSSODescriptor>
</EntityDescriptor>`
	m, err := ParseIdPMetadata([]byte(idp))
	if err != nil {
		t.Fatal(err)
	}
	if m.EntityID != testIdP || m.SSOURL != "https://idp.example.com/sso/redirect" || len(m.Certificates) != 1 || !bytes.Equal(m.Certificates[0], block.Bytes) {
		t.Errorf("ParseIdPMetadata = %+v", m)
	}
	for name, doc := range map[string]string{
		"no redirect binding": strings.Replace(idp, "HTTP-Redirect", "HTTP-Artifact", 1),
		"no signing key":      strings.ReplaceAll(strings.ReplaceAll(idp, `<KeyDescriptor>`, `<KeyDescriptor use="encryption">`), `use="signing"`, `use="encryption"`),
		"SAML 1.1 only":       strings.Replace(idp, "urn:oasis:names:tc:SAML:2.0:protocol", "urn:oasis:names:tc:SAML:1.1:protocol", 1),
		"not metadata":        `<a/>`,
	} {
		if _, err := ParseIdPMetadata([]byte(doc)); err == nil {
			t.Errorf("%s: ParseIdPMetadata succeeded", name)
		}
	}
}

// FuzzVerify checks that whatever verifies says what the identity
// provider signed. It uses the ECDSA vector: RSA verification is too slow
// under coverage instrumentation.
func FuzzVerify(f *testing.F) {
	f.Add([]byte(mustRead(f, "testdata/ecdsa.xml")))
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`))
	block, _ := pem.Decode([]byte(mustRead(f, "testdata/idp-ec.pem")))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		f.Fatal(err)
	}
	r := testResponse(cert.PublicKey)
	f.Fuzz(func(t *testing.T, doc []byte) {
		a, err := r.Verify(base64.StdEncoding.EncodeToString(doc))
		if err == nil && (a.NameID != "alice@example.com" || a.ID != "_assertion1" || len(a.Attributes) != 0) {
			t.Fatalf("Verify = %+v", a)
		}
	})
}

// FuzzCanonicalize checks that the canonical form of a document parses
// to a document with the same canonical form.
func FuzzCanonicalize(f *testing.F) {
	f.Add([]byte(mustRead(f, "testdata/c14n.xml")))
	f.Add([]byte(`<a xmlns="urn:d" xmlns:p="urn:p" p:x="&#9;"><b xmlns=""><p:c>&#13;</p:c></b></a>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		root, err := parse(doc)
		if err != nil {
			return
		}
		c, err := canonicalize(root, nil, []string{"#default", "p"})
		if err != nil {
			return
		}
		again, err := parse(c)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c)
		}
		if c2, err := canonicalize(again, nil, []string{"#default", "p"}); err != nil || !bytes.Equal(c, c2) {
			t.Fatalf("canonical form changed:\n%s\n%s", c, c2)
		}
	})
}

func mustRead(f *testing.F, name string) string {
	raw, err := os.ReadFile(name)
	if err != nil {
		f.Fatal(err)
	}
	return string(raw)
}

func TestResponseAllowsWrappedBase64AtSizeLimit(t *testing.T) {
	const prefix, suffix = "<!--", "--><example/>"
	raw := prefix + strings.Repeat("x", MaxDocumentSize-len(prefix)-len(suffix)) + suffix
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	var wrapped strings.Builder
	for len(encoded) > 76 {
		wrapped.WriteString(encoded[:76])
		wrapped.WriteString("\r\n")
		encoded = encoded[76:]
	}
	wrapped.WriteString(encoded)
	r := testResponse()
	_, err := r.Verify(wrapped.String())
	if err == nil || !strings.Contains(err.Error(), "the document is not a Response") {
		t.Fatalf("wrapped response did not reach XML validation: %v", err)
	}
}
