package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// XML Signature namespaces and algorithms.
const (
	nsDSig        = "http://www.w3.org/2000/09/xmldsig#"
	nsExcC14N     = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algExcC14N    = nsExcC14N
	algEnveloped  = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	algRSASHA256  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algRSASHA384  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	algRSASHA512  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	algECDSA256   = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	algECDSA384   = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	algECDSA512   = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	algSHA256     = "http://www.w3.org/2001/04/xmlenc#sha256"
	algSHA384     = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	algSHA512     = "http://www.w3.org/2001/04/xmlenc#sha512"
	prefixDefault = "#default"
)

// signatureAlgorithms are the allowed signature methods. SHA-1 is not
// among them.
var signatureAlgorithms = map[string]struct {
	hash  crypto.Hash
	ecdsa bool
}{
	algRSASHA256: {crypto.SHA256, false},
	algRSASHA384: {crypto.SHA384, false},
	algRSASHA512: {crypto.SHA512, false},
	algECDSA256:  {crypto.SHA256, true},
	algECDSA384:  {crypto.SHA384, true},
	algECDSA512:  {crypto.SHA512, true},
}

var digestAlgorithms = map[string]crypto.Hash{
	algSHA256: crypto.SHA256,
	algSHA384: crypto.SHA384,
	algSHA512: crypto.SHA512,
}

// maxInclusivePrefixes bounds an InclusiveNamespaces PrefixList, whose
// prefixes canonicalization looks up at every element.
const maxInclusivePrefixes = 16

// errUnsigned is an element without a signature.
var errUnsigned = errors.New("element is not signed")

// verify checks the enveloped signature of e, a ds:Signature child of e
// whose single reference is e itself, with one of keys. It returns
// errUnsigned if e has no signature.
//
// The profile is strict, so that what is verified is what the caller
// reads: the signature must be a child of the signed element, its one
// reference must name that element by its ID, with exactly the
// enveloped-signature and exclusive canonicalization transforms, and
// KeyInfo is ignored in favor of the configured keys.
func verify(e *element, keys []crypto.PublicKey) error {
	sigs := e.children(nsDSig, "Signature")
	switch len(sigs) {
	case 0:
		return errUnsigned
	case 1:
	default:
		return errors.New("element has several signatures")
	}
	sig := sigs[0]
	// SignedInfo, SignatureValue and an optional KeyInfo, but no
	// Object, which could hide content from the reader.
	var signedInfo, value, keyInfo *element
	for _, c := range sig.elements() {
		switch {
		case c.is(nsDSig, "SignedInfo") && signedInfo == nil:
			signedInfo = c
		case c.is(nsDSig, "SignatureValue") && signedInfo != nil && value == nil:
			value = c
		case c.is(nsDSig, "KeyInfo") && value != nil && keyInfo == nil:
			keyInfo = c
		default:
			return fmt.Errorf("unexpected element %s in Signature", c.Local)
		}
	}
	if signedInfo == nil || value == nil {
		return errors.New("incomplete Signature")
	}

	var c14nPrefixes []string
	var method string
	var ref *element
	for i, c := range signedInfo.elements() {
		var err error
		switch {
		case i == 0 && c.is(nsDSig, "CanonicalizationMethod"):
			if c14nPrefixes, err = excC14NMethod(c); err != nil {
				return err
			}
		case i == 1 && c.is(nsDSig, "SignatureMethod"):
			method, _ = c.attr("Algorithm")
			if len(c.elements()) != 0 {
				return errors.New("unexpected SignatureMethod parameters")
			}
		case i == 2 && c.is(nsDSig, "Reference"):
			ref = c
		default:
			return fmt.Errorf("unexpected element %s in SignedInfo", c.Local)
		}
	}
	alg, ok := signatureAlgorithms[method]
	if !ok || ref == nil {
		return fmt.Errorf("unsupported signature method %q", method)
	}

	id, _ := e.attr("ID")
	if uri, _ := ref.attr("URI"); id == "" || uri != "#"+id {
		return errors.New("the reference is not the signed element")
	}
	var refPrefixes []string
	var digest crypto.Hash
	var digestValue []byte
	for i, c := range ref.elements() {
		var err error
		switch {
		case i == 0 && c.is(nsDSig, "Transforms"):
			if refPrefixes, err = transforms(c); err != nil {
				return err
			}
		case i == 1 && c.is(nsDSig, "DigestMethod"):
			a, _ := c.attr("Algorithm")
			if digest, ok = digestAlgorithms[a]; !ok || len(c.elements()) != 0 {
				return fmt.Errorf("unsupported digest method %q", a)
			}
		case i == 2 && c.is(nsDSig, "DigestValue"):
			if digestValue, err = base64Text(c); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected element %s in Reference", c.Local)
		}
	}
	if digest == 0 || digestValue == nil {
		return errors.New("incomplete Reference")
	}

	signature, err := base64Text(value)
	if err != nil {
		return err
	}
	c, err := canonicalize(signedInfo, nil, c14nPrefixes)
	if err != nil {
		return err
	}
	h := alg.hash.New()
	h.Write(c)
	if !verifyAny(keys, alg.hash, alg.ecdsa, h.Sum(nil), signature) {
		return errors.New("signature verification failed")
	}
	if c, err = canonicalize(e, sig, refPrefixes); err != nil {
		return err
	}
	d := digest.New()
	d.Write(c)
	if subtle.ConstantTimeCompare(d.Sum(nil), digestValue) != 1 {
		return errors.New("digest mismatch")
	}
	return nil
}

// excC14NMethod checks that m is exclusive canonicalization without
// comments and returns its PrefixList.
func excC14NMethod(m *element) ([]string, error) {
	if a, _ := m.attr("Algorithm"); a != algExcC14N {
		return nil, fmt.Errorf("unsupported canonicalization %q", a)
	}
	var prefixes []string
	for i, c := range m.elements() {
		if i > 0 || !c.is(nsExcC14N, "InclusiveNamespaces") || len(c.Children) != 0 {
			return nil, fmt.Errorf("unexpected element %s in canonicalization", c.Local)
		}
		list, ok := c.attr("PrefixList")
		if !ok {
			return nil, errors.New("InclusiveNamespaces without PrefixList")
		}
		prefixes = strings.Fields(list)
		if len(prefixes) > maxInclusivePrefixes {
			return nil, errors.New("PrefixList is too long")
		}
	}
	return prefixes, nil
}

// transforms checks that t is the enveloped-signature transform followed
// by exclusive canonicalization, and returns its PrefixList.
func transforms(t *element) ([]string, error) {
	list := t.elements()
	if len(list) != 2 {
		return nil, errors.New("unsupported transforms")
	}
	for _, c := range list {
		if !c.is(nsDSig, "Transform") {
			return nil, fmt.Errorf("unexpected element %s in Transforms", c.Local)
		}
	}
	if a, _ := list[0].attr("Algorithm"); a != algEnveloped || len(list[0].elements()) != 0 {
		return nil, fmt.Errorf("unsupported transform %q", a)
	}
	return excC14NMethod(list[1])
}

// base64Text decodes the base64 content of e, ignoring whitespace.
func base64Text(e *element) ([]byte, error) {
	s, err := e.text()
	if err != nil {
		return nil, err
	}
	b, err := decodeBase64(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 in %s", e.Local)
	}
	return b, nil
}

// decodeBase64 decodes standard base64 with any whitespace in it.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	return base64.StdEncoding.Strict().DecodeString(s)
}

func verifyAny(keys []crypto.PublicKey, h crypto.Hash, isECDSA bool, hashed, sig []byte) bool {
	for _, k := range keys {
		switch k := k.(type) {
		case *rsa.PublicKey:
			if !isECDSA && rsa.VerifyPKCS1v15(k, h, hashed, sig) == nil {
				return true
			}
		case *ecdsa.PublicKey:
			// XML Signature 1.1 encodes r and s as two big-endian
			// integers of the size of the curve's order.
			n := (k.Curve.Params().BitSize + 7) / 8
			if !isECDSA || len(sig) != 2*n {
				continue
			}
			r, s := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
			if ecdsa.Verify(k, hashed, r, s) {
				return true
			}
		}
	}
	return false
}
