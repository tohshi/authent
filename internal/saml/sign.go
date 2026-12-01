package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
)

// Sign adds an enveloped signature to the element of doc whose ID is id,
// after its Issuer, under the profile that verification accepts, and
// returns the document in canonical form. key is an RSA key, which
// signs with RSA-SHA256, or an ECDSA key, which signs with
// ECDSA-SHA256. It is for tests and fake identity providers.
func Sign(doc []byte, id string, key crypto.Signer) ([]byte, error) {
	root, err := parse(doc)
	if err != nil {
		return nil, err
	}
	var target *element
	_ = walk(root, func(e *element) error {
		if v, _ := e.attr("ID"); v == id && target == nil {
			target = e
		}
		return nil
	})
	if target == nil {
		return nil, fmt.Errorf("saml: no element has ID %q", id)
	}
	var method string
	switch key.Public().(type) {
	case *rsa.PublicKey:
		method = algRSASHA256
	case *ecdsa.PublicKey:
		method = algECDSA256
	default:
		return nil, errors.New("saml: unsupported key")
	}
	c, err := canonicalize(target, nil, nil)
	if err != nil {
		return nil, err
	}
	digest := crypto.SHA256.New()
	digest.Write(c)
	snippet := `<ds:Signature xmlns:ds="` + nsDSig + `"><ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="` + algExcC14N + `"/>` +
		`<ds:SignatureMethod Algorithm="` + method + `"/>` +
		`<ds:Reference URI="#` + id + `"><ds:Transforms>` +
		`<ds:Transform Algorithm="` + algEnveloped + `"/><ds:Transform Algorithm="` + algExcC14N + `"/>` +
		`</ds:Transforms><ds:DigestMethod Algorithm="` + algSHA256 + `"/>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest.Sum(nil)) + `</ds:DigestValue>` +
		`</ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>`
	sig, err := parse([]byte(snippet))
	if err != nil {
		return nil, err
	}
	sig.Parent = target
	at := 0
	for i, c := range target.Children {
		if c, ok := c.(*element); ok && c.is(nsAssertion, "Issuer") {
			at = i + 1
			break
		}
	}
	target.Children = append(target.Children[:at], append([]node{sig}, target.Children[at:]...)...)

	if c, err = canonicalize(sig.Children[0].(*element), nil, nil); err != nil {
		return nil, err
	}
	hashed := crypto.SHA256.New()
	hashed.Write(c)
	value, err := key.Sign(rand.Reader, hashed.Sum(nil), crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if k, ok := key.Public().(*ecdsa.PublicKey); ok {
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(value, &rs); err != nil {
			return nil, err
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		value = make([]byte, 2*n)
		rs.R.FillBytes(value[:n])
		rs.S.FillBytes(value[n:])
	}
	sig.Children[1].(*element).Children = []node{text(base64.StdEncoding.EncodeToString(value))}
	return canonicalize(root, nil, nil)
}
