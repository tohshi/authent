package saml

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Metadata returns the SAML metadata of sp: an EntityDescriptor with an
// SPSSODescriptor that takes responses at ACSURL by the HTTP-POST
// binding and asks for signed assertions.
func (sp SP) Metadata() []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<md:EntityDescriptor xmlns:md="` + nsMetadata + `" entityID="`)
	escape(&b, sp.EntityID)
	b.WriteString(`">` + "\n")
	b.WriteString(`  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="` + nsProtocol + `">` + "\n")
	b.WriteString(`    <md:AssertionConsumerService Binding="` + bindingPOST + `" Location="`)
	escape(&b, sp.ACSURL)
	b.WriteString(`" index="0" isDefault="true"/>` + "\n")
	b.WriteString("  </md:SPSSODescriptor>\n</md:EntityDescriptor>\n")
	return b.Bytes()
}

// IdPMetadata is what the metadata of an identity provider says about
// its single sign-on service.
type IdPMetadata struct {
	EntityID string
	// SSOURL is the location of the single sign-on service for the
	// HTTP-Redirect binding.
	SSOURL string
	// Certificates are the DER X.509 certificates of its signing keys.
	Certificates [][]byte
}

// ParseIdPMetadata reads the metadata of an identity provider: an
// EntityDescriptor with one IDPSSODescriptor for SAML 2.0. A signature
// of the metadata is not checked; the metadata is trusted as the
// administrator who provides it.
func ParseIdPMetadata(data []byte) (*IdPMetadata, error) {
	root, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("saml: parsing metadata: %w", err)
	}
	if !root.is(nsMetadata, "EntityDescriptor") {
		return nil, errors.New("saml: the metadata is not an EntityDescriptor")
	}
	m := &IdPMetadata{}
	m.EntityID, _ = root.attr("entityID")
	if m.EntityID == "" {
		return nil, errors.New("saml: the metadata has no entityID")
	}
	var idp *element
	for _, d := range root.children(nsMetadata, "IDPSSODescriptor") {
		if p, _ := d.attr("protocolSupportEnumeration"); slices.Contains(strings.Fields(p), nsProtocol) {
			if idp != nil {
				return nil, errors.New("saml: the metadata has several IDPSSODescriptors")
			}
			idp = d
		}
	}
	if idp == nil {
		return nil, errors.New("saml: the metadata has no IDPSSODescriptor for SAML 2.0")
	}
	for _, s := range idp.children(nsMetadata, "SingleSignOnService") {
		if b, _ := s.attr("Binding"); b == bindingRedir {
			m.SSOURL, _ = s.attr("Location")
			break
		}
	}
	if m.SSOURL == "" {
		return nil, errors.New("saml: the metadata has no single sign-on service for the HTTP-Redirect binding")
	}
	for _, k := range idp.children(nsMetadata, "KeyDescriptor") {
		if use, ok := k.attr("use"); ok && use != "signing" {
			continue
		}
		for _, info := range k.children(nsDSig, "KeyInfo") {
			for _, data := range info.children(nsDSig, "X509Data") {
				for _, c := range data.children(nsDSig, "X509Certificate") {
					der, err := base64Text(c)
					if err != nil {
						return nil, fmt.Errorf("saml: metadata: %w", err)
					}
					if !slices.ContainsFunc(m.Certificates, func(b []byte) bool { return bytes.Equal(b, der) }) {
						m.Certificates = append(m.Certificates, der)
					}
				}
			}
		}
	}
	if len(m.Certificates) == 0 {
		return nil, errors.New("saml: the metadata has no signing certificate")
	}
	return m, nil
}
