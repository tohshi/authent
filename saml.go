package authent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/saml"
	"github.com/tohshi/authent/store"
)

// SAMLProvider is the SAML 2.0 identity provider of an organization,
// such as its Okta, Microsoft Entra ID or AD FS, through which its users
// sign in with Tenant.StartSSO. authent is the service provider.
//
// Sign-in starts at the service provider: StartSSO sends an unsigned
// authentication request by the HTTP-Redirect binding, and the identity
// provider posts its response to ACSURL. Unsolicited responses are
// rejected. The response or its assertion must be signed with one of
// Certificates, by RSA or ECDSA with SHA-256 or longer, with exclusive
// canonicalization. Encrypted assertions are not supported.
//
// ParseSAMLMetadata fills EntityID, SSOURL and Certificates from the
// metadata of the identity provider; Organizations.SAMLMetadata returns
// the metadata of the service provider for the identity provider.
type SAMLProvider struct {
	// EntityID identifies the identity provider: the Issuer of its
	// responses.
	EntityID string
	// SSOURL is the location of its single sign-on service for the
	// HTTP-Redirect binding: https, or http on a loopback host.
	SSOURL string
	// Certificates hold the public keys of the identity provider. A
	// signature by any of them is accepted, so add the new certificate
	// before the identity provider switches to it, and remove the old one
	// afterwards. They are trusted as keys: validity dates and chains are
	// not checked. RSA keys need 2048 to 8192 bits; ECDSA keys are P-256,
	// P-384 or P-521.
	Certificates []*x509.Certificate
	// SPEntityID identifies the service provider at the identity
	// provider: the audience that assertions must name. It must end with
	// the organization ID, as "https://app.example.com/saml/<ID>" does,
	// so that no two organizations have the same: the ACS URL is shared,
	// and an organization that copied another's could otherwise have that
	// organization's identity provider sign its users in to it.
	SPEntityID string
	// ACSURL is the URL of the assertion consumer service, to which the
	// identity provider posts responses: https, or http on a loopback
	// host. With authhttp, it is the URL of /sso/saml/acs.
	ACSURL string
	// EmailAttribute names the attribute that holds the user's address.
	// If empty, the first of the common names "email", "mail",
	// "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	// and "urn:oid:0.9.2342.19200300.100.1.3" that the assertion has is
	// used, or else a NameID in the emailAddress format.
	EmailAttribute string
}

// samlClockSkew is the clock skew allowed with identity providers.
const samlClockSkew = 3 * time.Minute

// defaultEmailAttributes are the attribute names that commonly hold the
// address of the user.
var defaultEmailAttributes = []string{
	"email",
	"mail",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
	"urn:oid:0.9.2342.19200300.100.1.3",
}

// ParseSAMLMetadata returns a SAMLProvider with the EntityID, SSOURL and
// signing Certificates of the metadata of an identity provider, an
// EntityDescriptor with an IDPSSODescriptor. The caller sets SPEntityID
// and ACSURL. A signature of the metadata is not checked: obtain it from
// the identity provider's administrator or over https. Invalid metadata
// fails with CodeInvalidOrganizationSettings.
func ParseSAMLMetadata(metadata []byte) (*SAMLProvider, error) {
	invalid := func(err error) error {
		return &Error{Code: CodeInvalidOrganizationSettings, Kind: ErrInvalidInput, Err: err}
	}
	m, err := saml.ParseIdPMetadata(metadata)
	if err != nil {
		return nil, invalid(err)
	}
	p := &SAMLProvider{EntityID: m.EntityID, SSOURL: m.SSOURL}
	for _, der := range m.Certificates {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, invalid(fmt.Errorf("saml: metadata: %w", err))
		}
		p.Certificates = append(p.Certificates, c)
	}
	return p, nil
}

// checkSAMLProvider checks the settings of p.
func checkSAMLProvider(p SAMLProvider) error {
	// The link issuer prefixes the entity ID with the organization, and
	// must fit 512 bytes.
	for name, id := range map[string]string{"entity ID": p.EntityID, "service provider entity ID": p.SPEntityID} {
		if id == "" || len(id) > 400 || strings.TrimSpace(id) != id || strings.ContainsFunc(id, isControl) {
			return fmt.Errorf("invalid %s %q", name, id)
		}
	}
	if err := checkRedirectURL(p.SSOURL); err != nil {
		return fmt.Errorf("SSO URL: %w", err)
	}
	if err := checkRedirectURL(p.ACSURL); err != nil {
		return fmt.Errorf("ACS URL: %w", err)
	}
	if len(p.Certificates) == 0 || len(p.Certificates) > 10 {
		return errors.New("a SAML provider needs 1 to 10 certificates")
	}
	for _, c := range p.Certificates {
		if c == nil {
			return errors.New("nil certificate")
		}
		if err := checkSAMLKey(c.PublicKey); err != nil {
			return err
		}
	}
	if len(p.EmailAttribute) > 255 || strings.ContainsFunc(p.EmailAttribute, isControl) {
		return errors.New("invalid email attribute")
	}
	return nil
}

func checkSAMLKey(k crypto.PublicKey) error {
	switch k := k.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 || n > 8192 {
			return fmt.Errorf("RSA key of %d bits", n)
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return errors.New("unsupported elliptic curve")
		}
	default:
		return fmt.Errorf("unsupported key type %T", k)
	}
	return nil
}

// samlLinkIssuer is the issuer of the links of the accounts of an
// organization's SAML provider. Unlike the issuer of an OpenID Provider,
// an entity ID proves nothing, so the links of one organization's
// provider cannot sign in users linked through another's.
func samlLinkIssuer(org, entityID string) string {
	return "saml:" + org + ":" + entityID
}

// startSAML starts a SAML sign-in through provider p of organization
// org.
func (t *Tenant) startSAML(ctx context.Context, org string, p SAMLProvider, in SocialStart) (*Redirect, error) {
	returnTo, err := t.flowReturnTo(ctx, in)
	if err != nil {
		return nil, err
	}
	u, id, err := saml.SP{EntityID: p.SPEntityID, ACSURL: p.ACSURL}.AuthnRequest(p.SSOURL, t.a.now())
	if err != nil {
		return nil, fmt.Errorf("authent: SAML request: %w", err)
	}
	data, err := json.Marshal(socialState{Provider: ssoProviderID, ReturnTo: returnTo, Organization: org, SAMLRequest: id})
	if err != nil {
		return nil, err
	}
	expires := t.a.now().Add(socialTTL)
	pending, err := t.putPending(ctx, pendingSSO, "", data, expires)
	if err != nil {
		return nil, err
	}
	return &Redirect{URL: u, Pending: pending, ExpiresAt: expires}, nil
}

// finishSAML verifies response, the response of provider p of
// organization org to request, and returns the account it signs in.
func (t *Tenant) finishSAML(ctx context.Context, org string, p SAMLProvider, request, response string) (externalAccount, error) {
	keys := make([]crypto.PublicKey, len(p.Certificates))
	for i, c := range p.Certificates {
		keys[i] = c.PublicKey
	}
	now := t.a.now()
	a, err := saml.Response{
		SP:  saml.SP{EntityID: p.SPEntityID, ACSURL: p.ACSURL},
		IdP: p.EntityID, Keys: keys, RequestID: request, Now: now, Skew: samlClockSkew,
	}.Verify(response)
	switch {
	case errors.Is(err, saml.ErrDenied):
		return externalAccount{}, &Error{Code: CodeProviderDenied, Kind: ErrUnauthenticated, Err: err}
	case errors.Is(err, saml.ErrInResponseTo):
		return externalAccount{}, &Error{Code: CodeInvalidPending, Kind: ErrUnauthenticated, Err: err}
	case err != nil:
		return externalAccount{}, &Error{Code: CodeInvalidCredentials, Kind: ErrUnauthenticated, Err: err}
	}
	// A transient identifier changes at every sign-in and would link a
	// new account each time.
	if a.NameIDFormat == saml.FormatTransient || len(a.NameID) > 255 || strings.ContainsFunc(a.NameID, isControl) {
		return externalAccount{}, &Error{Code: CodeInvalidCredentials, Kind: ErrUnauthenticated,
			Err: fmt.Errorf("authent: unusable SAML NameID of format %q", a.NameIDFormat)}
	}
	// The request was single-use already; remember the assertion too,
	// until it expires.
	key := pendingHash("saml-assertion\x00" + org + "\x00" + p.EntityID + "\x00" + a.ID)
	switch err := t.a.pending.PutPending(ctx, t.id, key, store.Pending{
		Kind: "saml-assertion", ExpiresAt: maxTime(a.Expires.Add(samlClockSkew), now.Add(time.Second)),
	}); {
	case errors.Is(err, store.ErrConflict):
		return externalAccount{}, &Error{Code: CodeInvalidCredentials, Kind: ErrUnauthenticated,
			Err: errors.New("authent: replayed SAML assertion")}
	case err != nil:
		return externalAccount{}, fmt.Errorf("authent: recording SAML assertion: %w", err)
	}
	return externalAccount{Issuer: samlLinkIssuer(org, p.EntityID), Subject: a.NameID, Email: samlEmail(p, a)}, nil
}

// samlEmail returns the address of the user of a, or "" if a has none,
// or several.
func samlEmail(p SAMLProvider, a *saml.Assertion) string {
	names := defaultEmailAttributes
	if p.EmailAttribute != "" {
		names = []string{p.EmailAttribute}
	}
	for _, n := range names {
		switch v := a.Attributes[n]; len(v) {
		case 0:
		case 1:
			return strings.TrimSpace(v[0])
		default:
			return ""
		}
	}
	if p.EmailAttribute == "" && a.NameIDFormat == saml.FormatEmail {
		return strings.TrimSpace(a.NameID)
	}
	return ""
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// SAMLMetadata returns the SAML metadata of authent as the service
// provider of the SAML provider of organization id, for its identity
// provider. An organization without one fails with CodeSSONotConfigured.
func (o *Organizations) SAMLMetadata(ctx context.Context, id string) ([]byte, error) {
	s, err := o.Settings(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.SAML == nil {
		return nil, reject(ErrNotFound, CodeSSONotConfigured)
	}
	return saml.SP{EntityID: s.SAML.SPEntityID, ACSURL: s.SAML.ACSURL}.Metadata(), nil
}
