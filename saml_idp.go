package authent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/saml"
	"github.com/tohshi/authent/store"
)

const (
	// SAMLNameIDPersistent identifies a user by a stable value scoped to the SP.
	SAMLNameIDPersistent = saml.FormatPersistent
	// SAMLNameIDEmail identifies a user by their verified email address.
	SAMLNameIDEmail = saml.FormatEmail
	// SAMLNameIDUnspecified uses the same stable value as the persistent format.
	SAMLNameIDUnspecified = saml.FormatUnspecified

	// SAMLAttributeSubject releases the user's Authent ID.
	SAMLAttributeSubject SAMLAttributeSource = "subject"
	// SAMLAttributeEmail releases the email address only when verified.
	SAMLAttributeEmail SAMLAttributeSource = "email"

	samlRequestLifetime   = 5 * time.Minute
	samlRequestFuture     = time.Minute
	samlAssertionLifetime = 2 * time.Minute
)

// SAMLAttributeSource selects a value from the authenticated user.
type SAMLAttributeSource string

// SAMLServiceProvider registers a downstream SAML application for one tenant.
type SAMLServiceProvider struct {
	EntityID string `json:"entity_id"`
	// ACSURL is the only destination to which responses for this SP are sent.
	ACSURL string `json:"acs_url"`
	// NameIDFormat defaults to SAMLNameIDPersistent.
	NameIDFormat string `json:"name_id_format,omitempty"`
	// Attributes maps outgoing attribute names to user fields.
	Attributes map[string]SAMLAttributeSource `json:"attributes,omitempty"`
}

// SAMLIdentityProvider supplies one tenant's IdP identity and signing keys.
// Keep the entity ID and SSO URL distinct across tenants and stable across
// key rotations. Configure replicas with the same registrations and keys.
type SAMLIdentityProvider struct {
	EntityID string
	// SSOURL is the public URL of the Redirect endpoint, including the
	// tenant selector and handler prefix when they are part of its path.
	SSOURL string
	// Signer is the active RSA key and must be safe for concurrent use.
	Signer crypto.Signer
	// Certificate is the active signer's DER-encoded certificate.
	Certificate []byte
	// AdditionalCertificates publishes staged or retiring DER certificates.
	// Their private keys are not needed until they become active.
	AdditionalCertificates [][]byte
}

type samlIdentityProvider struct {
	saml.IdP
	signer       crypto.Signer
	certificate  *x509.Certificate
	certificates [][]byte
}

func normalizeSAMLServiceProviders(providers []SAMLServiceProvider) ([]SAMLServiceProvider, error) {
	out := slices.Clone(providers)
	seen := make(map[string]bool, len(out))
	for i := range out {
		sp := &out[i]
		if !validSAMLEntityID(sp.EntityID) || seen[sp.EntityID] {
			return nil, errors.New("invalid or duplicate SAML service provider entity ID")
		}
		seen[sp.EntityID] = true
		if !validOAuthRedirect(sp.ACSURL) {
			return nil, errors.New("invalid SAML service provider ACS URL")
		}
		if sp.NameIDFormat == "" {
			sp.NameIDFormat = SAMLNameIDPersistent
		}
		switch sp.NameIDFormat {
		case SAMLNameIDPersistent, SAMLNameIDEmail, SAMLNameIDUnspecified:
		default:
			return nil, errors.New("unsupported SAML NameID format")
		}
		if len(sp.Attributes) > 32 {
			return nil, errors.New("too many SAML attribute mappings")
		}
		sp.Attributes = maps.Clone(sp.Attributes)
		for name, source := range sp.Attributes {
			if name == "" || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsFunc(name, invalidSAMLText) ||
				source != SAMLAttributeSubject && source != SAMLAttributeEmail {
				return nil, errors.New("invalid SAML attribute mapping")
			}
		}
	}
	return out, nil
}

func validSAMLEntityID(id string) bool {
	uri, err := url.Parse(id)
	return err == nil && uri.IsAbs() && visibleOAuth(id, 400) && !strings.ContainsAny(id, "\\<>")
}

func invalidSAMLText(r rune) bool {
	return isControl(r) || r == '\ufffe' || r == '\uffff'
}

func configureSAMLIdentityProviders(in map[string]SAMLIdentityProvider) (map[string]samlIdentityProvider, error) {
	out := make(map[string]samlIdentityProvider, len(in))
	entities := make(map[string]bool, len(in))
	endpoints := make(map[string]bool, len(in))
	for tenant, config := range in {
		if !validTenantID(tenant) || !validSAMLEntityID(config.EntityID) ||
			entities[config.EntityID] || endpoints[config.SSOURL] {
			return nil, errors.New("authent: invalid tenant or duplicate or invalid SAML IdP identity")
		}
		idp, err := configureSAMLIdentityProvider(config)
		if err != nil {
			return nil, fmt.Errorf("authent: SAML IdP for tenant %q: %w", tenant, err)
		}
		out[tenant] = idp
		entities[config.EntityID], endpoints[config.SSOURL] = true, true
	}
	return out, nil
}

func configureSAMLIdentityProvider(config SAMLIdentityProvider) (samlIdentityProvider, error) {
	if !validOAuthRedirect(config.SSOURL) || strings.Contains(config.SSOURL, "?") {
		return samlIdentityProvider{}, errors.New("invalid SAML IdP SSO URL")
	}
	if config.Signer == nil || len(config.AdditionalCertificates) > 9 {
		return samlIdentityProvider{}, errors.New("SAML IdP needs an active signer and at most ten certificates")
	}
	idp := samlIdentityProvider{IdP: saml.IdP{EntityID: config.EntityID, SSOURL: config.SSOURL}, signer: config.Signer}
	for i, der := range append([][]byte{config.Certificate}, config.AdditionalCertificates...) {
		if len(der) > 16<<10 || slices.ContainsFunc(idp.certificates, func(other []byte) bool { return bytes.Equal(der, other) }) {
			return samlIdentityProvider{}, errors.New("oversized or duplicate SAML IdP certificate")
		}
		der = slices.Clone(der)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return samlIdentityProvider{}, fmt.Errorf("invalid SAML IdP certificate: %w", err)
		}
		key, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || checkSAMLKey(key) != nil || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return samlIdentityProvider{}, errors.New("SAML IdP certificate must allow RSA signing")
		}
		if i == 0 {
			if !key.Equal(config.Signer.Public()) {
				return samlIdentityProvider{}, errors.New("SAML IdP signer does not match its certificate")
			}
			idp.certificate = cert
		}
		idp.certificates = append(idp.certificates, der)
	}
	return idp, nil
}

func (t *Tenant) samlIdentityProvider() (samlIdentityProvider, error) {
	if err := t.usable(); err != nil {
		return samlIdentityProvider{}, err
	}
	idp, ok := t.a.samlIDPs[t.id]
	if !ok {
		return samlIdentityProvider{}, reject(ErrNotFound, CodeSSONotConfigured)
	}
	return idp, nil
}

// SAMLIdentityProviderMetadata returns the tenant's SAML IdP metadata.
func (t *Tenant) SAMLIdentityProviderMetadata() ([]byte, error) {
	idp, err := t.samlIdentityProvider()
	if err != nil {
		return nil, err
	}
	return idp.Metadata(idp.certificates), nil
}

// SAMLSignInResponse is posted by the browser to the registered ACS.
type SAMLSignInResponse struct {
	ACSURL       string
	SAMLResponse string
	RelayState   string
}

// SAMLSignInServiceProvider validates an SP-initiated Redirect request
// and returns the registered entity ID to show on the confirmation page.
func (t *Tenant) SAMLSignInServiceProvider(query url.Values) (string, error) {
	_, _, sp, err := t.samlSignInRequest(query, t.a.now())
	return sp.EntityID, err
}

func (t *Tenant) samlSignInRequest(query url.Values, now time.Time) (samlIdentityProvider, saml.AuthnRequest, SAMLServiceProvider, error) {
	idp, err := t.samlIdentityProvider()
	if err != nil {
		return idp, saml.AuthnRequest{}, SAMLServiceProvider{}, err
	}
	request, err := saml.ParseAuthnRequest(query)
	bad := reject(ErrInvalidInput, CodeInvalidRequest)
	if err != nil || !now.Before(request.IssueInstant.Add(samlRequestLifetime)) ||
		request.IssueInstant.After(now.Add(samlRequestFuture)) ||
		request.Destination != "" && request.Destination != idp.SSOURL {
		return idp, request, SAMLServiceProvider{}, bad
	}
	for _, sp := range t.settings.SAMLServiceProviders {
		if sp.EntityID != request.Issuer {
			continue
		}
		if request.ACSURL != "" && request.ACSURL != sp.ACSURL || request.NameIDFormat != "" &&
			request.NameIDFormat != SAMLNameIDUnspecified && request.NameIDFormat != sp.NameIDFormat {
			break
		}
		return idp, request, sp, nil
	}
	return idp, request, SAMLServiceProvider{}, bad
}

// CompleteSAMLSignIn answers an SP-initiated Redirect request once, using
// a current session that meets the tenant's sign-in policy. HTTP callers
// should bind the request to the browser and confirm the intended SP before
// calling this method. RelayState is opaque and must be posted unchanged.
func (t *Tenant) CompleteSAMLSignIn(ctx context.Context, token string, query url.Values) (out *SAMLSignInResponse, err error) {
	o := t.observe(OpSAMLSignIn)
	var subject string
	defer func() { err = o.done(ctx, subject, err) }()
	now := t.a.now()
	idp, request, sp, err := t.samlSignInRequest(query, now)
	if err != nil {
		return nil, err
	}
	session, err := t.Session(ctx, token)
	if err != nil {
		return nil, err
	}
	subject = session.Subject
	return t.issueSAMLResponse(ctx, idp, request, sp, session, now)
}

func (t *Tenant) issueSAMLResponse(ctx context.Context, idp samlIdentityProvider, request saml.AuthnRequest, sp SAMLServiceProvider, session *Session, now time.Time) (*SAMLSignInResponse, error) {
	if now.Before(idp.certificate.NotBefore) || !now.Before(idp.certificate.NotAfter) {
		return nil, errors.New("authent: active SAML IdP certificate is outside its validity period")
	}
	user, err := t.a.core.Identity(ctx, t.id, session.Subject)
	if errors.Is(err, core.ErrNotFound) || err == nil && (user.Disabled || t.requireVerifiedSession() && !user.EmailVerified) {
		return nil, reject(ErrUnauthenticated, CodeInvalidSession)
	}
	if err != nil {
		return nil, fmt.Errorf("authent: loading SAML subject: %w", err)
	}
	subject, err := samlSignInSubject(idp.EntityID, sp, session, user)
	if err != nil {
		return nil, err
	}
	expires := now.Add(samlAssertionLifetime)
	if session.ExpiresAt.Before(expires) {
		expires = session.ExpiresAt
	}
	if !now.Before(expires.Truncate(time.Second)) {
		return nil, reject(ErrUnauthenticated, CodeInvalidSession)
	}
	response, err := idp.Response(saml.SP{EntityID: sp.EntityID, ACSURL: sp.ACSURL}, request.ID, subject, now, expires, idp.signer)
	if err != nil {
		return nil, fmt.Errorf("authent: signing SAML response: %w", err)
	}

	key := pendingHash("saml-idp-request\x00" + sp.EntityID + "\x00" + request.ID)
	err = t.a.pending.PutPending(ctx, t.id, key, store.Pending{
		Kind: "saml-idp-request", ExpiresAt: now.Add(samlRequestLifetime + samlRequestFuture),
	})
	switch {
	case errors.Is(err, store.ErrConflict):
		return nil, reject(ErrInvalidInput, CodeInvalidRequest)
	case err != nil:
		return nil, fmt.Errorf("authent: recording SAML authentication request: %w", err)
	}
	return &SAMLSignInResponse{ACSURL: sp.ACSURL, SAMLResponse: response, RelayState: request.RelayState}, nil
}

func samlSignInSubject(issuer string, sp SAMLServiceProvider, session *Session, user core.Identity) (saml.SignIn, error) {
	subject := saml.SignIn{
		NameID:       pendingHash("saml-name-id\x00" + issuer + "\x00" + sp.EntityID + "\x00" + session.Subject),
		NameIDFormat: sp.NameIDFormat, AuthTime: session.AuthTime, SessionExpires: session.ExpiresAt,
		SessionID:  pendingHash("saml-session-index\x00" + issuer + "\x00" + sp.EntityID + "\x00" + session.ID),
		Attributes: make(map[string]string, len(sp.Attributes)),
	}
	if sp.NameIDFormat == SAMLNameIDEmail {
		if !user.EmailVerified || user.Email == "" {
			return saml.SignIn{}, reject(ErrForbidden, CodeForbidden)
		}
		subject.NameID = user.Email
	}
	for name, source := range sp.Attributes {
		switch source {
		case SAMLAttributeSubject:
			subject.Attributes[name] = session.Subject
		case SAMLAttributeEmail:
			if user.EmailVerified && user.Email != "" {
				subject.Attributes[name] = user.Email
			}
		}
	}
	for _, value := range subject.Attributes {
		if !utf8.ValidString(value) || strings.ContainsFunc(value, invalidSAMLText) {
			return saml.SignIn{}, errors.New("authent: invalid SAML attribute value")
		}
	}
	return subject, nil
}
