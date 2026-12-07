package authent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/session"
	"github.com/tohshi/authent/internal/webauthn"
)

// DefaultTenantID is the ID of the default tenant, the one Auth.Default
// returns. Rows that belong to it, such as users, carry this tenant ID.
const DefaultTenantID = "default"

// TenantSettings are the settings of a tenant. The zero value is valid:
// a tenant without origins has no passkeys, and one without a domain is
// found by ID only.
type TenantSettings struct {
	// Name is the display name of the tenant. Passkey and authenticator
	// apps show it to users; without it, they show the RP ID and
	// "authent". It is at most 200 bytes of UTF-8 without
	// control characters.
	Name string
	// Domain is the host name of the tenant, such as "acme.example.com".
	// Auth.TenantByDomain, and so authhttp.Host, find the tenant by it.
	// No two tenants have the same domain. An internationalized domain is
	// stored as its A-labels ("xn--").
	Domain string
	// Issuer is the URL that identifies the tenant in the tokens it will
	// issue as an OpenID Provider: https, or http on a loopback host, with
	// no query or fragment.
	Issuer string
	// LoginURL and ConsentURL are application pages for OpenID interactions.
	// Use absolute paths on the issuer origin, or URLs on that origin.
	LoginURL   string
	ConsentURL string
	// DeviceURL is the application page on which users enter the code
	// of the device authorization grant; setting it enables the grant.
	// It is an absolute path on the issuer origin, or a URL on that
	// origin.
	DeviceURL string
	// ClientMetadataDocuments enables public clients identified by HTTPS metadata URLs.
	ClientMetadataDocuments bool
	// ClientRegistration enables Dynamic Client Registration (RFC 7591)
	// at /register, within its limits.
	ClientRegistration *ClientRegistrationPolicy
	// OAuthResources lists the resource indicators this tenant issues tokens for.
	OAuthResources []OAuthResource
	// Origins are the web origins of the tenant's application, such as
	// "https://acme.example.com". Passkeys work only on these origins, and
	// only if Config.Passkey is set. An Android app is listed as
	// "android:apk-key-hash:" followed by the base64url SHA-256
	// fingerprint of its signing certificate.
	Origins []string
	// RPID is the relying party ID of passkeys, a domain that the host of
	// every web origin equals or is a subdomain of. Passkeys are bound to
	// it, so changing it makes registered passkeys unusable. The default
	// is the host of the first web origin.
	RPID string
	// Passwordless enables email sign-in, email sign-up and passkey sign-up.
	// Email delivery requires Config.Mailer. Passkey sign-up also requires passkeys.
	Passwordless bool
	// RequireChallenge asks authhttp to verify a bot challenge before public sign-in and sign-up.
	RequireChallenge bool
	// RememberDevice lets users remember a browser after completing MFA.
	RememberDevice bool
	// AdaptiveMFA evaluates browser recognition during password sign-in.
	// The zero value disables the feature.
	AdaptiveMFA AdaptiveMFAMode
	// Session sets how long sessions last.
	Session SessionPolicy
	// Policy holds optional tenant-level overrides.
	Policy *TenantPolicy
	// Providers are the social login providers of the tenant. Their
	// client secrets are stored encrypted with Config.Secrets, which is
	// required to store a provider with a secret.
	Providers []Provider
	// SAMLServiceProviders are downstream applications registered for SAML SSO.
	SAMLServiceProviders []SAMLServiceProvider
	// Disabled stops the tenant: its flows fail with CodeTenantDisabled
	// and its sessions are not accepted. Signing out and management still
	// work.
	Disabled bool
}

// SessionPolicy sets how long sessions last.
type SessionPolicy struct {
	// IdleTimeout is how long a session survives without activity. The
	// default is 30 minutes.
	IdleTimeout time.Duration
	// AbsoluteTimeout is the longest a session lasts regardless of
	// activity. The default is 24 hours.
	AbsoluteTimeout time.Duration
}

const (
	defaultIdleTimeout     = 30 * time.Minute
	defaultAbsoluteTimeout = 24 * time.Hour
)

// Tenant runs flows for one tenant. Every flow is a method of Tenant, so
// that a request cannot act on the wrong tenant by passing the wrong ID.
//
// A Tenant holds the settings it was loaded with. Get a Tenant for each
// request, with Auth.Tenant or Auth.TenantByDomain, rather than keeping
// one, so that changed settings take effect.
type Tenant struct {
	a             *Auth
	id            string
	settings      TenantSettings
	policy        tenantPolicy
	sessions      *session.Manager
	absolute      time.Duration
	rp            *webauthn.RelyingParty
	passwordRP    *webauthn.RelyingParty
	relationships Relationships
	// totpIssuer is shown in authenticator apps.
	totpIssuer string
}

// ID returns the tenant's ID.
func (t *Tenant) ID() string { return t.id }

// Settings returns the settings the Tenant was loaded with, normalized,
// including the client secrets of its providers.
func (t *Tenant) Settings() TenantSettings {
	s := t.settings
	s.Origins = slices.Clone(s.Origins)
	s.Policy = s.Policy.clone()
	s.OAuthResources, _ = normalizeResources(s.OAuthResources)
	s.ClientRegistration, _ = normalizeRegistration(s.ClientRegistration)
	s.SAMLServiceProviders, _ = normalizeSAMLServiceProviders(s.SAMLServiceProviders)
	s.Providers = slices.Clone(s.Providers)
	for i := range s.Providers {
		s.Providers[i].Scopes = slices.Clone(s.Providers[i].Scopes)
	}
	return s
}

// Default returns the default tenant, whose ID is DefaultTenantID. Its
// settings are Config.Tenant; they are never stored.
func (a *Auth) Default() *Tenant { return a.def }

// Tenant returns the tenant with the given ID, which is DefaultTenantID
// or the ID of a tenant from CreateTenant. An unknown ID fails with
// CodeTenantNotFound. Other than for the default tenant, it reads the
// settings from the Store.
//
// A disabled tenant is returned too, so that it can be managed; its
// flows fail.
func (a *Auth) Tenant(ctx context.Context, id string) (*Tenant, error) {
	if id == DefaultTenantID {
		return a.def, nil
	}
	if !validTenantID(id) {
		return nil, reject(ErrNotFound, CodeTenantNotFound)
	}
	return a.loadTenant(a.core.Tenant(ctx, id))
}

// TenantByDomain returns the tenant whose TenantSettings.Domain is
// domain, compared after the normalization that Domain gets. A domain
// that no tenant has fails with CodeTenantNotFound.
func (a *Auth) TenantByDomain(ctx context.Context, domain string) (*Tenant, error) {
	d, err := normalizeDomain(domain)
	if err != nil || d == "" {
		return nil, reject(ErrNotFound, CodeTenantNotFound)
	}
	if d == a.def.settings.Domain {
		return a.def, nil
	}
	return a.loadTenant(a.core.TenantByDomain(ctx, d))
}

func (a *Auth) loadTenant(c core.Tenant, err error) (*Tenant, error) {
	switch {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeTenantNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: loading tenant: %w", err)
	}
	s, err := a.decodeSettings(c)
	if err != nil {
		return nil, fmt.Errorf("authent: settings of tenant %q: %w", c.ID, err)
	}
	t, err := a.newTenant(c.ID, s)
	if err != nil {
		return nil, fmt.Errorf("authent: settings of tenant %q: %w", c.ID, err)
	}
	return t, nil
}

// CreateTenant stores a new tenant and returns it.
//
// The ID is 1 to 64 lowercase ASCII letters, digits, hyphens and
// underscores, and is never DefaultTenantID; otherwise CreateTenant fails
// with CodeInvalidTenantID. It cannot be changed later, and it is kept
// with every row of the tenant. A taken ID fails with CodeTenantExists,
// and a taken domain with CodeDomainInUse. Invalid settings fail with
// CodeInvalidTenantSettings.
func (a *Auth) CreateTenant(ctx context.Context, id string, s TenantSettings) (*Tenant, error) {
	if id == DefaultTenantID || !validTenantID(id) {
		return nil, reject(ErrInvalidInput, CodeInvalidTenantID)
	}
	t, c, err := a.prepareTenant(id, s)
	if err != nil {
		return nil, err
	}
	switch err := a.core.CreateTenant(ctx, c); {
	case errors.Is(err, core.ErrExists):
		return nil, a.whichTaken(ctx, id)
	case err != nil:
		return nil, fmt.Errorf("authent: creating tenant: %w", err)
	}
	return t, nil
}

// UpdateSettings replaces the settings of the tenant and returns the
// tenant with them; t keeps its old settings. A domain that another
// tenant has fails with CodeDomainInUse, and invalid settings with
// CodeInvalidTenantSettings. The settings of the default tenant are
// Config.Tenant, so for it UpdateSettings fails with CodeDefaultTenant.
//
// Session use is subject to the updated policy. Use Users.RevokeSessions
// to permanently end a user's sessions.
func (t *Tenant) UpdateSettings(ctx context.Context, s TenantSettings) (*Tenant, error) {
	ctx = adminOperation(ctx, "admin")
	a := t.a
	if t.id == DefaultTenantID {
		return nil, reject(ErrInvalidInput, CodeDefaultTenant)
	}
	updated, c, err := a.prepareTenant(t.id, s)
	if err != nil {
		return nil, err
	}
	switch err := a.core.UpdateTenant(ctx, c); {
	case errors.Is(err, core.ErrExists):
		return nil, reject(ErrConflict, CodeDomainInUse)
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeTenantNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: updating tenant: %w", err)
	}
	return updated, nil
}

// prepareTenant checks s and returns the tenant to store and its handle.
func (a *Auth) prepareTenant(id string, s TenantSettings) (*Tenant, core.Tenant, error) {
	s, err := normalizeSettings(s)
	if err != nil {
		return nil, core.Tenant{}, &Error{Code: CodeInvalidTenantSettings, Kind: ErrInvalidInput, Err: err}
	}
	if s.Domain != "" && s.Domain == a.def.settings.Domain {
		return nil, core.Tenant{}, reject(ErrConflict, CodeDomainInUse)
	}
	t, err := a.newTenant(id, s)
	if err != nil {
		return nil, core.Tenant{}, &Error{Code: CodeInvalidTenantSettings, Kind: ErrInvalidInput, Err: err}
	}
	c, err := a.encodeSettings(id, s)
	if err != nil {
		return nil, core.Tenant{}, err
	}
	return t, c, nil
}

// whichTaken tells a taken ID from a taken domain.
func (a *Auth) whichTaken(ctx context.Context, id string) error {
	switch _, err := a.core.Tenant(ctx, id); {
	case err == nil:
		return reject(ErrConflict, CodeTenantExists)
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrConflict, CodeDomainInUse)
	default:
		return fmt.Errorf("authent: creating tenant: %w", err)
	}
}

// usable rejects flows of a disabled tenant.
func (t *Tenant) usable() error {
	if t.settings.Disabled {
		return reject(ErrForbidden, CodeTenantDisabled)
	}
	return nil
}

// newTenant returns the handle of a tenant with normalized settings s.
func (a *Auth) newTenant(id string, s TenantSettings) (*Tenant, error) {
	policy, err := a.resolvePolicy(s)
	if err != nil {
		return nil, err
	}
	if s.Passwordless && (a.mailer == nil || a.pending == nil) {
		return nil, errors.New("authent: passwordless requires a Mailer and PendingStore")
	}
	if s.RememberDevice && len(a.deviceKey) == 0 {
		return nil, errors.New("authent: remembering devices requires Config.RememberDeviceKey")
	}
	if err := a.validateAdaptiveMFA(s.AdaptiveMFA, policy); err != nil {
		return nil, err
	}
	for _, p := range s.Providers {
		if p.StoreTokens && a.secrets == nil {
			return nil, fmt.Errorf("authent: provider %q stores tokens, which needs Config.Secrets", p.ID)
		}
	}
	idle, absolute := s.Session.IdleTimeout, s.Session.AbsoluteTimeout
	if idle == 0 {
		idle = defaultIdleTimeout
	}
	if absolute == 0 {
		absolute = defaultAbsoluteTimeout
	}
	m, err := session.NewManager(session.Scoped(a.sessionStore, id),
		session.WithIdleTimeout(idle),
		session.WithAbsoluteTimeout(absolute),
		session.WithClock(a.now),
	)
	if err != nil {
		return nil, fmt.Errorf("authent: %w", err)
	}
	t := &Tenant{a: a, id: id, settings: s, policy: policy, sessions: m, absolute: absolute}
	if a.hasher != nil {
		t.policy.hasher, err = a.tenantHasher(id, policy.Argon2id)
		if err != nil {
			return nil, err
		}
		t.policy.dummyHash = t.policy.hasher.DummyHash()
	}
	if a.schema != nil {
		t.relationships, err = t.newRelationships()
		if err != nil {
			return nil, err
		}
	}
	t.totpIssuer = s.Name
	if t.totpIssuer == "" {
		t.totpIssuer = "authent"
	}
	if policy.passkeyEnabled {
		t.rp, err = newRelyingParty(s, passkeyAdapter{t}, a.now, policy.PasskeyTTL, a.attestation[policy.PasskeyAttestation], nil, nil)
		if err != nil {
			return nil, err
		}
		if policy.passwordEnabled && (!boolOverride(policy.PasswordWebAuthnUserVerification, true) ||
			!boolOverride(policy.PasswordWebAuthnDiscoverable, true)) {
			t.passwordRP, err = newRelyingParty(s, passkeyAdapter{t}, a.now, policy.PasskeyTTL,
				a.attestation[policy.PasskeyAttestation], policy.PasswordWebAuthnUserVerification, policy.PasswordWebAuthnDiscoverable)
			if err != nil {
				return nil, err
			}
		}
	}
	return t, nil
}

func newRelyingParty(s TenantSettings, store webauthn.CredentialStore, now func() time.Time, timeout time.Duration, profile PasskeyAttestation, verifyUser, discoverable *bool) (*webauthn.RelyingParty, error) {
	c := webauthn.Config{
		RPID: s.RPID, RPName: s.Name, Origins: s.Origins,
		UserVerification: webauthn.UserVerificationRequired,
		ResidentKey:      webauthn.ResidentKeyRequired,
		Timeout:          timeout,
	}
	if !boolOverride(verifyUser, true) {
		c.UserVerification = webauthn.UserVerificationDiscouraged
	}
	if !boolOverride(discoverable, true) {
		c.ResidentKey = webauthn.ResidentKeyPreferred
	}
	if profile.Roots != nil || profile.Metadata != nil {
		c.Attestation = webauthn.ConveyanceDirect
		c.AttestationRoots, c.Metadata = profile.Roots, profile.Metadata
	}
	rp, err := webauthn.New(c, store, webauthn.WithClock(now))
	if err != nil {
		return nil, fmt.Errorf("authent: passkey: %w", err)
	}
	return rp, nil
}

// validTenantID reports whether id can be the ID of a tenant.
func validTenantID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// normalizeSettings checks s and returns it in normal form.
func normalizeSettings(s TenantSettings) (TenantSettings, error) {
	s.Policy = s.Policy.clone()
	if len(s.Name) > 200 || !utf8.ValidString(s.Name) || strings.ContainsFunc(s.Name, isControl) {
		return s, errors.New("invalid name")
	}
	var err error
	if s.Domain, err = normalizeDomain(s.Domain); err != nil {
		return s, err
	}
	if s.Issuer != "" {
		if err := checkIssuer(s.Issuer); err != nil {
			return s, err
		}
	}
	for _, page := range []string{s.LoginURL, s.ConsentURL, s.DeviceURL} {
		if page != "" && !validInteractionPage(s.Issuer, page) {
			return s, errors.New("invalid OpenID interaction page URL")
		}
	}
	if s.OAuthResources, err = normalizeResources(s.OAuthResources); err != nil {
		return s, err
	}
	if s.ClientRegistration, err = normalizeRegistration(s.ClientRegistration); err != nil {
		return s, err
	}
	if s.Session.IdleTimeout < 0 || s.Session.AbsoluteTimeout < 0 {
		return s, errors.New("negative session timeout")
	}
	if s.SAMLServiceProviders, err = normalizeSAMLServiceProviders(s.SAMLServiceProviders); err != nil {
		return s, err
	}
	if s.Providers, err = normalizeProviders(s.Providers); err != nil {
		return s, err
	}
	s.Origins = slices.Clone(s.Origins)
	if len(s.Origins) == 0 {
		if s.RPID != "" {
			return s, errors.New("RPID is set without origins")
		}
		s.Origins = nil
		return s, nil
	}
	if s.RPID == "" {
		for _, o := range s.Origins {
			if u, err := url.Parse(o); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				s.RPID = u.Hostname()
				break
			}
		}
	}
	// The relying party checks the origins against the RP ID.
	if _, err := newRelyingParty(s, nopCredentials{}, time.Now, 0, PasskeyAttestation{}, nil, nil); err != nil {
		return s, err
	}
	return s, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || 0x80 <= r && r < 0xa0 }

type nopCredentials struct{}

func (nopCredentials) LookupCredential(context.Context, []byte) (webauthn.Credential, error) {
	return webauthn.Credential{}, webauthn.ErrCredentialNotFound
}

func (nopCredentials) UpdateCredential(context.Context, webauthn.Credential) error { return nil }

// normalizeDomain returns domain in lowercase A-labels, or "" for "".
func normalizeDomain(domain string) (string, error) {
	if domain == "" {
		return "", nil
	}
	invalid := fmt.Errorf("invalid domain %q", domain)
	if len(domain) > 4*253 {
		return "", invalid
	}
	if !isASCII(domain) {
		a, err := idna.Lookup.ToASCII(domain)
		if err != nil {
			return "", invalid
		}
		domain = a
	}
	domain = strings.ToLower(domain)
	if len(domain) > 253 {
		return "", invalid
	}
	for label := range strings.SplitSeq(domain, ".") {
		if !isDomainLabel(label) {
			return "", invalid
		}
	}
	return domain, nil
}

func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(issuer, "#") {
		return fmt.Errorf("invalid issuer %q", issuer)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return fmt.Errorf("issuer %q is not https", issuer)
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// storedSettings are the settings kept in core.Tenant.Settings. The ID,
// domain and state have columns of their own.
type storedSettings struct {
	SAMLServiceProviders    []SAMLServiceProvider     `json:"saml_service_providers,omitempty"`
	Policy                  *TenantPolicy             `json:"policy,omitempty"`
	Passwordless            bool                      `json:"passwordless,omitempty"`
	RequireChallenge        bool                      `json:"require_challenge,omitempty"`
	RememberDevice          bool                      `json:"remember_device,omitempty"`
	AdaptiveMFA             AdaptiveMFAMode           `json:"adaptive_mfa,omitempty"`
	Name                    string                    `json:"name,omitempty"`
	Issuer                  string                    `json:"issuer,omitempty"`
	LoginURL                string                    `json:"login_url,omitempty"`
	ConsentURL              string                    `json:"consent_url,omitempty"`
	DeviceURL               string                    `json:"device_url,omitempty"`
	ClientMetadataDocuments bool                      `json:"client_metadata_documents,omitempty"`
	ClientRegistration      *ClientRegistrationPolicy `json:"client_registration,omitempty"`
	OAuthResources          []OAuthResource           `json:"oauth_resources,omitempty"`
	Origins                 []string                  `json:"origins,omitempty"`
	RPID                    string                    `json:"rp_id,omitempty"`
	IdleTimeout             time.Duration             `json:"idle_timeout,omitempty"`
	AbsoluteTimeout         time.Duration             `json:"absolute_timeout,omitempty"`
	Providers               []storedProvider          `json:"providers,omitempty"`
}

// storedProvider is a Provider with its client secret sealed.
type storedProvider struct {
	ID          string       `json:"id"`
	Kind        ProviderKind `json:"kind"`
	Issuer      string       `json:"issuer,omitempty"`
	ClientID    string       `json:"client_id"`
	Secret      []byte       `json:"secret,omitempty"`
	RedirectURL string       `json:"redirect_url"`
	Scopes      []string     `json:"scopes,omitempty"`
	TrustEmail  bool         `json:"trust_email,omitempty"`
	StoreTokens bool         `json:"store_tokens,omitempty"`
}

// purposeClientSecret is the purpose of a sealed client secret of a
// provider.
const purposeClientSecret = "provider_client_secret"

// clientSecretAAD binds the secret of p to the tenant, and to the
// provider it authenticates to, so that a secret moved to the settings
// of another provider is never sent to it.
func clientSecretAAD(tenant string, p storedProvider) []byte {
	return secretAAD(purposeClientSecret, tenant, p.ID, string(p.Kind), p.Issuer, p.ClientID)
}

func (a *Auth) encodeSettings(id string, s TenantSettings) (core.Tenant, error) {
	st := storedSettings{
		SAMLServiceProviders: s.SAMLServiceProviders,
		Policy:               s.Policy, Passwordless: s.Passwordless, RequireChallenge: s.RequireChallenge, RememberDevice: s.RememberDevice,
		AdaptiveMFA: s.AdaptiveMFA,
		Name:        s.Name, Issuer: s.Issuer, LoginURL: s.LoginURL, ConsentURL: s.ConsentURL, DeviceURL: s.DeviceURL, Origins: s.Origins, RPID: s.RPID,
		ClientMetadataDocuments: s.ClientMetadataDocuments, OAuthResources: s.OAuthResources, ClientRegistration: s.ClientRegistration,
		IdleTimeout: s.Session.IdleTimeout, AbsoluteTimeout: s.Session.AbsoluteTimeout,
	}
	for _, p := range s.Providers {
		sp := storedProvider{
			ID: p.ID, Kind: p.Kind, Issuer: p.Issuer, ClientID: p.ClientID,
			RedirectURL: p.RedirectURL, Scopes: p.Scopes, TrustEmail: p.TrustEmail, StoreTokens: p.StoreTokens,
		}
		if p.ClientSecret != "" {
			if a.secrets == nil {
				return core.Tenant{}, fmt.Errorf("authent: provider %q has a client secret, which needs Config.Secrets", p.ID)
			}
			var err error
			if sp.Secret, err = a.secrets.Seal([]byte(p.ClientSecret), clientSecretAAD(id, sp)); err != nil {
				return core.Tenant{}, fmt.Errorf("authent: sealing client secret of provider %q: %w", p.ID, err)
			}
		}
		st.Providers = append(st.Providers, sp)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return core.Tenant{}, fmt.Errorf("authent: encoding tenant settings: %w", err)
	}
	return core.Tenant{ID: id, Domain: s.Domain, Disabled: s.Disabled, Settings: raw}, nil
}

func (a *Auth) decodeSettings(c core.Tenant) (TenantSettings, error) {
	var st storedSettings
	if err := json.Unmarshal(c.Settings, &st); err != nil {
		return TenantSettings{}, err
	}
	s := TenantSettings{
		SAMLServiceProviders: st.SAMLServiceProviders,
		Policy:               st.Policy, Passwordless: st.Passwordless, RequireChallenge: st.RequireChallenge, RememberDevice: st.RememberDevice,
		AdaptiveMFA: st.AdaptiveMFA,
		Name:        st.Name, Domain: c.Domain, Issuer: st.Issuer, LoginURL: st.LoginURL, ConsentURL: st.ConsentURL, DeviceURL: st.DeviceURL, Origins: st.Origins, RPID: st.RPID,
		ClientMetadataDocuments: st.ClientMetadataDocuments, OAuthResources: st.OAuthResources, ClientRegistration: st.ClientRegistration,
		Session:  SessionPolicy{IdleTimeout: st.IdleTimeout, AbsoluteTimeout: st.AbsoluteTimeout},
		Disabled: c.Disabled,
	}
	for _, sp := range st.Providers {
		p := Provider{
			ID: sp.ID, Kind: sp.Kind, Issuer: sp.Issuer, ClientID: sp.ClientID,
			RedirectURL: sp.RedirectURL, Scopes: sp.Scopes, TrustEmail: sp.TrustEmail, StoreTokens: sp.StoreTokens,
		}
		if sp.Secret != nil {
			if a.secrets == nil {
				return TenantSettings{}, fmt.Errorf("provider %q has a sealed client secret, which needs Config.Secrets", sp.ID)
			}
			secret, err := a.secrets.Open(sp.Secret, clientSecretAAD(c.ID, sp))
			if err != nil {
				return TenantSettings{}, fmt.Errorf("opening client secret of provider %q: %w", sp.ID, err)
			}
			p.ClientSecret = string(secret)
		}
		s.Providers = append(s.Providers, p)
	}
	return normalizeSettings(s)
}
