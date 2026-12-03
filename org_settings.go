package authent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// OrganizationSettings are the enterprise sign-in settings and policy of
// an organization. The zero value has no provider, no just-in-time
// provisioning and no policy.
type OrganizationSettings struct {
	// Provider is the organization's own OpenID Provider, through which
	// its users sign in with Tenant.StartSSO. Its Kind must be
	// ProviderOIDC and its RedirectURL the URL of the SSO callback, such
	// as /sso/callback of authhttp. Its ID and TrustEmail are ignored: an
	// address that it asserts counts as verified only if its domain is a
	// verified domain of the organization. The client secret is stored
	// encrypted with Config.Secrets.
	Provider *Provider
	// SAML is the organization's own SAML identity provider, instead of
	// Provider, through which its users sign in with Tenant.StartSSO. As
	// for Provider, an address that it asserts counts as verified only if
	// its domain is a verified domain of the organization.
	SAML *SAMLProvider
	// JoinRole, if set, is the role given to users who are not members
	// yet when they sign in through Provider or SAML, or sign in any way
	// with a verified address in a verified domain of the organization
	// (just-in-time provisioning). It is one of OrganizationPolicy.Roles.
	JoinRole string
	// RequireProvider makes Tenant.Check deny members access through the
	// organization unless their session signed in through Provider or
	// SAML.
	RequireProvider bool
	// RequireMFA makes Tenant.Check deny members access through the
	// organization unless their session passed two factors.
	RequireMFA bool
}

// ssoProviderID is the ID of every organization's provider.
const ssoProviderID = "sso"

// purposeOrgClientSecret is the purpose of a sealed client secret of an
// organization's provider.
const purposeOrgClientSecret = "organization_client_secret"

type storedOrgPolicy struct {
	JoinRole        string `json:"join_role,omitempty"`
	RequireProvider bool   `json:"require_provider,omitempty"`
	RequireMFA      bool   `json:"require_mfa,omitempty"`
}

func readOrgPolicy(org string, raw []byte) (storedOrgPolicy, error) {
	var p storedOrgPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("authent: settings of organization %q: %w", org, err)
	}
	return p, nil
}

type storedOrgSettings struct {
	Provider        *storedProvider `json:"provider,omitempty"`
	SAML            *storedSAML     `json:"saml,omitempty"`
	JoinRole        string          `json:"join_role,omitempty"`
	RequireProvider bool            `json:"require_provider,omitempty"`
	RequireMFA      bool            `json:"require_mfa,omitempty"`
}

type storedSAML struct {
	EntityID string `json:"entity_id"`
	SSOURL   string `json:"sso_url"`
	// Certificates are DER encoded.
	Certificates   [][]byte `json:"certificates"`
	SPEntityID     string   `json:"sp_entity_id"`
	ACSURL         string   `json:"acs_url"`
	EmailAttribute string   `json:"email_attribute,omitempty"`
}

// orgClientSecretAAD binds the secret to the tenant, the organization
// and the provider it authenticates to.
func orgClientSecretAAD(tenant, org string, p storedProvider) []byte {
	return secretAAD(purposeOrgClientSecret, tenant, org, string(p.Kind), p.Issuer, p.ClientID)
}

// normalize checks s against the policy and returns a copy.
func (s OrganizationSettings) normalize(p *OrganizationPolicy) (OrganizationSettings, error) {
	invalid := func(err error) error {
		return &Error{Code: CodeInvalidOrganizationSettings, Kind: ErrInvalidInput, Err: err}
	}
	if s.Provider != nil {
		prov := *s.Provider
		prov.ID, prov.TrustEmail = ssoProviderID, false
		prov.Scopes = slices.Clone(prov.Scopes)
		if prov.Kind != ProviderOIDC {
			return s, invalid(fmt.Errorf("provider kind %q is not %q", prov.Kind, ProviderOIDC))
		}
		if err := checkProvider(prov); err != nil {
			return s, invalid(err)
		}
		s.Provider = &prov
	}
	if s.SAML != nil {
		if s.Provider != nil {
			return s, invalid(fmt.Errorf("both Provider and SAML are set"))
		}
		sp := *s.SAML
		sp.Certificates = slices.Clone(sp.Certificates)
		if err := checkSAMLProvider(sp); err != nil {
			return s, invalid(err)
		}
		s.SAML = &sp
	}
	if s.JoinRole != "" && p.roleRank(s.JoinRole) < 0 {
		return s, reject(ErrInvalidInput, CodeInvalidRole)
	}
	if s.RequireProvider && s.Provider == nil && s.SAML == nil {
		return s, invalid(fmt.Errorf("RequireProvider without a Provider or SAML"))
	}
	return s, nil
}

func (a *Auth) encodeOrgSettings(tenant, org string, s OrganizationSettings) ([]byte, error) {
	st := storedOrgSettings{JoinRole: s.JoinRole, RequireProvider: s.RequireProvider, RequireMFA: s.RequireMFA}
	if p := s.Provider; p != nil {
		sp := storedProvider{
			ID: p.ID, Kind: p.Kind, Issuer: p.Issuer, ClientID: p.ClientID,
			RedirectURL: p.RedirectURL, Scopes: p.Scopes,
		}
		if p.ClientSecret != "" {
			if a.secrets == nil {
				return nil, &Error{Code: CodeInvalidOrganizationSettings, Kind: ErrInvalidInput,
					Err: fmt.Errorf("a provider client secret needs Config.Secrets")}
			}
			var err error
			if sp.Secret, err = a.secrets.Seal([]byte(p.ClientSecret), orgClientSecretAAD(tenant, org, sp)); err != nil {
				return nil, fmt.Errorf("authent: sealing client secret: %w", err)
			}
		}
		st.Provider = &sp
	}
	if p := s.SAML; p != nil {
		st.SAML = &storedSAML{
			EntityID: p.EntityID, SSOURL: p.SSOURL, SPEntityID: p.SPEntityID, ACSURL: p.ACSURL,
			EmailAttribute: p.EmailAttribute,
		}
		for _, c := range p.Certificates {
			st.SAML.Certificates = append(st.SAML.Certificates, c.Raw)
		}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("authent: encoding organization settings: %w", err)
	}
	return raw, nil
}

func (a *Auth) decodeOrgSettings(tenant, org string, raw []byte) (OrganizationSettings, error) {
	var st storedOrgSettings
	if err := json.Unmarshal(raw, &st); err != nil {
		return OrganizationSettings{}, fmt.Errorf("authent: settings of organization %q: %w", org, err)
	}
	s := OrganizationSettings{JoinRole: st.JoinRole, RequireProvider: st.RequireProvider, RequireMFA: st.RequireMFA}
	if sp := st.Provider; sp != nil {
		p := Provider{
			ID: sp.ID, Kind: sp.Kind, Issuer: sp.Issuer, ClientID: sp.ClientID,
			RedirectURL: sp.RedirectURL, Scopes: sp.Scopes,
		}
		if sp.Secret != nil {
			if a.secrets == nil {
				return OrganizationSettings{}, fmt.Errorf("authent: organization %q has a sealed client secret, which needs Config.Secrets", org)
			}
			secret, err := a.secrets.Open(sp.Secret, orgClientSecretAAD(tenant, org, *sp))
			if err != nil {
				return OrganizationSettings{}, fmt.Errorf("authent: opening client secret of organization %q: %w", org, err)
			}
			p.ClientSecret = string(secret)
		}
		s.Provider = &p
	}
	if sp := st.SAML; sp != nil {
		p := SAMLProvider{
			EntityID: sp.EntityID, SSOURL: sp.SSOURL, SPEntityID: sp.SPEntityID, ACSURL: sp.ACSURL,
			EmailAttribute: sp.EmailAttribute,
		}
		for _, der := range sp.Certificates {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return OrganizationSettings{}, fmt.Errorf("authent: SAML certificate of organization %q: %w", org, err)
			}
			p.Certificates = append(p.Certificates, c)
		}
		s.SAML = &p
	}
	return s, nil
}

// Settings returns the enterprise sign-in settings and policy of
// organization id, including the client secret of its provider.
func (o *Organizations) Settings(ctx context.Context, id string) (*OrganizationSettings, error) {
	c, err := o.load(ctx, id)
	if err != nil {
		return nil, err
	}
	s, err := o.t.a.decodeOrgSettings(o.t.id, c.ID, c.Settings)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// UpdateSettings replaces the enterprise sign-in settings and policy of
// organization id. Invalid settings fail with
// CodeInvalidOrganizationSettings, and a JoinRole that is not a role
// with CodeInvalidRole. Sessions keep the factors they have, so a new
// RequireProvider or RequireMFA applies to them at once.
func (o *Organizations) UpdateSettings(ctx context.Context, id string, s OrganizationSettings) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpUpdateOrganization)
	err := o.updateSettings(ctx, id, s)
	return obs.done(ctx, "", err)
}

func (o *Organizations) updateSettings(ctx context.Context, id string, s OrganizationSettings) error {
	p, err := o.enabled()
	if err != nil {
		return err
	}
	if s, err = s.normalize(p); err != nil {
		return err
	}
	c, err := o.load(ctx, id)
	if err != nil {
		return err
	}
	if s.SAML != nil && !strings.HasSuffix(s.SAML.SPEntityID, c.ID) {
		return &Error{Code: CodeInvalidOrganizationSettings, Kind: ErrInvalidInput,
			Err: fmt.Errorf("the service provider entity ID %q does not end with the organization ID", s.SAML.SPEntityID)}
	}
	if c.Settings, err = o.t.a.encodeOrgSettings(o.t.id, c.ID, s); err != nil {
		return err
	}
	return o.update(adminWrite(ctx, AdminUpdateOrganizationSettings, c.ID), c)
}
