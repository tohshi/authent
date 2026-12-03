package authent

import (
	"context"
	"net/url"
	"slices"

	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/internal/oauthuri"
)

// OpenIDConfiguration returns OpenID Connect Discovery metadata.
func (t *Tenant) OpenIDConfiguration() (map[string]any, error) {
	m, err := t.AuthorizationServerMetadata()
	if err != nil {
		return nil, err
	}
	m["request_uri_parameter_supported"] = false
	m["userinfo_endpoint"] = t.oauthEndpoint("/userinfo")
	m["end_session_endpoint"] = t.oauthEndpoint("/end-session")
	m["subject_types_supported"] = []string{"public"}
	m["id_token_signing_alg_values_supported"] = []string{"RS256", "ES256"}
	m["claims_supported"] = []string{"sub", "iss", "aud", "iat", "exp", "nonce", "sid", "auth_time", "amr", "acr", "at_hash", "email", "email_verified"}
	m["acr_values_supported"] = []string{"urn:authent:acr:single", "urn:authent:acr:mfa"}
	m["backchannel_logout_supported"] = true
	m["backchannel_logout_session_supported"] = true
	return m, nil
}

// AuthorizationServerMetadata returns OAuth authorization server metadata
// as defined by RFC 8414.
func (t *Tenant) AuthorizationServerMetadata() (map[string]any, error) {
	if err := t.openID(); err != nil {
		return nil, err
	}
	scopes := []string{"openid", "email"}
	for _, r := range t.settings.OAuthResources {
		scopes = append(scopes, r.Scopes...)
	}
	grants := []string{GrantAuthorizationCode}
	if t.policy.refreshEnabled {
		grants = append(grants, GrantRefreshToken)
	}
	grants = append(grants, GrantClientCredentials, GrantTokenExchange)
	confidentialAuth := []string{"client_secret_basic", "client_secret_post", "private_key_jwt"}
	authWithPublic := append(slices.Clone(confidentialAuth), "none")
	assertionAlgs := []string{"RS256", "ES256", "PS256", "EdDSA"}
	m := map[string]any{
		"issuer":                                t.settings.Issuer,
		"authorization_endpoint":                t.oauthEndpoint("/authorize"),
		"token_endpoint":                        t.oauthEndpoint("/token"),
		"jwks_uri":                              t.oauthEndpoint("/jwks"),
		"revocation_endpoint":                   t.oauthEndpoint("/revoke"),
		"introspection_endpoint":                t.oauthEndpoint("/introspect"),
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 grants,
		"token_endpoint_auth_methods_supported": authWithPublic,
		"token_endpoint_auth_signing_alg_values_supported":         assertionAlgs,
		"revocation_endpoint_auth_methods_supported":               slices.Clone(authWithPublic),
		"revocation_endpoint_auth_signing_alg_values_supported":    slices.Clone(assertionAlgs),
		"introspection_endpoint_auth_methods_supported":            confidentialAuth,
		"introspection_endpoint_auth_signing_alg_values_supported": slices.Clone(assertionAlgs),
		"code_challenge_methods_supported":                         []string{"S256"},
		"dpop_signing_alg_values_supported":                        []string{"ES256", "RS256", "PS256", "EdDSA"},
		"authorization_response_iss_parameter_supported":           true,
		"client_id_metadata_document_supported":                    t.settings.ClientMetadataDocuments,
		"scopes_supported":                                         oauthScopes(scopes),
	}
	if t.settings.ClientRegistration != nil {
		m["registration_endpoint"] = t.oauthEndpoint("/register")
	}
	if t.settings.DeviceURL != "" {
		m["grant_types_supported"] = append(grants, GrantDeviceCode)
		m["device_authorization_endpoint"] = t.oauthEndpoint("/device_authorization")
	}
	return m, nil
}

// AuthorizationServerMetadataURL returns the externally visible RFC 8414
// metadata URL. With a path issuer it is outside the normal issuer mount.
func (t *Tenant) AuthorizationServerMetadataURL() string {
	if t.settings.Issuer == "" {
		return ""
	}
	u, _ := url.Parse(t.settings.Issuer)
	return oauthuri.WellKnown(u, "oauth-authorization-server")
}

// OAuthLogout is the input to RP-initiated logout.
type OAuthLogout struct {
	IDTokenHint, ClientID, PostLogoutRedirectURI, State string
}

// EndSession signs out the browser session. A redirect requires a signed
// ID token and an exact match with a registered post-logout URI.
func (t *Tenant) EndSession(ctx context.Context, token string, in OAuthLogout) (out *OAuthRedirect, err error) {
	o := t.observe(OpEndSession)
	var subject string
	defer func() { _ = o.done(ctx, subject, err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	bad := oauthError(CodeInvalidRequest)
	if in.State != "" && !visibleOAuth(in.State, 1024) {
		return nil, bad
	}
	var hint *jwt.Claims
	var redirect *OAuthRedirect
	if in.IDTokenHint != "" {
		var err error
		hint, err = t.verifyOAuthJWT(ctx, in.IDTokenHint, "JWT", jwt.WithLeeway(t.logoutHintLeeway()))
		if CodeOf(err) == CodeInvalidGrant {
			return nil, bad
		}
		if err != nil {
			return nil, err
		}
		if len(hint.Audience) != 1 || hint.IssuedAt.IsZero() || hint.IssuedAt.After(t.a.now()) ||
			(!hint.NotBefore.IsZero() && hint.NotBefore.After(t.a.now())) ||
			in.ClientID != "" && in.ClientID != hint.Audience[0] {
			return nil, bad
		}
	}
	if in.PostLogoutRedirectURI != "" {
		if hint == nil {
			return nil, bad
		}
		c, err := t.oauthClient(ctx, hint.Audience[0])
		if CodeOf(err) == CodeInvalidClient {
			return nil, bad
		}
		if err != nil {
			return nil, err
		}
		index := slices.Index(c.PostLogoutRedirectURIs, in.PostLogoutRedirectURI)
		if index < 0 {
			return nil, bad
		}
		u, _ := url.Parse(c.PostLogoutRedirectURIs[index])
		q := u.Query()
		q.Del("state")
		if in.State != "" {
			q.Set("state", in.State)
		}
		u.RawQuery = q.Encode()
		redirect = &OAuthRedirect{URL: u.String()}
	}
	s, err := t.authorizationSession(ctx, token)
	if err != nil {
		return nil, err
	}
	if s != nil {
		// The hint's sid survives a step-up, but a later sign-in of the
		// same user starts a session with another ID. That user may end
		// it too, so only the subject must match.
		if hint != nil && hint.Subject != s.Subject {
			return nil, bad
		}
		subject = s.Subject
		if err := t.SignOut(ctx, token); err != nil {
			return nil, err
		}
	}
	return redirect, nil
}
