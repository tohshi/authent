package authent

import (
	"context"
	"net/url"
	"slices"
	"time"

	"github.com/tohshi/authent/internal/jwt"
)

// OpenIDConfiguration returns OpenID Connect Discovery metadata.
func (t *Tenant) OpenIDConfiguration() (map[string]any, error) {
	if err := t.openID(); err != nil {
		return nil, err
	}
	return map[string]any{
		"issuer":                                           t.settings.Issuer,
		"authorization_endpoint":                           t.oauthEndpoint("/authorize"),
		"token_endpoint":                                   t.oauthEndpoint("/token"),
		"userinfo_endpoint":                                t.oauthEndpoint("/userinfo"),
		"jwks_uri":                                         t.oauthEndpoint("/jwks"),
		"revocation_endpoint":                              t.oauthEndpoint("/revoke"),
		"introspection_endpoint":                           t.oauthEndpoint("/introspect"),
		"end_session_endpoint":                             t.oauthEndpoint("/end-session"),
		"response_types_supported":                         []string{"code"},
		"response_modes_supported":                         []string{"query"},
		"grant_types_supported":                            []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":            []string{"client_secret_basic", "private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "ES256", "PS256", "EdDSA"},
		"code_challenge_methods_supported":                 []string{"S256"},
		"subject_types_supported":                          []string{"public"},
		"id_token_signing_alg_values_supported":            []string{"RS256", "ES256"},
		"claims_supported":                                 []string{"sub", "iss", "aud", "iat", "exp", "nonce", "sid", "auth_time", "amr", "acr", "at_hash", "email", "email_verified"},
		"acr_values_supported":                             []string{"urn:authent:acr:single", "urn:authent:acr:mfa"},
		"authorization_response_iss_parameter_supported":   true,
	}, nil
}

// OAuthLogout is the input to RP-initiated logout.
type OAuthLogout struct {
	IDTokenHint, ClientID, PostLogoutRedirectURI, State string
}

// EndSession signs out the browser session. A redirect requires a signed
// ID token and an exact match with a registered post-logout URI.
func (t *Tenant) EndSession(ctx context.Context, token string, in OAuthLogout) (*OAuthRedirect, error) {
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
		hint, err = t.verifyOAuthJWT(ctx, in.IDTokenHint, "JWT", jwt.WithLeeway(t.absolute+time.Minute))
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
		redirect = &OAuthRedirect{u.String()}
	}
	s, err := t.authorizationSession(ctx, token)
	if err != nil {
		return nil, err
	}
	if s != nil {
		if hint != nil && (hint.Subject != s.Subject || hint.Extra["sid"] != s.ID) {
			return nil, bad
		}
		if err := t.SignOut(ctx, token); err != nil {
			return nil, err
		}
	}
	return redirect, nil
}
