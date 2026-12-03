package authent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tohshi/authent/internal/core"
)

const (
	// CodeInvalidRedirectURI and CodeInvalidClientMetadata are the
	// errors of Dynamic Client Registration (RFC 7591 section 3.2.2).
	CodeInvalidRedirectURI    Code = "invalid_redirect_uri"
	CodeInvalidClientMetadata Code = "invalid_client_metadata"
)

// maxInitialTokenLifetime is the longest an initial access token lasts.
const maxInitialTokenLifetime = 30 * 24 * time.Hour

// ClientRegistrationPolicy enables Dynamic Client Registration (RFC 7591)
// for a tenant, and limits what clients can register.
type ClientRegistrationPolicy struct {
	// Open lets anyone register a client. Otherwise a registration needs
	// an initial access token from OAuthClients.CreateInitialAccessToken.
	// An open policy cannot allow the client credentials or token
	// exchange grants, with which anyone could get tokens to the
	// tenant's resources without a user.
	Open bool `json:"open,omitempty"`
	// GrantTypes are the grants that registered clients may use. The
	// default is the authorization code and refresh token grants.
	GrantTypes []string `json:"grant_types,omitempty"`
	// Scopes are the scopes that registered clients may use, and those
	// they get when they ask for none. The default is "openid".
	Scopes []string `json:"scopes,omitempty"`
}

func normalizeRegistration(p *ClientRegistrationPolicy) (*ClientRegistrationPolicy, error) {
	if p == nil {
		return nil, nil
	}
	out := *p
	if len(out.GrantTypes) == 0 {
		out.GrantTypes = []string{GrantAuthorizationCode, GrantRefreshToken}
	}
	out.GrantTypes = slices.Clone(out.GrantTypes)
	if len(out.GrantTypes) > 8 {
		return nil, errors.New("invalid client registration grant types")
	}
	for _, g := range out.GrantTypes {
		switch g {
		case GrantAuthorizationCode, GrantRefreshToken, GrantDeviceCode:
		case GrantClientCredentials, GrantTokenExchange:
			if out.Open {
				return nil, errors.New("open client registration cannot allow grants without a user")
			}
		default:
			return nil, errors.New("invalid client registration grant type")
		}
	}
	out.Scopes = oauthScopes(out.Scopes)
	if len(out.Scopes) > 64 {
		return nil, errors.New("too many client registration scopes")
	}
	for _, s := range out.Scopes {
		if !validOAuthScope(s) {
			return nil, errors.New("invalid client registration scope")
		}
	}
	return &out, nil
}

// ClientMetadata is the metadata of a client in a registration request
// (RFC 7591 section 2). Other members are ignored.
type ClientMetadata struct {
	RedirectURIs           []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	// GrantTypes defaults to the authorization code grant, and
	// ResponseTypes to "code" with it.
	GrantTypes    []string `json:"grant_types,omitempty"`
	ResponseTypes []string `json:"response_types,omitempty"`
	// TokenEndpointAuthMethod is "client_secret_basic", the default,
	// "client_secret_post", "private_key_jwt" with JWKS, or "none" for
	// a public client.
	TokenEndpointAuthMethod  string          `json:"token_endpoint_auth_method,omitempty"`
	ClientName               string          `json:"client_name,omitempty"`
	Scope                    string          `json:"scope,omitempty"`
	JWKS                     json.RawMessage `json:"jwks,omitempty"`
	IDTokenSignedResponseAlg string          `json:"id_token_signed_response_alg,omitempty"`
	BackchannelLogoutURI     string          `json:"backchannel_logout_uri,omitempty"`
}

// ClientRegistration is the response to a registration (RFC 7591
// section 3.2.1): the metadata as registered, with the client's
// credentials.
type ClientRegistration struct {
	ClientID         string `json:"client_id"`
	ClientSecret     string `json:"client_secret,omitempty"`
	ClientIDIssuedAt int64  `json:"client_id_issued_at"`
	// ClientSecretExpiresAt is 0: secrets do not expire.
	ClientSecretExpiresAt *int64 `json:"client_secret_expires_at,omitempty"`
	ClientMetadata
}

// RegisterClient registers a client from its metadata (RFC 7591), with
// an ID and, for a confidential client without JWKS, a secret that
// authent generates. A tenant without TenantSettings.ClientRegistration
// fails with CodeMethodDisabled. Unless the policy is open, it needs an
// initial access token, which it uses up; a missing, unknown or expired
// one fails with CodeInvalidToken. Metadata that the policy does not
// allow fails with CodeInvalidClientMetadata or CodeInvalidRedirectURI.
//
// The client name is the client's own claim; show the client ID with it.
// Manage registered clients with Tenant.Clients.
func (t *Tenant) RegisterClient(ctx context.Context, initialAccessToken string, in ClientMetadata) (out *ClientRegistration, err error) {
	ctx = adminOperation(ctx, "registration")
	o := t.observe(OpRegisterClient)
	defer func() { _ = o.done(ctx, "", err) }()

	if err := t.openID(); err != nil {
		return nil, err
	}
	p := t.settings.ClientRegistration
	if p == nil {
		return nil, reject(ErrNotFound, CodeMethodDisabled)
	}
	if !p.Open && initialAccessToken == "" {
		return nil, reject(ErrUnauthenticated, CodeInvalidToken)
	}
	if !t.policy.refreshEnabled && slices.Contains(in.GrantTypes, GrantRefreshToken) {
		return nil, oauthError(CodeInvalidClientMetadata)
	}
	c, meta, err := registrationClient(p, in)
	if err != nil {
		return nil, err
	}
	if c.ID, err = randomToken(); err != nil {
		return nil, err
	}
	if !c.Public && len(c.JWKS) == 0 {
		if c.Secret, err = randomToken(); err != nil {
			return nil, err
		}
	}
	if !validClient(c) {
		return nil, oauthError(CodeInvalidClientMetadata)
	}
	if initialAccessToken != "" {
		if err := t.useInitialAccessToken(ctx, initialAccessToken); err != nil {
			return nil, err
		}
	}
	revision, err := randomToken()
	if err != nil {
		return nil, err
	}
	reg := registeredClient{OAuthClient: c, Revision: revision, DisplayName: meta.ClientName}
	if c.Secret != "" {
		sum := sha256.Sum256([]byte(c.Secret))
		reg.SecretHash = sum[:]
	}
	if err := writeOAuthRegistration(ctx, t, core.OAuthRecord{Kind: "client", Key: pendingHash(c.ID)}, reg); err != nil {
		return nil, keyChange(err)
	}
	out = &ClientRegistration{ClientID: c.ID, ClientSecret: c.Secret, ClientIDIssuedAt: t.a.now().Unix(), ClientMetadata: meta}
	if c.Secret != "" {
		var never int64
		out.ClientSecretExpiresAt = &never
	}
	return out, nil
}

// registrationClient checks the metadata against the policy, and
// returns the client to register, without ID and secret, and the
// metadata as registered.
func registrationClient(p *ClientRegistrationPolicy, in ClientMetadata) (OAuthClient, ClientMetadata, error) {
	invalid := oauthError(CodeInvalidClientMetadata)
	meta := in
	meta.GrantTypes = slices.Clone(in.GrantTypes)
	if len(meta.GrantTypes) == 0 {
		meta.GrantTypes = []string{GrantAuthorizationCode}
	}
	for _, g := range meta.GrantTypes {
		if !slices.Contains(p.GrantTypes, g) {
			return OAuthClient{}, meta, invalid
		}
	}
	code := slices.Contains(meta.GrantTypes, GrantAuthorizationCode)
	switch {
	case len(in.ResponseTypes) == 0 && code:
		meta.ResponseTypes = []string{"code"}
	case len(in.ResponseTypes) == 0:
	case !code || len(in.ResponseTypes) != 1 || in.ResponseTypes[0] != "code":
		return OAuthClient{}, meta, invalid
	}
	if len(in.RedirectURIs) > 32 || len(in.PostLogoutRedirectURIs) > 32 {
		return OAuthClient{}, meta, oauthError(CodeInvalidRedirectURI)
	}
	if in.BackchannelLogoutURI != "" && !validLogoutURI(in.BackchannelLogoutURI) {
		return OAuthClient{}, meta, invalid
	}
	for _, u := range slices.Concat(in.RedirectURIs, in.PostLogoutRedirectURIs) {
		if !validOAuthRedirect(u) {
			return OAuthClient{}, meta, oauthError(CodeInvalidRedirectURI)
		}
	}
	if code && len(in.RedirectURIs) == 0 {
		return OAuthClient{}, meta, oauthError(CodeInvalidRedirectURI)
	}
	if !validOAuthClientName(in.ClientName) {
		return OAuthClient{}, meta, invalid
	}
	c := OAuthClient{
		GrantTypes: meta.GrantTypes, RedirectURIs: slices.Clone(in.RedirectURIs),
		PostLogoutRedirectURIs: slices.Clone(in.PostLogoutRedirectURIs), IDTokenSigningAlg: in.IDTokenSignedResponseAlg,
		BackchannelLogoutURI: in.BackchannelLogoutURI,
	}
	if meta.TokenEndpointAuthMethod == "" {
		meta.TokenEndpointAuthMethod = "client_secret_basic"
	}
	switch meta.TokenEndpointAuthMethod {
	case "none":
		c.Public = true
	case "client_secret_basic", "client_secret_post":
	case "private_key_jwt":
		if len(in.JWKS) == 0 {
			return OAuthClient{}, meta, invalid
		}
		c.JWKS = slices.Clone(in.JWKS)
	default:
		return OAuthClient{}, meta, invalid
	}
	if len(in.JWKS) != 0 && c.JWKS == nil {
		return OAuthClient{}, meta, invalid
	}
	if len(in.Scope) > 2048 {
		return OAuthClient{}, meta, invalid
	}
	if in.Scope == "" {
		c.Scopes = slices.Clone(p.Scopes)
	} else {
		c.Scopes = oauthScopes(strings.Split(in.Scope, " "))
	}
	for _, s := range c.Scopes {
		if !slices.Contains(p.Scopes, s) {
			return OAuthClient{}, meta, invalid
		}
	}
	meta.Scope = strings.Join(c.Scopes, " ")
	return c, meta, nil
}

func validOAuthClientName(name string) bool {
	return len(name) <= 200 && utf8.ValidString(name) && !strings.ContainsFunc(name, isControl)
}

// CreateInitialAccessToken returns a token that lets one client register
// itself with RegisterClient until expiresAt, at most 30 days from now.
// authent keeps only its hash.
func (m *OAuthClients) CreateInitialAccessToken(ctx context.Context, expiresAt time.Time) (string, error) {
	ctx = adminOperation(ctx, "admin")
	now := m.t.a.now()
	if !expiresAt.After(now) || expiresAt.Sub(now) > maxInitialTokenLifetime {
		return "", reject(ErrInvalidInput, CodeInvalidRequest)
	}
	raw, err := randomToken()
	if err != nil {
		return "", err
	}
	row := core.OAuthRecord{Kind: "initial_token", Key: pendingHash(raw), ExpiresAt: expiresAt}
	record := initialRegistrationToken{ID: core.NewUUIDv7()}
	if err := oauthWrite(adminWrite(ctx, AdminIssueRegistrationToken, record.ID), m.t, row, record); err != nil {
		return "", err
	}
	return raw, nil
}

func (t *Tenant) useInitialAccessToken(ctx context.Context, raw string) error {
	invalid := reject(ErrUnauthenticated, CodeInvalidToken)
	if len(raw) != 43 {
		return invalid
	}
	row, err := t.a.core.OAuth(ctx, t.id, "initial_token", pendingHash(raw))
	if errors.Is(err, core.ErrNotFound) {
		return invalid
	}
	if err != nil {
		return err
	}
	if !row.ExpiresAt.After(t.a.now()) {
		return invalid
	}
	var record initialRegistrationToken
	if json.Unmarshal(row.Data, &record) == nil && record.ID != "" {
		ctx = adminWrite(ctx, AdminConsumeRegistrationToken, record.ID)
	}
	row.Data = nil
	err = t.a.core.WriteOAuth(ctx, t.id, row)
	if errors.Is(err, core.ErrOAuthChanged) {
		// Another registration used it.
		return invalid
	}
	return err
}

type initialRegistrationToken struct{ ID string }
