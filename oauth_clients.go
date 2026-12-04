package authent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
	"github.com/tohshi/authent/store"
)

// OAuthClient describes a registered OAuth client of the tenant.
// Confidential clients use a secret or public JWKS. Scopes defaults to ["openid"].
type OAuthClient struct {
	// Public enables PKCE without client authentication.
	Public bool
	ID     string
	// GrantTypes are the grants the client may use: GrantAuthorizationCode,
	// GrantRefreshToken, GrantClientCredentials, GrantTokenExchange and
	// GrantDeviceCode. The default is the authorization code and refresh
	// token grants. Only confidential clients may use client credentials
	// or token exchange, and RedirectURIs are required with the
	// authorization code grant only.
	GrantTypes             []string `json:",omitempty"`
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	Secret                 string          `json:"-"`
	JWKS                   json.RawMessage `json:",omitempty"`
	// IDTokenSigningAlg is the algorithm of the client's ID tokens, its
	// id_token_signed_response_alg: "RS256", the default of OpenID
	// Connect, or "ES256". The tenant needs an active key of that
	// algorithm; without one, the token endpoint fails.
	IDTokenSigningAlg string `json:",omitempty"`
	// DPoPBoundAccessTokens makes the token endpoint require a DPoP
	// proof from the client, so that all its tokens are bound to a key
	// (RFC 9449 section 5.2).
	DPoPBoundAccessTokens bool `json:",omitempty"`
	// BackchannelLogoutURI receives a logout token when a session that
	// signed in to the client ends (OpenID Connect Back-Channel Logout).
	// It is https, or http on a loopback host, without a fragment.
	BackchannelLogoutURI string `json:",omitempty"`
	// Lifetimes overrides the tenant defaults within its client bounds.
	Lifetimes OAuthLifetimes `json:",omitzero"`
}

// idTokenAlg returns the algorithm of the client's ID tokens.
func (c OAuthClient) idTokenAlg() string {
	if c.IDTokenSigningAlg == "" {
		return "RS256"
	}
	return c.IDTokenSigningAlg
}

func validIDTokenAlg(alg string) bool { return alg == "" || alg == "RS256" || alg == "ES256" }

// The grant types of OAuthClient.GrantTypes.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	GrantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
)

// grantTypes returns the grants the client may use.
func (c OAuthClient) grantTypes() []string {
	if len(c.GrantTypes) == 0 {
		return []string{GrantAuthorizationCode, GrantRefreshToken}
	}
	return c.GrantTypes
}

// allows reports whether the client may use grant. A metadata client
// declares only whether it uses refresh tokens.
func (c registeredClient) allows(grant string) bool {
	if c.Metadata {
		return grant == GrantAuthorizationCode || grant == GrantRefreshToken && c.AllowRefresh
	}
	return slices.Contains(c.grantTypes(), grant)
}

// confidential reports whether the client authenticates.
func (c registeredClient) confidential() bool {
	return len(c.SecretHash) != 0 || len(c.JWKS) != 0
}

func validGrantTypes(c OAuthClient) bool {
	grants := c.grantTypes()
	if len(grants) > 8 {
		return false
	}
	for i, g := range grants {
		if slices.Contains(grants[:i], g) {
			return false
		}
		switch g {
		case GrantAuthorizationCode:
			if len(c.RedirectURIs) == 0 {
				return false
			}
		case GrantRefreshToken:
			if !slices.Contains(grants, GrantAuthorizationCode) && !slices.Contains(grants, GrantDeviceCode) {
				return false
			}
		case GrantDeviceCode:
		case GrantClientCredentials, GrantTokenExchange:
			if c.Public {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type registeredClient struct {
	OAuthClient
	SecretHash   []byte `json:",omitempty"`
	Revision     string
	Metadata     bool
	AllowRefresh bool
	DisplayName  string
}

type OAuthClients struct{ t *Tenant }

// Clients returns the tenant's OAuth client manager.
func (t *Tenant) Clients() *OAuthClients { return &OAuthClients{t} }

// Set registers or replaces an OAuth client. Replacing a
// registration invalidates grants and consents from that registration.
func (m *OAuthClients) Set(ctx context.Context, c OAuthClient) error {
	ctx = adminOperation(ctx, "admin")
	if !validClient(c) || !validOAuthLifetimes(c.Lifetimes, m.t.policy.OAuthClientMaxLifetimes) {
		return reject(ErrInvalidInput, CodeInvalidRequest)
	}
	r, err := m.t.a.core.OAuth(ctx, m.t.id, "client", pendingHash(c.ID))
	if errors.Is(err, core.ErrNotFound) {
		r = core.OAuthRecord{Kind: "client", Key: pendingHash(c.ID)}
	} else if err != nil {
		return err
	}
	revision, err := randomToken()
	if err != nil {
		return err
	}
	c.Scopes = oauthScopes(c.Scopes)
	c.GrantTypes = slices.Clone(c.GrantTypes)
	reg := registeredClient{OAuthClient: c, Revision: revision}
	if c.Secret != "" {
		sum := sha256.Sum256([]byte(c.Secret))
		reg.SecretHash = sum[:]
	}
	return keyChange(writeOAuthRegistration(ctx, m.t, r, reg))
}

func validClient(c OAuthClient) bool {
	return validClientSecret(c.Secret) && validClientWithSecret(c, c.Secret != "")
}

func validClientSecret(secret string) bool {
	return secret == "" || len(secret) >= 32 && visibleOAuth(secret, 1024)
}

func validClientWithSecret(c OAuthClient, hasSecret bool) bool {
	if !visibleOAuth(c.ID, 128) || strings.Contains(c.ID, "://") || !validIDTokenAlg(c.IDTokenSigningAlg) || !validGrantTypes(c) || len(c.RedirectURIs) > 32 || len(c.PostLogoutRedirectURIs) > 32 || len(c.Scopes) > 64 {
		return false
	}
	if c.Public && (hasSecret || len(c.JWKS) != 0) || !c.Public && hasSecret == (len(c.JWKS) != 0) {
		return false
	}
	if len(c.JWKS) != 0 {
		keys, err := jwt.ParseJWKSet(c.JWKS)
		if err != nil || len(c.JWKS) > 64<<10 || len(keys.Keys) == 0 || len(keys.Keys) > 16 {
			return false
		}
	}
	if c.BackchannelLogoutURI != "" && !validLogoutURI(c.BackchannelLogoutURI) {
		return false
	}
	for _, set := range [][]string{c.RedirectURIs, c.PostLogoutRedirectURIs} {
		for _, raw := range set {
			if !validOAuthRedirect(raw) {
				return false
			}
		}
	}
	for _, scope := range c.Scopes {
		if !validOAuthScope(scope) {
			return false
		}
	}
	return true
}

// Delete removes a registered OAuth client.
func (m *OAuthClients) Delete(ctx context.Context, id string) error {
	ctx = adminOperation(ctx, "admin")
	r, err := m.t.a.core.OAuth(ctx, m.t.id, "client", pendingHash(id))
	if errors.Is(err, core.ErrNotFound) {
		return reject(ErrNotFound, CodeInvalidClient)
	}
	if err != nil {
		return err
	}
	r.Data = nil
	return keyChange(m.t.a.core.WriteOAuth(adminWrite(ctx, AdminDeleteOAuthClient, id), m.t.id, r))
}

func (t *Tenant) oauthClient(ctx context.Context, id string) (registeredClient, error) {
	var c registeredClient
	if t.settings.ClientMetadataDocuments && validMetadataURL(id) {
		return t.a.metadataClients.client(ctx, t.id, id)
	}
	if !visibleOAuth(id, 128) || strings.Contains(id, "://") {
		return c, oauthError(CodeInvalidClient)
	}
	r, err := t.a.core.OAuth(ctx, t.id, "client", pendingHash(id))
	if errors.Is(err, core.ErrNotFound) {
		return c, oauthError(CodeInvalidClient)
	}
	if err == nil {
		err = json.Unmarshal(r.Data, &c)
	}
	return c, err
}

// OAuthClientAuth carries credentials from an OAuth endpoint.
type OAuthClientAuth struct {
	ID, Secret, Assertion string
}

func (t *Tenant) authenticateOAuthClient(ctx context.Context, a OAuthClientAuth, endpoint string) (registeredClient, error) {
	c, err := t.oauthClient(ctx, a.ID)
	if err != nil {
		return c, err
	}
	if c.Public && a.Secret == "" && a.Assertion == "" && endpoint != "/introspect" {
		return c, nil
	}
	if len(c.SecretHash) != 0 && a.Assertion == "" {
		got := sha256.Sum256([]byte(a.Secret))
		if subtle.ConstantTimeCompare(got[:], c.SecretHash) == 1 {
			return c, nil
		}
	}
	if len(c.JWKS) != 0 && a.Secret == "" && a.Assertion != "" {
		ok, err := t.verifyClientAssertion(ctx, c, a.Assertion, endpoint)
		if ok || err != nil {
			return c, err
		}
	}
	return registeredClient{}, oauthError(CodeInvalidClient)
}

func (t *Tenant) verifyClientAssertion(ctx context.Context, c registeredClient, assertion, endpoint string) (bool, error) {
	keys, err := jwt.ParseJWKSet(c.JWKS)
	if err != nil {
		return false, err
	}
	v, err := jwt.NewVerifier(jwt.NewStaticKeySet(keys.Keys...),
		jwt.WithAlgorithms(jwt.RS256, jwt.ES256, jwt.PS256, jwt.EdDSA),
		jwt.WithIssuer(c.ID), jwt.WithAudience(t.settings.Issuer, t.oauthEndpoint(endpoint)),
		jwt.WithClock(t.a.now))
	if err != nil {
		return false, err
	}
	claims, err := v.Verify(ctx, assertion)
	if err != nil || claims.Subject != c.ID || !visibleOAuth(claims.ID, 256) || claims.ExpiresAt.After(t.a.now().Add(clientAssertionTTL)) || len(claims.Audience) != 1 {
		return false, nil
	}
	if t.a.pending == nil {
		return false, errors.New("authent: private_key_jwt needs a PendingStore")
	}
	key := pendingHash("op-assertion\x00" + pendingHash(c.ID) + claims.ID)
	err = t.a.pending.PutPending(ctx, t.id, key, store.Pending{Kind: "op-assertion", ExpiresAt: claims.ExpiresAt.Time})
	if errors.Is(err, store.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

func oauthScopes(in []string) []string {
	if len(in) == 0 {
		return []string{"openid"}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func validOAuthRedirect(raw string) bool {
	if !visibleOAuth(raw, 2048) || strings.ContainsAny(raw, "\\#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && isLoopback(u.Hostname())
}

func visibleOAuth(s string, maxLen int) bool {
	return s != "" && len(s) <= maxLen && !strings.ContainsFunc(s, func(r rune) bool { return r < 33 || r > 126 })
}

func (t *Tenant) oauthEndpoint(path string) string {
	return strings.TrimSuffix(t.settings.Issuer, "/") + path
}

func validOAuthScope(s string) bool {
	return visibleOAuth(s, 128) && !strings.ContainsRune(s, 92) && !strings.ContainsRune(s, 34)
}

func (c registeredClient) redirectURI(raw string) (string, bool) {
	if i := slices.Index(c.RedirectURIs, raw); i >= 0 {
		return c.RedirectURIs[i], true
	}
	if !c.Public || !validOAuthRedirect(raw) {
		return "", false
	}
	u, _ := url.Parse(raw)
	host := u.Hostname()
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if u.Scheme != "http" || host != "127.0.0.1" && host != "::1" || err != nil || port == 0 || strconv.FormatUint(port, 10) != u.Port() {
		return "", false
	}
	for _, registered := range c.RedirectURIs {
		r, _ := url.Parse(registered)
		if r.Scheme == u.Scheme && r.Hostname() == host && r.EscapedPath() == u.EscapedPath() && r.RawQuery == u.RawQuery && r.ForceQuery == u.ForceQuery {
			r.Host = net.JoinHostPort(r.Hostname(), strconv.FormatUint(port, 10))
			return r.String(), true
		}
	}
	return "", false
}

func writeOAuthRegistration(ctx context.Context, t *Tenant, row core.OAuthRecord, next registeredClient) error {
	action := AdminCreateOAuthClient
	var previous registeredClient
	if row.Version != 0 {
		action = AdminReplaceOAuthClient
		// Set can replace any existing record, including a legacy registration.
		_ = json.Unmarshal(row.Data, &previous)
	}
	return writeOAuthClientChange(ctx, t, row, action, previous, next)
}

func writeOAuthClientChange(ctx context.Context, t *Tenant, row core.OAuthRecord, action AdminAuditAction, previous, next registeredClient) error {
	op := core.AdminOperationFrom(adminWrite(ctx, action, next.ID))
	op.PolicyFields = changedOAuthClientFields(previous, next)
	op.GrantsAndConsentInvalidated = action == AdminUpdateOAuthClient && previous.Revision != next.Revision
	return oauthWrite(core.WithAdminOperation(ctx, op), t, row, next)
}

func changedOAuthClientFields(previous, next registeredClient) []string {
	var fields []string
	for _, field := range []struct {
		name    string
		changed bool
	}{
		{"Public", previous.Public != next.Public},
		{"DisplayName", previous.DisplayName != next.DisplayName},
		{"GrantTypes", !slices.Equal(previous.grantTypes(), next.grantTypes())},
		{"Scopes", !slices.Equal(previous.Scopes, next.Scopes)},
		{"RedirectURIs", !slices.Equal(previous.RedirectURIs, next.RedirectURIs)},
		{"PostLogoutRedirectURIs", !slices.Equal(previous.PostLogoutRedirectURIs, next.PostLogoutRedirectURIs)},
		{"IDTokenSigningAlg", previous.idTokenAlg() != next.idTokenAlg()},
		{"DPoPBoundAccessTokens", previous.DPoPBoundAccessTokens != next.DPoPBoundAccessTokens},
		{"BackchannelLogoutURI", previous.BackchannelLogoutURI != next.BackchannelLogoutURI},
		{"Lifetimes", previous.Lifetimes != next.Lifetimes},
		{"ClientAuthentication", !slices.Equal(previous.SecretHash, next.SecretHash) || !slices.Equal(previous.JWKS, next.JWKS)},
	} {
		if field.changed {
			fields = append(fields, field.name)
		}
	}
	return fields
}
