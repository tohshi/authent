package authent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/internal/jwt"
)

// OAuthClientRegistration describes a saved OAuth client. GrantTypes, Scopes
// and IDTokenSigningAlg include their effective defaults. Public clients use
// no client authentication. Confidential clients with JWKS use private_key_jwt,
// and other confidential clients use a secret.
type OAuthClientRegistration struct {
	ID                     string
	DisplayName            string
	Public                 bool
	GrantTypes             []string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	JWKS                   json.RawMessage `json:",omitempty"`
	IDTokenSigningAlg      string
	DPoPBoundAccessTokens  bool
	Lifetimes              OAuthLifetimes `json:"lifetimes,omitzero"`
	BackchannelLogoutURI   string
}

// OAuthClientPatch specifies fields to change in a saved registration. Nil
// fields are omitted. An empty GrantTypes or Scopes slice restores its default.
// An empty URL slice, empty string or empty JWKS clears the corresponding
// setting where allowed. Setting Secret to an empty string clears the secret.
// Changing the authentication method can require changing Public, Secret and
// JWKS together to leave exactly the credentials required by the new method.
type OAuthClientPatch struct {
	DisplayName            *string
	Public                 *bool
	GrantTypes             []string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	Secret                 *string `json:"-"`
	JWKS                   json.RawMessage
	IDTokenSigningAlg      *string
	DPoPBoundAccessTokens  *bool
	BackchannelLogoutURI   *string
	Lifetimes              *OAuthLifetimes
}

// Get returns a saved OAuth client registration in the manager's tenant.
// It returns ErrNotFound when the ID has no saved registration.
func (m *OAuthClients) Get(ctx context.Context, id string) (OAuthClientRegistration, error) {
	_, c, err := m.readRegistration(ctx, id)
	if err != nil {
		return OAuthClientRegistration{}, err
	}
	return c.registration()
}

// List returns the tenant's saved OAuth client registrations in client ID
// order. It includes registrations created by Set and RegisterClient.
func (m *OAuthClients) List(ctx context.Context) ([]OAuthClientRegistration, error) {
	rows, err := m.t.a.core.OAuthBySubject(ctx, m.t.id, "client", "")
	if err != nil {
		return nil, err
	}
	out := make([]OAuthClientRegistration, 0, len(rows))
	for _, row := range rows {
		var c registeredClient
		if err := json.Unmarshal(row.Data, &c); err != nil {
			return nil, err
		}
		r, err := c.registration()
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b OAuthClientRegistration) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Update applies a patch to an existing client without changing its ID.
// It returns ErrNotFound for an unknown client, ErrInvalidInput if the
// resulting registration is invalid, or ErrConflict on a concurrent write.
//
// Removing any authorization redirect URI, grant type or scope, changing
// client authentication, or enabling required DPoP invalidates all the
// client's grants and consents. Other edits preserve them.
func (m *OAuthClients) Update(ctx context.Context, id string, patch OAuthClientPatch) error {
	row, previous, err := m.readRegistration(ctx, id)
	if err != nil {
		return err
	}
	next, err := patch.apply(previous)
	if err != nil {
		return err
	}
	if patch.Lifetimes != nil && !validOAuthLifetimes(next.Lifetimes, m.t.policy.OAuthClientMaxLifetimes) {
		return reject(ErrInvalidInput, CodeInvalidRequest)
	}
	if len(changedOAuthClientFields(previous, next)) == 0 {
		return nil
	}
	if invalidatesOAuthClient(previous, next) {
		next.Revision, err = randomToken()
		if err != nil {
			return err
		}
	}
	ctx = core.WithOAuthExpectedData(adminOperation(ctx, "admin"), row.Data)
	return keyChange(writeOAuthClientChange(ctx, m.t, row, AdminUpdateOAuthClient, previous, next))
}

func (m *OAuthClients) readRegistration(ctx context.Context, id string) (core.OAuthRecord, registeredClient, error) {
	var c registeredClient
	row, err := m.t.a.core.OAuth(ctx, m.t.id, "client", pendingHash(id))
	if errors.Is(err, core.ErrNotFound) {
		err = reject(ErrNotFound, CodeInvalidClient)
	}
	if err == nil {
		err = json.Unmarshal(row.Data, &c)
	}
	return row, c, err
}

func (c registeredClient) registration() (OAuthClientRegistration, error) {
	keys, err := publicOAuthClientJWKS(c.JWKS)
	if err != nil {
		return OAuthClientRegistration{}, err
	}
	return OAuthClientRegistration{
		ID: c.ID, DisplayName: c.DisplayName, Public: c.Public,
		GrantTypes: c.grantTypes(), RedirectURIs: c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Scopes: oauthScopes(c.Scopes),
		JWKS: keys, IDTokenSigningAlg: c.idTokenAlg(), DPoPBoundAccessTokens: c.DPoPBoundAccessTokens,
		BackchannelLogoutURI: c.BackchannelLogoutURI, Lifetimes: c.Lifetimes,
	}, nil
}

// publicOAuthClientJWKS re-encodes only the public keys that the
// authenticator accepts. Sort the keys to compare equivalent sets.
func publicOAuthClientJWKS(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	set, err := jwt.ParseJWKSet(raw)
	if err != nil {
		return nil, err
	}
	keys := make([]json.RawMessage, 0, len(set.Keys))
	for _, key := range set.Keys {
		data, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		keys = append(keys, data)
	}
	slices.SortFunc(keys, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
	keys = slices.CompactFunc(keys, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) })
	return json.Marshal(struct {
		Keys []json.RawMessage `json:"keys"`
	}{Keys: keys})
}

func (p OAuthClientPatch) apply(c registeredClient) (registeredClient, error) {
	previousJWKS := c.JWKS
	if p.DisplayName != nil {
		c.DisplayName = *p.DisplayName
	}
	if p.Public != nil {
		c.Public = *p.Public
	}
	if p.GrantTypes != nil {
		c.GrantTypes = p.GrantTypes
	}
	if p.RedirectURIs != nil {
		c.RedirectURIs = p.RedirectURIs
	}
	if p.PostLogoutRedirectURIs != nil {
		c.PostLogoutRedirectURIs = p.PostLogoutRedirectURIs
	}
	if p.Scopes != nil {
		c.Scopes = p.Scopes
	}
	if p.Secret != nil {
		if !validClientSecret(*p.Secret) {
			return c, reject(ErrInvalidInput, CodeInvalidRequest)
		}
		c.SecretHash = nil
		if *p.Secret != "" {
			hash := sha256.Sum256([]byte(*p.Secret))
			c.SecretHash = hash[:]
		}
	}
	if p.JWKS != nil {
		c.JWKS = p.JWKS
	}
	if p.IDTokenSigningAlg != nil {
		c.IDTokenSigningAlg = *p.IDTokenSigningAlg
	}
	if p.DPoPBoundAccessTokens != nil {
		c.DPoPBoundAccessTokens = *p.DPoPBoundAccessTokens
	}
	if p.BackchannelLogoutURI != nil {
		c.BackchannelLogoutURI = *p.BackchannelLogoutURI
	}
	if p.Lifetimes != nil {
		c.Lifetimes = *p.Lifetimes
	}
	if !validOAuthClientName(c.DisplayName) || !validClientWithSecret(c.OAuthClient, len(c.SecretHash) != 0) {
		return c, reject(ErrInvalidInput, CodeInvalidRequest)
	}
	c.Scopes = oauthScopes(c.Scopes)
	if p.JWKS != nil && !bytes.Equal(c.JWKS, previousJWKS) {
		old, err := publicOAuthClientJWKS(previousJWKS)
		if err != nil {
			return c, err
		}
		next, err := publicOAuthClientJWKS(c.JWKS)
		if err != nil {
			return c, err
		}
		if bytes.Equal(old, next) {
			c.JWKS = previousJWKS
		}
	}
	return c, nil
}

func invalidatesOAuthClient(previous, next registeredClient) bool {
	removed := func(before, after []string) bool {
		return slices.ContainsFunc(before, func(value string) bool { return !slices.Contains(after, value) })
	}
	return previous.Public != next.Public ||
		!slices.Equal(previous.SecretHash, next.SecretHash) || !slices.Equal(previous.JWKS, next.JWKS) ||
		!previous.DPoPBoundAccessTokens && next.DPoPBoundAccessTokens ||
		removed(previous.grantTypes(), next.grantTypes()) || removed(previous.Scopes, next.Scopes) ||
		removed(previous.RedirectURIs, next.RedirectURIs)
}
