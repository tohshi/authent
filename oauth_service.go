package authent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/rebac"
)

// tokenTypeAccess is the RFC 8693 type of an access token.
const tokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token"

// ClientType is the ReBAC subject type of an OAuth client that acts for
// itself, with a token of the client credentials grant.
const ClientType = "client"

// clientCredentials issues a token for the client itself (RFC 6749
// section 4.4). Its subject is the client, and its audience a registered
// resource.
func (t *Tenant) clientCredentials(ctx context.Context, c registeredClient, in OAuthTokenRequest) (*OAuthTokens, error) {
	if !c.confidential() {
		return nil, oauthError(CodeUnauthorizedClient)
	}
	target, err := t.tokenTarget(in.Resource, in.Audience)
	if err != nil {
		return nil, err
	}
	scopes, err := serviceScopes(in.Scope, c.Scopes, target.Scopes)
	if err != nil {
		return nil, err
	}
	g := oauthGrant{
		oauthCode: oauthCode{Request: serviceRequest(c, target, scopes), Issuer: t.settings.Issuer},
		Client:    true, CreatedAt: t.a.now(),
	}
	return t.issueServiceGrant(ctx, c, g, in.jkt, time.Time{})
}

// exchangeToken exchanges an access token of a user for one to another
// resource, which names the client in its act claim (RFC 8693). The
// client must hold the token: it was issued to the client, or its
// resource lists the client in ExchangeClients. The new token has no
// scope that the token, the client and the target resource do not all
// have.
func (t *Tenant) exchangeToken(ctx context.Context, c registeredClient, in OAuthTokenRequest) (*OAuthTokens, error) {
	bad := oauthError(CodeInvalidRequest)
	if !c.confidential() {
		return nil, oauthError(CodeUnauthorizedClient)
	}
	// The client is the actor; it does not present a token for it.
	if in.SubjectToken == "" || in.SubjectTokenType != tokenTypeAccess || in.ActorToken != "" || in.ActorTokenType != "" ||
		in.RequestedTokenType != "" && in.RequestedTokenType != tokenTypeAccess {
		return nil, bad
	}
	claims, row, g, err := t.readAccess(ctx, in.SubjectToken)
	if CodeOf(err) == CodeInvalidGrant {
		return nil, bad
	}
	if err != nil {
		return nil, err
	}
	if g.Client || len(g.Actors) >= maxDelegation {
		return nil, bad
	}
	holder := g.Request.ClientID == c.ID
	if !holder && g.Request.Resource {
		resource, _ := t.oauthResource(g.Request.Audience)
		holder = slices.Contains(resource.ExchangeClients, c.ID)
	}
	if !holder {
		return nil, bad
	}
	if _, err := t.activeGrantUser(ctx, row.Subject, &g.Session); err != nil {
		if CodeOf(err) == CodeInvalidGrant {
			return nil, bad
		}
		return nil, err
	}
	target, err := t.tokenTarget(in.Resource, in.Audience)
	if err != nil {
		return nil, err
	}
	scope, _ := claims.Extra["scope"].(string)
	scopes, err := serviceScopes(in.Scope, strings.Fields(scope), c.Scopes, target.Scopes)
	if err != nil {
		return nil, err
	}
	exchanged := oauthGrant{
		oauthCode: oauthCode{Request: serviceRequest(c, target, scopes), Session: g.Session, Issuer: t.settings.Issuer},
		Parent:    row.Key, Actors: append([]string{c.ID}, g.Actors...), CreatedAt: t.a.now(),
	}
	// A DPoP-bound token is exchanged with a proof of its key.
	if jkt := tokenJKT(claims); jkt != "" && in.jkt != jkt {
		return nil, oauthError(CodeInvalidDPoPProof)
	}
	out, err := t.issueServiceGrant(ctx, c, exchanged, in.jkt, row.ExpiresAt)
	if err != nil {
		return nil, err
	}
	out.IssuedTokenType = tokenTypeAccess
	return out, nil
}

func serviceRequest(c registeredClient, target OAuthResource, scopes []string) authorizationRequest {
	return authorizationRequest{
		ClientID: c.ID, Revision: c.Revision, ClientName: c.DisplayName,
		Audience: target.URI, Resource: true, Scopes: scopes,
	}
}

// issueServiceGrant stores g, which lasts as long as its access token,
// and signs its token. It has no refresh token: the client asks again.
func (t *Tenant) issueServiceGrant(ctx context.Context, c registeredClient, g oauthGrant, jkt string, parentExpires time.Time) (*OAuthTokens, error) {
	id, err := randomToken()
	if err != nil {
		return nil, err
	}
	expires := g.CreatedAt.Add(t.oauthClientLifetimes(c).AccessTokenTTL)
	if !parentExpires.IsZero() && parentExpires.Before(expires) {
		expires = parentExpires
	}
	out, err := t.signOAuthTokens(ctx, c, id, g, nil, false, jkt, g.CreatedAt, expires)
	if err != nil {
		return nil, err
	}
	row := core.OAuthRecord{Kind: "grant", Key: id, Subject: g.Session.Subject, ExpiresAt: expires}
	if err := oauthWrite(ctx, t, row, g); err != nil {
		return nil, invalidGrantWrite(err)
	}
	return out, nil
}

// tokenTarget returns the registered resource that the resource and
// audience parameters name. One of them is required; both must name the
// same resource.
func (t *Tenant) tokenTarget(resource, audience string) (OAuthResource, error) {
	invalid := oauthError(CodeInvalidTarget)
	if resource == "" && audience == "" {
		return OAuthResource{}, invalid
	}
	var out OAuthResource
	for _, raw := range []string{resource, audience} {
		if raw == "" {
			continue
		}
		r, ok := t.oauthResource(raw)
		if !ok || out.URI != "" && out.URI != r.URI {
			return OAuthResource{}, invalid
		}
		out = r
	}
	return out, nil
}

// serviceScopes returns the requested scopes, or by default the scopes
// that every allowed set has. Each scope must be in every set, and
// "openid" is never granted, since there is no ID token.
func serviceScopes(requested string, allowed ...[]string) ([]string, error) {
	invalid := oauthError(CodeInvalidScope)
	inAll := func(s string) bool {
		for _, set := range allowed {
			if !slices.Contains(set, s) {
				return false
			}
		}
		return s != "openid"
	}
	if len(requested) > 2048 {
		return nil, invalid
	}
	var scopes []string
	if requested == "" {
		scopes = oauthScopes(slices.DeleteFunc(slices.Clone(allowed[0]), func(s string) bool { return !inAll(s) }))
		if !inAll(scopes[0]) {
			// oauthScopes of nothing is ["openid"].
			return nil, invalid
		}
		return scopes, nil
	}
	scopes = oauthScopes(strings.Split(requested, " "))
	for _, s := range scopes {
		if !validOAuthScope(s) || !inAll(s) {
			return nil, invalid
		}
	}
	return scopes, nil
}

// actClaim returns the act claim for actors, the latest first: the
// outermost act is the current actor, and nested ones the prior actors
// (RFC 8693 section 4.1).
func actClaim(actors []string) map[string]any {
	var act map[string]any
	for _, actor := range slices.Backward(actors) {
		next := map[string]any{"sub": actor}
		if act != nil {
			next["act"] = act
		}
		act = next
	}
	return act
}

// AccessToken is an access token of the tenant's OpenID Provider, as
// AuthenticateAccessToken verified it.
type AccessToken struct {
	// Subject is the user the token acts for, "user:<id>", or for a
	// token of the client credentials grant the client itself,
	// "client:<id>".
	Subject  rebac.Object
	ClientID string
	// Audience is the resource or client the token is for.
	Audience string
	Scopes   []string
	// Actors are the clients that act for the subject through token
	// exchange, the latest first; ClientID is the first of them.
	Actors    []string
	IssuedAt  time.Time
	ExpiresAt time.Time

	tenant   string
	revision string
	session  Session
}

// HasScope reports whether the token has scope.
func (a *AccessToken) HasScope(scope string) bool { return slices.Contains(a.Scopes, scope) }

// AuthenticateAccessToken verifies an access token that the tenant
// issued for audience, a registered resource or, for a token without one,
// the client ID. A token that is malformed, expired, revoked, for another
// audience, or whose user or client no longer exists or is disabled,
// fails with CodeInvalidToken.
//
// It is for an application that serves a resource in the same process
// as authent; others use authent/resource. It checks no scope; use
// AccessToken.HasScope.
func (t *Tenant) AuthenticateAccessToken(ctx context.Context, raw, audience string) (*AccessToken, error) {
	o := t.observe(OpAuthenticateAccessToken)
	tok, err := t.authenticateAccessToken(ctx, raw, audience)
	subject := ""
	if tok != nil {
		subject = tok.Subject.String()
	}
	return tok, o.done(ctx, subject, err)
}

func (t *Tenant) authenticateAccessToken(ctx context.Context, raw, audience string) (*AccessToken, error) {
	if err := t.openID(); err != nil {
		return nil, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidToken)
	if r, ok := t.oauthResource(audience); ok {
		audience = r.URI
	}
	claims, row, g, err := t.readAccess(ctx, raw)
	if CodeOf(err) == CodeInvalidGrant {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	// A DPoP-bound token needs a proof, which this method does not take.
	if audience == "" || claims.Audience[0] != audience || tokenJKT(claims) != "" {
		return nil, invalid
	}
	subject := rebac.Obj(ClientType, g.Request.ClientID)
	if !g.Client {
		if _, err := t.activeGrantUser(ctx, row.Subject, &g.Session); err != nil {
			if CodeOf(err) == CodeInvalidGrant {
				return nil, invalid
			}
			return nil, err
		}
		subject = rebac.Obj(core.UserType, row.Subject)
	}
	scope, _ := claims.Extra["scope"].(string)
	return &AccessToken{
		Subject: subject, ClientID: g.Request.ClientID, Audience: audience, Scopes: strings.Fields(scope),
		Actors: slices.Clone(g.Actors), IssuedAt: claims.IssuedAt.Time, ExpiresAt: claims.ExpiresAt.Time,
		tenant: t.id, revision: g.Request.Revision, session: g.Session,
	}, nil
}

// CheckAccessToken reports whether the subject of tok, just returned by
// AuthenticateAccessToken, has permission on object. A user token checks
// the user, as Tenant.Check checks the session the user authorized the
// client in, with the organization policies that session meets; a
// delegated token checks the user, not its actors. A client token checks
// "client:<id>", which has access only where the schema relates the
// client type. Scopes are not checked; use AccessToken.HasScope. A
// token whose user or client no longer exists, or is a disabled user,
// fails with CodeInvalidToken; a denial returns false, nil.
func (t *Tenant) CheckAccessToken(ctx context.Context, tok *AccessToken, permission string, object rebac.Object, opts ...rebac.QueryOption) (bool, error) {
	o := t.observe(OpCheckPermission)
	allowed, err := t.checkAccessToken(ctx, tok, permission, object, opts)
	switch {
	case err != nil:
		return false, o.done(ctx, "", err)
	case !allowed:
		_ = o.done(ctx, "", reject(ErrForbidden, CodeForbidden))
		return false, nil
	default:
		return true, o.done(ctx, tok.Subject.String(), nil)
	}
}

func (t *Tenant) checkAccessToken(ctx context.Context, tok *AccessToken, permission string, object rebac.Object, opts []rebac.QueryOption) (bool, error) {
	if err := t.usable(); err != nil {
		return false, err
	}
	invalid := reject(ErrUnauthenticated, CodeInvalidToken)
	if tok == nil || tok.tenant != t.id || tok.Subject.ID == "" || !t.a.now().Before(tok.ExpiresAt) {
		return false, invalid
	}
	e := t.relationships.engine
	if e == nil {
		return false, reject(ErrForbidden, CodeForbidden)
	}
	switch tok.Subject.Type {
	case ClientType:
		c, err := t.oauthClient(ctx, tok.ClientID)
		switch {
		case CodeOf(err) == CodeInvalidClient:
			return false, invalid
		case err != nil:
			return false, fmt.Errorf("authent: loading client for permission check: %w", err)
		case c.Revision != tok.revision || c.ID != tok.Subject.ID:
			return false, invalid
		}
		return e.Check(ctx, object, permission, rebac.Sub(ClientType, c.ID), opts...)
	case core.UserType:
		u, err := t.a.core.Identity(ctx, t.id, tok.Subject.ID)
		switch {
		case errors.Is(err, core.ErrNotFound):
			return false, invalid
		case err != nil:
			return false, fmt.Errorf("authent: loading user for permission check: %w", err)
		case u.Disabled || u.ID != tok.Subject.ID || t.requireVerifiedSession() && !u.EmailVerified:
			return false, invalid
		}
		s := tok.session
		if !t.applySessionPolicy(&s) {
			return false, invalid
		}
		if t.policy.orgs != nil {
			return t.checkWithPolicies(ctx, &s, u.ID, permission, object, opts)
		}
		return e.Check(ctx, object, permission, rebac.Sub(core.UserType, u.ID), opts...)
	default:
		return false, invalid
	}
}
