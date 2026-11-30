package authent

import (
	"errors"
	"slices"
	"strings"

	"github.com/tohshi/authent/internal/oauthuri"
)

// OAuthResource is a registered resource and its permitted scopes. The
// URI becomes the token audience. IntrospectionClients identifies the
// confidential clients that can introspect tokens for this resource.
type OAuthResource struct {
	URI                  string
	Scopes               []string
	IntrospectionClients []string
	// ExchangeClients identifies the clients, such as the resource
	// server itself, that may exchange the user tokens it receives for
	// tokens to other resources (RFC 8693). The client a token was
	// issued to may always exchange it.
	ExchangeClients []string `json:",omitempty"`
}

func normalizeResources(in []OAuthResource) ([]OAuthResource, error) {
	if len(in) > 128 {
		return nil, errors.New("too many OAuth resources")
	}
	out := slices.Clone(in)
	seen := make(map[string]bool, len(out))
	for i := range out {
		r := &out[i]
		uri, ok := oauthuri.Resource(r.URI)
		if !ok || seen[uri] || len(r.Scopes) > 64 || len(r.IntrospectionClients) > 32 || len(r.ExchangeClients) > 32 {
			return nil, errors.New("invalid OAuth resource")
		}
		seen[uri] = true
		r.URI = uri
		r.Scopes = slices.Clone(r.Scopes)
		r.IntrospectionClients = slices.Clone(r.IntrospectionClients)
		r.ExchangeClients = slices.Clone(r.ExchangeClients)
		for _, s := range r.Scopes {
			if !validOAuthScope(s) {
				return nil, errors.New("invalid OAuth resource scope")
			}
		}
		for _, id := range slices.Concat(r.IntrospectionClients, r.ExchangeClients) {
			if !visibleOAuth(id, 128) || strings.Contains(id, "://") {
				return nil, errors.New("invalid OAuth resource client")
			}
		}
	}
	return out, nil
}

func (t *Tenant) oauthResource(raw string) (OAuthResource, bool) {
	uri, valid := oauthuri.Resource(raw)
	if !valid {
		return OAuthResource{}, false
	}
	for _, r := range t.settings.OAuthResources {
		if r.URI == uri {
			return r, true
		}
	}
	return OAuthResource{}, false
}

func (t *Tenant) authorizeScopes(r *authorizationRequest, c registeredClient, scope string, resources []string) string {
	if len(resources) > 1 {
		return string(CodeInvalidTarget)
	}
	if len(resources) == 1 {
		target, ok := t.oauthResource(resources[0])
		if !ok {
			return string(CodeInvalidTarget)
		}
		r.Audience = target.URI
		r.Resource = true
	}
	return t.validateOAuthScopes(r, c, scope)
}

func (t *Tenant) validateOAuthScopes(r *authorizationRequest, c registeredClient, scope string) string {
	if len(scope) > 2048 {
		return string(CodeInvalidScope)
	}
	if scope != "" {
		r.Scopes = oauthScopes(strings.Split(scope, " "))
	}
	if !r.Resource && (c.Metadata || !slices.Contains(r.Scopes, "openid")) {
		if c.Metadata {
			return string(CodeInvalidTarget)
		}
		return string(CodeInvalidScope)
	}
	var resource OAuthResource
	if r.Resource {
		var ok bool
		resource, ok = t.oauthResource(r.Audience)
		if !ok {
			return string(CodeInvalidTarget)
		}
	}
	for _, s := range r.Scopes {
		if !validOAuthScope(s) || (!c.Metadata || len(c.Scopes) > 0) && !slices.Contains(c.Scopes, s) ||
			r.Resource && s != "openid" && !slices.Contains(resource.Scopes, s) {
			return string(CodeInvalidScope)
		}
	}
	return ""
}

func (t *Tenant) validateTokenResource(r authorizationRequest, supplied string) error {
	if !r.Resource && supplied != "" {
		return oauthError(CodeInvalidTarget)
	}
	if r.Resource {
		if supplied == "" {
			supplied = r.Audience
		}
		resource, ok := t.oauthResource(supplied)
		if !ok || resource.URI != r.Audience {
			return oauthError(CodeInvalidTarget)
		}
		for _, scope := range r.Scopes {
			if scope != "openid" && !slices.Contains(resource.Scopes, scope) {
				return oauthError(CodeInvalidScope)
			}
		}
	}
	return nil
}
