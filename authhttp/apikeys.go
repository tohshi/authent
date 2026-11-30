package authhttp

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/tohshi/authent"
)

type apiKeyKey struct{}

// APIKeyFrom returns the API key stored by RequireAPIKey.
func APIKeyFrom(ctx context.Context) (*authent.APIKey, bool) {
	k, ok := ctx.Value(apiKeyKey{}).(*authent.APIKey)
	return k, ok
}

// RequireAPIKey returns middleware that lets a request through only with
// a valid API key of the request's tenant in its Authorization header,
// as "Bearer <key>". next reads the key with APIKeyFrom and the tenant
// with TenantFrom, and authorizes with Tenant.CheckAPIKey. Other requests
// get the response of the ErrorMapper, 401 by default. The Limiter is
// asked about every request with the Endpoint "API key", before the
// tenant is resolved.
//
// API keys are not ambient credentials such as cookies, so it does not
// check the origin of requests.
func (h *Handler) RequireAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.allow(r.Context(), Attempt{Request: r, Endpoint: "API key"}); err != nil {
			h.fail(w, r, err)
			return
		}
		r, err := h.resolveTenant(r)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		key, err := h.apiKey(r)
		if err != nil {
			if errors.Is(err, authent.ErrUnauthenticated) {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			}
			h.fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), apiKeyKey{}, key)))
	})
}

func (h *Handler) apiKey(r *http.Request) (*authent.APIKey, error) {
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || secret == "" || len(r.Header.Values("Authorization")) != 1 {
		return nil, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated}
	}
	return h.tenant(r).AuthenticateAPIKey(r.Context(), secret)
}
