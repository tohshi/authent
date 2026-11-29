package authhttp

import (
	"errors"
	"net/http"

	"github.com/tohshi/authent"
	"github.com/tohshi/authent/rebac"
)

// RequirePermission returns middleware that requires a valid session and
// permission on the object named by the request. The resolver runs after
// authentication and can use TenantFrom, SessionFrom and route values.
// Requests without a grant get 403 by default. The ErrorMapper handles
// authentication, authorization and store errors.
func (h *Handler) RequirePermission(permission string, object func(*http.Request) rebac.Object, opts ...rebac.QueryOption) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return h.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if object == nil {
				h.fail(w, r, errors.New("authhttp: missing permission object resolver"))
				return
			}
			s, _ := SessionFrom(r.Context())
			allowed, err := h.tenant(r).Check(r.Context(), s, permission, object(r), opts...)
			if (err == nil && !allowed) || errors.Is(err, rebac.ErrMissingContext) {
				err = &authent.Error{Code: authent.CodeForbidden, Kind: authent.ErrForbidden, Err: err}
			}
			if err != nil {
				h.fail(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}
