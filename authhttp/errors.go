package authhttp

import (
	"errors"
	"net/http"

	"github.com/tohshi/authent"
)

// ErrorMapper turns an error into the status and body of a response. To
// log server errors, wrap DefaultErrorMapper.
type ErrorMapper func(err error) (status int, body any)

// ErrorBody is the response body of DefaultErrorMapper.
type ErrorBody struct {
	Code authent.Code `json:"code"`
}

// CodeInternal is the code of a response to an error that is not a
// rejection, such as a store failure. Its details are not sent.
const CodeInternal authent.Code = "internal_error"

// DefaultErrorMapper maps the error kinds of authent to statuses: 401 for
// ErrUnauthenticated, 403 for ErrForbidden, 409 for ErrConflict, 400 for
// ErrInvalidInput, 429 for ErrRateLimited and 404 for ErrNotFound. Other
// errors get 500 and CodeInternal.
func DefaultErrorMapper(err error) (int, any) {
	code := authent.CodeOf(err)
	for _, m := range []struct {
		kind   error
		status int
	}{
		{authent.ErrUnauthenticated, http.StatusUnauthorized},
		{authent.ErrForbidden, http.StatusForbidden},
		{authent.ErrConflict, http.StatusConflict},
		{authent.ErrInvalidInput, http.StatusBadRequest},
		{authent.ErrRateLimited, http.StatusTooManyRequests},
		{authent.ErrNotFound, http.StatusNotFound},
	} {
		if code != "" && errors.Is(err, m.kind) {
			return m.status, ErrorBody{Code: code}
		}
	}
	return http.StatusInternalServerError, ErrorBody{Code: CodeInternal}
}
