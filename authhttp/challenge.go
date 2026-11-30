package authhttp

import (
	"context"
	"errors"
	"net/http"

	"github.com/tohshi/authent"
)

// Challenge describes a public sign-in or sign-up request that needs a
// bot check. The verifier must bind the token to its own provider and
// check that the expected action and site match.
type Challenge struct {
	Tenant   string
	Action   string
	Token    string
	ClientIP string
}

// ChallengeVerifier validates tokens from a CAPTCHA or other bot check.
// A rejection returns false and nil. A provider or configuration
// failure returns an error and halts the request.
type ChallengeVerifier interface {
	Verify(ctx context.Context, challenge Challenge) (bool, error)
}

func (h *Handler) verifyChallenge(r *http.Request, action, token string) error {
	t := h.tenant(r)
	if !t.Settings().RequireChallenge {
		return nil
	}
	if h.challenge == nil {
		return errors.New("authhttp: tenant requires a challenge verifier")
	}
	if len(token) == 0 {
		return &authent.Error{Code: authent.CodeChallengeRequired, Kind: authent.ErrForbidden}
	}
	ok, err := h.challenge.Verify(r.Context(), Challenge{
		Tenant: t.ID(), Action: action, Token: token, ClientIP: h.requestIP(r),
	})
	if err != nil {
		return err
	}
	if !ok {
		return &authent.Error{Code: authent.CodeInvalidChallenge, Kind: authent.ErrForbidden}
	}
	return nil
}
