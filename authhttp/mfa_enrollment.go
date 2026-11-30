package authhttp

import (
	"net/http"

	"github.com/tohshi/authent"
)

func (h *Handler) beginMFAEnrollment(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token  string             `json:"token"`
		Factor authent.FactorKind `json:"factor"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("mfa_enrollment", in.Token))
	if !ok {
		return
	}
	t := h.tenant(r)
	var out any
	var err error
	switch in.Factor {
	case authent.FactorTOTP:
		out, err = t.BeginMFATOTP(r.Context(), in.Token)
	case authent.FactorPasskey:
		out, err = t.BeginMFAPasskey(r.Context(), in.Token)
	default:
		err = &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput}
	}
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}
