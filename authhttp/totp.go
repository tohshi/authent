package authhttp

import (
	"github.com/tohshi/authent"
	"net/http"
)

func (h *Handler) continueSignIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending      string `json:"pending"`
		TOTP         string `json:"totp"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	var c authent.Credential
	switch {
	case in.TOTP != "" && in.RecoveryCode == "":
		c = authent.TOTPCode(in.TOTP)
	case in.RecoveryCode != "" && in.TOTP == "":
		c = authent.RecoveryCode(in.RecoveryCode)
	default:
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput})
		return
	}
	res, err := h.tenant(r).Continue(r.Context(), in.Pending, c)
	h.result(w, r, res, err)
}
func (h *Handler) beginTOTP(w http.ResponseWriter, r *http.Request) {
	token, err := h.carrier.Token(r)
	if err != nil || token == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated, Err: err})
		return
	}
	out, err := h.tenant(r).BeginTOTP(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}
func (h *Handler) confirmTOTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending string `json:"pending"`
		Code    string `json:"code"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	codes, err := h.tenant(r).ConfirmTOTP(r.Context(), in.Pending, in.Code)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.carrier.Clear(w, r)
	h.codec.Encode(w, r, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes})
}
