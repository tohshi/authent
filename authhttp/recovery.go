package authhttp

import (
	"net/http"
)

func (h *Handler) requestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, emailAccount(in.Email))
	if !ok {
		return
	}
	err := h.tenant(r).RequestPasswordReset(r.Context(), in.Email)
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("token", in.Token))
	if !ok {
		return
	}
	res, err := h.tenant(r).ResetPassword(r.Context(), in.Token, in.Password)
	done(err)
	h.result(w, r, res, err)
}

func (h *Handler) requestEmailVerification(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, emailAccount(in.Email))
	if !ok {
		return
	}
	err := h.tenant(r).RequestEmailVerification(r.Context(), in.Email)
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("token", in.Token))
	if !ok {
		return
	}
	err := h.tenant(r).VerifyEmail(r.Context(), in.Token)
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
