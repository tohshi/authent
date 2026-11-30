package authhttp

import (
	"encoding/json"
	"net/http"

	"github.com/tohshi/authent"
)

func (h *Handler) passkeyOptions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending   string `json:"pending"`
		StepUp    bool   `json:"step_up"`
		Challenge string `json:"challenge"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	if !in.StepUp && in.Pending == "" {
		if err := h.verifyChallenge(r, "sign_in", in.Challenge); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	var sessionToken string
	var err error
	if in.StepUp {
		sessionToken, err = h.carrier.Token(r)
		if err != nil || sessionToken == "" {
			h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated, Err: err})
			return
		}
	}
	out, err := h.tenant(r).PasskeyOptions(r.Context(), authent.PasskeyOptionsRequest{Pending: in.Pending, SessionToken: sessionToken})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}
func (h *Handler) passkeySignIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending  string          `json:"pending"`
		Response json.RawMessage `json:"response"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	res, err := h.tenant(r).SignIn(r.Context(), authent.PasskeyAssertion{Pending: in.Pending, Response: in.Response})
	done(err)
	h.result(w, r, res, err)
}
func (h *Handler) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	token, err := h.carrier.Token(r)
	if err != nil || token == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated, Err: err})
		return
	}
	out, err := h.tenant(r).BeginPasskeyRegistration(r.Context(), token)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}
func (h *Handler) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending  string          `json:"pending"`
		Response json.RawMessage `json:"response"`
		Name     string          `json:"name"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	if err := h.tenant(r).FinishPasskeyRegistration(r.Context(), in.Pending, in.Response, in.Name); err != nil {
		h.fail(w, r, err)
		return
	}
	// Enrollment revoked every session of the user, this one included.
	h.carrier.Clear(w, r)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) passkeyStepUp(w http.ResponseWriter, r *http.Request) {
	token, err := h.carrier.Token(r)
	if err != nil || token == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeUnauthenticated, Kind: authent.ErrUnauthenticated, Err: err})
		return
	}
	var in struct {
		Pending  string          `json:"pending"`
		Response json.RawMessage `json:"response"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("session", token))
	if !ok {
		return
	}
	res, err := h.tenant(r).StepUp(r.Context(), token, authent.PasskeyAssertion{Pending: in.Pending, Response: in.Response})
	done(err)
	h.result(w, r, res, err)
}
