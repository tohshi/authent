package authhttp

import (
	"encoding/json"
	"encoding/json/jsontext"
	"net/http"

	"github.com/tohshi/authent"
)

func (h *Handler) continueSignIn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending           string          `json:"pending"`
		TOTP              string          `json:"totp"`
		RecoveryCode      string          `json:"recovery_code"`
		RememberDevice    bool            `json:"remember_device"`
		PasskeyPending    string          `json:"passkey_pending"`
		PasskeyResponse   json.RawMessage `json:"passkey_response"`
		ChallengeResponse jsontext.Value  `json:"challenge_response"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	var c authent.Credential
	totp := in.TOTP != ""
	recovery := in.RecoveryCode != ""
	passkey := in.PasskeyPending != "" || len(in.PasskeyResponse) != 0
	challenge := len(in.ChallengeResponse) != 0
	switch {
	case totp && !recovery && !passkey && !challenge:
		c = authent.TOTPCode(in.TOTP)
	case recovery && !totp && !passkey && !challenge:
		c = authent.RecoveryCode(in.RecoveryCode)
	case passkey && !totp && !recovery && !challenge && in.PasskeyPending != "" && len(in.PasskeyResponse) != 0:
		c = authent.PasskeyAssertion{Pending: in.PasskeyPending, Response: in.PasskeyResponse}
	case challenge && !totp && !recovery && !passkey && in.ChallengeResponse.Kind() != 'n':
		c = authent.SignInChallengeResponse{Response: in.ChallengeResponse, Browser: h.passwordSignInOptions(r)}
	default:
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput})
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	res, err := h.tenant(r).Continue(r.Context(), in.Pending, c)
	done(err)
	h.resultWithBrowserProofs(w, r, res, err, browserProofs{remember: in.RememberDevice && !challenge, recognize: !challenge})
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
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	codes, err := h.tenant(r).ConfirmTOTP(r.Context(), in.Pending, in.Code)
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.carrier.Clear(w, r)
	h.codec.Encode(w, r, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{codes})
}
