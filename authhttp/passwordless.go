package authhttp

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/tohshi/authent"
)

func (h *Handler) startEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email     string                `json:"email"`
		Purpose   authent.EmailPurpose  `json:"purpose"`
		Delivery  authent.EmailDelivery `json:"delivery"`
		Challenge string                `json:"challenge"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, emailAccount(in.Email))
	if !ok {
		return
	}
	var action string
	switch in.Purpose {
	case authent.EmailSignIn:
		action = "sign_in"
	case authent.EmailSignUp, authent.EmailPasskeySignUp:
		action = "sign_up"
	default:
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput})
		return
	}
	if err := h.verifyChallenge(r, action, in.Challenge); err != nil {
		done(err)
		h.fail(w, r, err)
		return
	}
	out, err := h.tenant(r).StartEmail(r.Context(), in.Email, in.Purpose, in.Delivery)
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if in.Delivery == authent.EmailLink && h.cross != nil {
		http.SetCookie(w, h.emailFlowCookie(r, out.Pending, max(1, int(time.Until(out.ExpiresAt).Seconds()))))
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}

type emailProofBody struct {
	Pending string `json:"pending"`
	Proof   string `json:"proof"`
}

// EmailFlowCookieName starts the cookie name used to bind magic links to
// their initiating browser. Typed codes use the pending ID in the body.
const EmailFlowCookieName = "__Host-authent_email"

func (h *Handler) emailFlowCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: EmailFlowCookieName + "." + h.tenant(r).ID(), Value: value,
		Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

func (h *Handler) bindEmailProof(r *http.Request, in *emailProofBody) bool {
	// A magic-link proof is a 32-byte base64url token. Cookie clients
	// must prove which browser initiated it. Header clients carry
	// that proof themselves.
	if h.cross == nil || len(in.Proof) != 43 {
		return false
	}
	in.Pending = ""
	if cookies := r.CookiesNamed(h.emailFlowCookie(r, "", 0).Name); len(cookies) == 1 {
		in.Pending = cookies[0].Value
	}
	return true
}

func (h *Handler) completeEmail(w http.ResponseWriter, r *http.Request, signUp bool) {
	var in emailProofBody
	if !h.decode(w, r, &in) {
		return
	}
	linked := h.bindEmailProof(r, &in)
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	t := h.tenant(r)
	complete := t.SignInEmail
	if signUp {
		complete = t.SignUpEmail
	}
	out, err := complete(r.Context(), authent.EmailProof(in))
	done(err)
	if linked && err == nil {
		http.SetCookie(w, h.emailFlowCookie(r, "", -1))
	}
	h.result(w, r, out, err)
}

func (h *Handler) passkeySignUpBegin(w http.ResponseWriter, r *http.Request) {
	var in emailProofBody
	if !h.decode(w, r, &in) {
		return
	}
	linked := h.bindEmailProof(r, &in)
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	out, err := h.tenant(r).BeginPasskeySignUp(r.Context(), authent.EmailProof(in))
	done(err)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if linked {
		http.SetCookie(w, h.emailFlowCookie(r, "", -1))
	}
	h.codec.Encode(w, r, http.StatusOK, out)
}

func (h *Handler) passkeySignUpFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pending  string          `json:"pending"`
		Response json.RawMessage `json:"response"`
		Name     string          `json:"name"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	done, ok := h.limitAccount(w, r, secretAccount("pending", in.Pending))
	if !ok {
		return
	}
	out, err := h.tenant(r).FinishPasskeySignUp(r.Context(), in.Pending, in.Response, in.Name)
	done(err)
	h.result(w, r, out, err)
}

func (h *Handler) requestAccountUnlock(w http.ResponseWriter, r *http.Request) {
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
	err := h.tenant(r).RequestAccountUnlock(r.Context(), in.Email)
	done(err)
	h.noContent(w, r, err)
}

func (h *Handler) unlockAccount(w http.ResponseWriter, r *http.Request) {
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
	err := h.tenant(r).UnlockAccount(r.Context(), in.Token)
	done(err)
	h.noContent(w, r, err)
}
