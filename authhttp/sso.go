package authhttp

import (
	"net/http"
	"net/url"

	"github.com/tohshi/authent"
)

// ssoStartGET sends the browser to the provider of the organization of
// the "email" or "organization" query parameter.
func (h *Handler) ssoStartGET(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := h.bind(w, r)(h.tenant(r).StartSSO(r.Context(), authent.SSOStart{
		Email: q.Get("email"), Organization: q.Get("organization"),
		ReturnTo: q.Get("return_to"), Interaction: q.Get("interaction"),
	}))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirect.URL, http.StatusSeeOther)
}

// ssoStartPOST returns the URL of the provider, so that a sign-in page
// can try single sign-on for an address and fall back to a password.
func (h *Handler) ssoStartPOST(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email        string `json:"email"`
		Organization string `json:"organization"`
		ReturnTo     string `json:"return_to"`
		Interaction  string `json:"interaction"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	redirect, err := h.bind(w, r)(h.tenant(r).StartSSO(r.Context(), authent.SSOStart{
		Email: in.Email, Organization: in.Organization, ReturnTo: in.ReturnTo, Interaction: in.Interaction,
	}))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.codec.Encode(w, r, http.StatusOK, struct {
		URL string `json:"url"`
	}{redirect.URL})
}

func (h *Handler) ssoCallbackGET(w http.ResponseWriter, r *http.Request) {
	res, err := h.completeWith(w, r, r.URL.Query(), h.tenant(r).CompleteSSO)
	h.callbackGET(w, r, res, err)
}

func (h *Handler) ssoCallbackPOST(w http.ResponseWriter, r *http.Request) {
	var in struct {
		State string `json:"state"`
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	res, err := h.completeWith(w, r, url.Values{"state": {in.State}, "code": {in.Code}, "error": {in.Error}}, h.tenant(r).CompleteSSO)
	h.result(w, r, res, err)
}
