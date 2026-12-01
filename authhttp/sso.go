package authhttp

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/tohshi/authent"
)

// samlMaxBodyBytes bounds the form that a SAML identity provider posts:
// a response of the largest size that authent parses, in base64.
const samlMaxBodyBytes = 1 << 20

// bindSSO is bind for single sign-on. The cookie is SameSite=None,
// because a SAML identity provider posts its response from another site,
// and a Lax cookie is not sent with a cross-site POST. The flow is bound
// by the cookie's value, which only this browser has, not by SameSite.
func (h *Handler) bindSSO(w http.ResponseWriter, r *http.Request) func(*authent.Redirect, error) (*authent.Redirect, error) {
	return func(redirect *authent.Redirect, err error) (*authent.Redirect, error) {
		if err != nil {
			return nil, err
		}
		c := socialCookie(r, redirect.Pending, max(1, int(time.Until(redirect.ExpiresAt).Seconds()))) //nolint:gosec // G124: SameSite=None, as above; Secure and HttpOnly stay
		c.SameSite = http.SameSiteNoneMode
		http.SetCookie(w, c)
		return redirect, nil
	}
}

// ssoStartGET sends the browser to the provider of the organization of
// the "email" or "organization" query parameter.
func (h *Handler) ssoStartGET(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := h.bindSSO(w, r)(h.tenant(r).StartSSO(r.Context(), authent.SSOStart{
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
	redirect, err := h.bindSSO(w, r)(h.tenant(r).StartSSO(r.Context(), authent.SSOStart{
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

// ssoSAMLACS is the assertion consumer service, to which a SAML identity
// provider posts its response with the HTTP-POST binding. It ends the
// flow of the browser's cookie and answers as GET /sso/callback does.
func (h *Handler) ssoSAMLACS(w http.ResponseWriter, r *http.Request) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput, Err: err})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, samlMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			h.fail(w, r, decodeError(err))
			return
		}
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput, Err: err})
		return
	}
	responses := r.PostForm["SAMLResponse"]
	if len(responses) != 1 || responses[0] == "" {
		h.fail(w, r, &authent.Error{Code: authent.CodeInvalidRequest, Kind: authent.ErrInvalidInput})
		return
	}
	res, err := h.completeWith(w, r, nil, func(ctx context.Context, cb authent.SocialCallback) (*authent.Result, error) {
		cb.SAMLResponse = responses[0]
		return h.tenant(r).CompleteSSO(ctx, cb)
	})
	h.callbackGET(w, r, res, err)
}

// ssoSAMLMetadata serves the SAML metadata of the service provider of
// the organization of the "organization" query parameter.
func (h *Handler) ssoSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	md, err := h.tenant(r).Organizations().SAMLMetadata(r.Context(), r.URL.Query().Get("organization"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(md) //nolint:gosec // G705: XML that authent wrote with escaped values, not HTML

}
