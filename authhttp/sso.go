package authhttp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"html/template"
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

const ssoConfirmationCookieName = "__Host-authent_sso_confirm"

var ssoConfirmationPage = template.Must(template.New("sso confirmation").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Single sign-on</title>
<h1>Continue to single sign-on</h1>
{{if .OrganizationName}}<p>Organization: {{.OrganizationName}}</p>{{else if .Email}}<p>Account: {{.Email}}</p>{{end}}
<form method="post">
<input type="hidden" name="confirmation" value="{{.Confirmation}}">
<input type="hidden" name="organization" value="{{.Organization}}">
<input type="hidden" name="email" value="{{.Email}}">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<input type="hidden" name="interaction" value="{{.Interaction}}">
<button type="submit">Continue</button>
</form>
</html>
`))

func ssoConfirmationCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	name := ssoConfirmationCookieName
	if t, ok := TenantFrom(r.Context()); ok {
		name += "." + t.ID()
	}
	return &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

func ssoStartValues(v url.Values) authent.SSOStart {
	return authent.SSOStart{
		Email: v.Get("email"), Organization: v.Get("organization"),
		ReturnTo: v.Get("return_to"), Interaction: v.Get("interaction"),
	}
}

// ssoStartGET presents a confirmation before starting a browser SSO flow.
func (h *Handler) ssoStartGET(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > 8192 {
		h.fail(w, r, &authent.Error{Code: CodeRequestTooLarge, Kind: authent.ErrInvalidInput})
		return
	}
	query := r.URL.Query()
	if query.Has("invitation_token") {
		h.fail(w, r, &authent.Error{Kind: authent.ErrInvalidInput, Code: authent.CodeInvalidRequest})
		return
	}
	start := ssoStartValues(query)
	confirmation := rand.Text()
	organizationName := ""
	if start.Organization != "" {
		if org, err := h.tenant(r).Organizations().Get(r.Context(), start.Organization); err == nil {
			organizationName = org.Name
		}
	}
	http.SetCookie(w, ssoConfirmationCookie(r, confirmation, 300))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = ssoConfirmationPage.Execute(w, struct {
		authent.SSOStart
		Confirmation, OrganizationName string
	}{start, confirmation, organizationName})
}

func (h *Handler) ssoConfirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, DefaultMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		h.fail(w, r, decodeError(err))
		return
	}
	expired := ssoConfirmationCookie(r, "", -1)
	cookie, err := r.Cookie(expired.Name)
	confirmation := r.PostForm.Get("confirmation")
	if err != nil || confirmation == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(confirmation)) != 1 {
		h.fail(w, r, &authent.Error{Kind: authent.ErrForbidden, Code: authent.CodeForbidden})
		return
	}
	http.SetCookie(w, expired)
	start := ssoStartValues(r.PostForm)
	redirect, err := h.bindSSO(w, r)(h.tenant(r).StartSSO(r.Context(), start))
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
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/x-www-form-urlencoded" {
		h.ssoConfirm(w, r)
		return
	}
	var in struct {
		Email           string `json:"email"`
		Organization    string `json:"organization"`
		InvitationToken string `json:"invitation_token"`
		ReturnTo        string `json:"return_to"`
		Interaction     string `json:"interaction"`
	}
	if !h.decode(w, r, &in) {
		return
	}
	redirect, err := h.bindSSO(w, r)(h.tenant(r).StartSSO(r.Context(), authent.SSOStart{
		Email: in.Email, Organization: in.Organization, InvitationToken: in.InvitationToken, ReturnTo: in.ReturnTo, Interaction: in.Interaction,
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
